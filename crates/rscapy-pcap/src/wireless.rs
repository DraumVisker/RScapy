//! Read-only Linux wireless inventory. No scans, association queries or capture
//! probes. Unknown observations are not evidence of permission or support.
use std::{
    fmt::Write,
    fs,
    io::Read,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    Managed,
    Monitor,
    Other,
    #[default]
    Unknown,
}

/// Only allowlisted local metadata is retained from `iw`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceInfo {
    pub mode: Mode,
    pub channel: Option<u16>,
    pub frequency_mhz: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirelessInterface {
    pub name: String,
    pub phy_index: Option<u32>,
    pub info: DeviceInfo,
    pub driver: Option<String>,
    pub operstate: Option<String>,
    /// User-visible IFF_PROMISC flag, not a count of promiscuous listeners.
    pub promiscuous_flag: Option<bool>,
    /// Advertised in Supported interface modes, not a guarantee of activation.
    pub monitor_supported: Option<bool>,
}

pub(crate) fn valid_name(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && !matches!(name, "any" | "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

/// Validate the actual active libpcap DLT, independently of interface mode.
pub fn validate_link(link_type: i32) -> Result<(), String> {
    match link_type {
        105 | 127 => Ok(()),
        _ => Err(format!(
            "Monitor capture requires IEEE 802.11 (105) or radiotap (127); got DLT {link_type}"
        )),
    }
}

fn bounded(reader: impl Read) -> Option<String> {
    const LIMIT: u64 = 256 * 1024;
    let mut bytes = Vec::new();
    reader.take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() > LIMIT as usize {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn iw(args: &[&str]) -> Option<String> {
    let mut child = Command::new("/usr/bin/iw")
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    // Drain concurrently so a full pipe cannot stall the deadline check.
    let pipe = child.stdout.take()?;
    let reader = thread::Builder::new().spawn(move || bounded(pipe));
    let start = Instant::now();
    while reader.is_ok() && start.elapsed() < Duration::from_millis(500) {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    reader.ok()?.join().ok()?
                } else {
                    None
                };
            }
            Ok(None) => thread::sleep(Duration::from_millis(5)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

fn attribute(path: &Path) -> Option<String> {
    bounded(fs::File::open(path).ok()?).map(|s| s.trim().to_owned())
}

fn device_info(name: &str, text: &str) -> DeviceInfo {
    let mut lines = text.lines();
    if lines.next().and_then(|l| l.strip_prefix("Interface ")) != Some(name) {
        return DeviceInfo::default();
    }
    let mut info = DeviceInfo::default();
    for line in lines.map(str::trim) {
        if let Some(mode) = line.strip_prefix("type ") {
            if info.mode != Mode::Unknown {
                return DeviceInfo::default();
            }
            info.mode = match mode {
                "monitor" => Mode::Monitor,
                "managed" => Mode::Managed,
                _ => Mode::Other,
            };
        } else if let Some(channel) = line.strip_prefix("channel ")
            && let Some((number, rest)) = channel.split_once(" (")
            && let Some((freq, _)) = rest.split_once(" MHz)")
        {
            info.channel = number.parse().ok();
            info.frequency_mhz = freq.parse().ok();
        }
    }
    info
}

fn supported(text: &str) -> Option<bool> {
    let mut lines = text.lines().map(str::trim);
    lines.find(|line| *line == "Supported interface modes:")?;
    let mut result = None;
    for line in lines.map_while(|line| line.strip_prefix("* ")) {
        if line == "monitor" {
            return Some(true);
        }
        result = Some(false);
    }
    result
}

fn wireless(path: &Path) -> bool {
    path.join("phy80211").is_dir() || path.join("wireless").is_dir()
}

fn query(name: &str) -> DeviceInfo {
    iw(&["dev", name, "info"])
        .map(|text| device_info(name, &text))
        .unwrap_or_default()
}

/// Verify current mode, not authorization. The caller must have permission to
/// capture on this specific interface. Never switches modes or opens a device.
pub fn require_monitor(iface: &str) -> Result<(), String> {
    if !valid_name(iface) || iface.starts_with('-') {
        return Err("Invalid wireless interface".into());
    }
    if !cfg!(target_os = "linux") {
        return Err("Monitor verification requires Linux".into());
    }
    if !wireless(&Path::new("/sys/class/net").join(iface)) {
        return Err("Cannot verify a local wireless interface in sysfs".into());
    }
    match query(iface).mode {
        Mode::Monitor => Ok(()),
        Mode::Unknown => {
            Err("Cannot verify monitor mode; check /usr/bin/iw and permissions".into())
        }
        _ => Err("Authorized interface must already be in monitor mode".into()),
    }
}

/// An advertised frequency. Absence of the disabled flag is not authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frequency {
    pub mhz: u32,
    pub channel: u16,
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirelessPhy {
    pub name: String,
    pub index: Option<u32>,
    pub driver: Option<String>,
    pub monitor_supported: Option<bool>,
    /// Empty when no supported frequency rows could be read.
    pub frequencies: Vec<Frequency>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegulatoryDomain {
    /// None denotes an explicitly global domain.
    pub phy_index: Option<u32>,
    pub country: String,
    pub dfs: Option<String>,
    pub self_managed: bool,
}

fn driver(path: &Path) -> Option<String> {
    let target = fs::read_link(path.join("device/driver")).ok()?;
    let name = target.file_name()?.to_str()?;
    (name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')))
    .then(|| display_name(name).to_owned())
}

fn operstate(path: &Path) -> Option<String> {
    attribute(&path.join("operstate")).filter(|s| {
        matches!(
            s.as_str(),
            "unknown" | "notpresent" | "down" | "lowerlayerdown" | "testing" | "dormant" | "up"
        )
    })
}

fn frequencies(text: &str) -> Vec<Frequency> {
    let mut in_list = false;
    let mut result = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.ends_with(':') {
            in_list = line == "Frequencies:";
        }
        if in_list
            && let Some(row) = line.strip_prefix("* ")
            && let Some((mhz, rest)) = row.split_once(" MHz [")
            && let Some((channel, flags)) = rest.split_once(']')
            && let (Ok(mhz), Ok(channel)) = (mhz.parse(), channel.parse())
            && mhz > 0
        {
            result.push(Frequency {
                mhz,
                channel,
                disabled: flags.split_whitespace().any(|f| f == "(disabled)"),
            });
        }
    }
    result
}

fn discover(
    root: &Path,
    info: impl Fn(&str) -> Option<String>,
) -> Result<Vec<WirelessPhy>, String> {
    let mut radios = Vec::new();
    for entry in fs::read_dir(root).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !valid_name(&name) || name.starts_with('-') {
            continue;
        }
        if radios.len() >= 64 {
            return Err("Wireless inventory exceeds 64 PHYs".into());
        }
        let path = entry.path();
        let text = info(&name).unwrap_or_default();
        radios.push(WirelessPhy {
            name: display_name(&name).to_owned(),
            index: attribute(&path.join("index")).and_then(|v| v.parse().ok()),
            driver: driver(&path),
            monitor_supported: supported(&text),
            frequencies: frequencies(&text),
        });
    }
    radios.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(radios)
}

/// Discover radios independently of network interfaces.
pub fn phys() -> Result<Vec<WirelessPhy>, String> {
    if !cfg!(target_os = "linux") {
        return Err("Wireless inventory requires Linux".into());
    }
    discover(Path::new("/sys/class/ieee80211"), |name| {
        iw(&["phy", name, "info"])
    })
}

fn domains(text: &str) -> Vec<RegulatoryDomain> {
    let mut scope = None;
    let mut result = Vec::new();
    for line in text.lines().map(str::trim) {
        if line == "global" {
            scope = Some((None, false));
        } else if let Some(phy) = line.strip_prefix("phy#") {
            let index = phy.strip_suffix(" (self-managed)").unwrap_or(phy);
            scope = index.parse().ok().map(|n| (Some(n), index != phy));
        } else if let Some(row) = line.strip_prefix("country ")
            && let Some((phy_index, self_managed)) = scope.take()
            && let Some((country, region)) = row.split_once(':')
            && country.len() == 2
            && country
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            let dfs = match region.trim() {
                s @ ("DFS-FCC" | "DFS-ETSI" | "DFS-JP" | "DFS-UNSET") => Some(s.to_owned()),
                _ => None,
            };
            result.push(RegulatoryDomain {
                phy_index,
                country: country.to_owned(),
                dfs,
                self_managed,
            });
        }
    }
    result
}

/// Global and per-radio observations, without inferring regulatory permissions.
pub fn regulatory_domains() -> Vec<RegulatoryDomain> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    iw(&["reg", "get"])
        .map(|text| domains(&text))
        .unwrap_or_default()
}

/// Observations for local wireless interfaces with capture-safe names.
pub fn inventory() -> Result<Vec<WirelessInterface>, String> {
    if !cfg!(target_os = "linux") {
        return Err("Wireless inventory requires Linux".into());
    }
    interfaces(&[])
}

fn interfaces(radios: &[WirelessPhy]) -> Result<Vec<WirelessInterface>, String> {
    let entries = fs::read_dir("/sys/class/net").map_err(|e| e.to_string())?;
    let mut devices = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let path = entry.path();
        if !valid_name(&name) || name.starts_with('-') || !wireless(&path) {
            continue;
        }
        if devices.len() >= 64 {
            return Err("Wireless inventory exceeds 64 interfaces".into());
        }
        let phy_index = attribute(&path.join("phy80211/index")).and_then(|v| v.parse().ok());
        let monitor_supported = fs::read_link(path.join("phy80211"))
            .ok()
            .and_then(|target| {
                let phy = target.file_name()?.to_str()?;
                if !valid_name(phy) || phy.starts_with('-') {
                    return None;
                }
                if let Some(radio) = radios.iter().find(|r| r.name == phy) {
                    return radio.monitor_supported;
                }
                supported(&iw(&["phy", phy, "info"])?)
            });
        let promiscuous_flag = attribute(&path.join("flags"))
            .and_then(|v| u32::from_str_radix(v.strip_prefix("0x")?, 16).ok())
            .map(|flags| flags & 0x100 != 0);
        devices.push(WirelessInterface {
            info: query(&name),
            driver: driver(&path),
            operstate: operstate(&path),
            name: display_name(&name).to_owned(),
            phy_index,
            monitor_supported,
            promiscuous_flag,
        });
    }
    devices.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(devices)
}

fn show(value: Option<impl ToString>) -> String {
    value.map_or_else(|| "unknown".into(), |v| v.to_string())
}

/// Effective CAP_NET_RAW on the calling thread, not a permission probe.
pub fn effective_net_raw() -> Option<bool> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let status = attribute(Path::new("/proc/thread-self/status"))?;
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))?;
    Some(u64::from_str_radix(mask.trim(), 16).ok()? & (1 << 13) != 0)
}

fn display_name(name: &str) -> &str {
    if name
        .as_bytes()
        .windows(12)
        .any(|w| w.iter().all(u8::is_ascii_hexdigit))
    {
        "[redacted]"
    } else {
        name
    }
}

pub fn summary() -> String {
    if !cfg!(target_os = "linux") {
        return "Wireless inventory requires Linux".into();
    }
    let mut out = format!(
        "Effective CAP_NET_RAW={}; capture permission unverified; DLT unknown until open (monitor: 105/127). IFF_PROMISC is independent of monitor mode.",
        show(effective_net_raw())
    );
    let domains = regulatory_domains();
    if domains.is_empty() {
        out.push_str("\nRegulatory domain unknown");
    }
    for domain in domains {
        let scope = domain
            .phy_index
            .map_or_else(|| "global".to_owned(), |i| format!("phy#{i}"));
        let _ = write!(
            out,
            "\nRegulatory {scope} country={} dfs={} self_managed={}",
            domain.country,
            show(domain.dfs),
            domain.self_managed
        );
    }
    let radios = phys().unwrap_or_else(|e| {
        let _ = write!(out, "\nPHY inventory unavailable: {e}");
        Vec::new()
    });
    if radios.is_empty() {
        out.push_str("\nNo PHY metadata visible in sysfs.");
    }
    for radio in &radios {
        let _ = write!(
            out,
            "\n{} phy_index={} driver={} monitor_supported={} frequencies (MHz [channel]):",
            radio.name,
            show(radio.index),
            show(radio.driver.as_ref()),
            show(radio.monitor_supported)
        );
        if radio.frequencies.is_empty() {
            out.push_str(" unknown");
        }
        for f in &radio.frequencies {
            let _ = write!(
                out,
                " {} [{}]{}",
                f.mhz,
                f.channel,
                if f.disabled { " (disabled)" } else { "" }
            );
        }
    }
    let devices = match interfaces(&radios) {
        Ok(v) => v,
        Err(e) => return format!("{out}\nInterface inventory unavailable: {e}"),
    };
    if devices.is_empty() {
        out.push_str("\nNo supported wireless interfaces visible in sysfs.");
    }
    for d in devices {
        let _ = write!(
            out,
            "\n{} driver={} operstate={} phy_index={} mode={:?} IFF_PROMISC={} channel={} frequency_MHz={} monitor_supported={}",
            d.name,
            show(d.driver),
            show(d.operstate),
            show(d.phy_index),
            d.info.mode,
            show(d.promiscuous_flag),
            show(d.info.channel),
            show(d.info.frequency_mhz),
            show(d.monitor_supported)
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regulatory_scopes_are_separate() {
        let rows = domains(
            "global\ncountry 00: DFS-UNSET\nphy#4 (self-managed)\ncountry US: DFS-FCC\nphy#bad\ncountry XX: synthetic\nphy#5\ncountry GB: private",
        );
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].phy_index, None);
        assert_eq!(rows[0].country, "00");
        assert_eq!(rows[1].phy_index, Some(4));
        assert!(rows[1].self_managed);
        assert_eq!(rows[1].dfs.as_deref(), Some("DFS-FCC"));
        assert_eq!(rows[2].dfs, None);
        assert_eq!(display_name("wlx020000000001"), "[redacted]");
        assert_eq!(display_name("wlan0"), "wlan0");
    }

    #[cfg(unix)]
    #[test]
    fn standalone_phy_and_sysfs_metadata() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("phy7");
        fs::create_dir_all(path.join("device")).unwrap();
        fs::write(path.join("index"), "7\n").unwrap();
        std::os::unix::fs::symlink("../../drivers/test_drv", path.join("device/driver")).unwrap();
        let radios = discover(root.path(), |name| {
            assert_eq!(name, "phy7");
            Some("Wiphy phy7\nFrequencies:\n * 2412 MHz [1] (20.0 dBm)\n * 5180 MHz [36] (disabled)\n * invalid MHz [5]\nOther:\n * 5200 MHz [40]\nssid private\naddr 02:00:00:00:00:01\npeer synthetic".into())
        }).unwrap();
        assert_eq!(
            radios,
            vec![WirelessPhy {
                name: "phy7".into(),
                index: Some(7),
                driver: Some("test_drv".into()),
                monitor_supported: None,
                frequencies: vec![
                    Frequency {
                        mhz: 2412,
                        channel: 1,
                        disabled: false
                    },
                    Frequency {
                        mhz: 5180,
                        channel: 36,
                        disabled: true
                    }
                ]
            }]
        );
        fs::write(path.join("operstate"), "dormant\n").unwrap();
        assert_eq!(operstate(&path).as_deref(), Some("dormant"));
        fs::write(path.join("operstate"), "private").unwrap();
        assert_eq!(operstate(&path), None);
    }

    #[test]
    fn local_metadata_only() {
        let text = "Interface test0\n\tssid synthetic\n\ttype managed\n\tchannel 36 (5180 MHz), width: 20 MHz\n";
        assert_eq!(
            device_info("test0", text),
            DeviceInfo {
                mode: Mode::Managed,
                channel: Some(36),
                frequency_mhz: Some(5180)
            }
        );
        assert_eq!(device_info("other", text), DeviceInfo::default());
        assert_eq!(
            device_info("test0", &format!("{text}type monitor")),
            DeviceInfo::default()
        );
        assert_eq!(
            device_info("test0", "Interface test0\ntype monitor").mode,
            Mode::Monitor
        );
    }

    #[test]
    fn capabilities_are_section_specific() {
        assert_eq!(
            supported("Supported interface modes:\n * managed\nOther:\n * monitor"),
            Some(false)
        );
        assert_eq!(
            supported("Supported interface modes:\n * monitor"),
            Some(true)
        );
        assert_eq!(supported(" * monitor"), None);
        assert!(bounded(std::io::repeat(0)).is_none());
    }
}
