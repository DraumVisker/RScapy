//! Read-only runtime observations; never serialized into a profile.
use std::io::Read;

pub const KEYS: &[&str] = &[
    "version", "ifaces", "layers", "commands", "route", "route6", "wireless",
];

pub fn help(key: &str) -> Option<String> {
    let (category, description) = match key {
        "version" => ("system", "Cargo package version"),
        "ifaces" => ("network", "Linux interface names in index order"),
        "layers" => ("protocols", "Registered protocol identifiers"),
        "commands" => ("scripting", "Callable API signatures and descriptions"),
        "route" => ("routing", "Linux IPv4 kernel routes in procfs format"),
        "route6" => ("routing", "Linux IPv6 kernel routes in procfs format"),
        "wireless" => (
            "wireless",
            "Read-only local PHY, channel and interface observations",
        ),
        _ => return None,
    };
    Some(format!(
        "{key} (category: {category}, String, read-only, source: runtime, default: dynamic) — {description}"
    ))
}

fn routes(path: &str) -> Result<String, String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(65537).read_to_string(&mut text))
        .map_err(|e| e.to_string())?;
    if text.len() > 65536 {
        return Err("Route table exceeds 64 KiB".into());
    }
    Ok(text)
}

pub fn get(key: &str) -> Option<String> {
    let value = match key {
        "version" => Ok(env!("CARGO_PKG_VERSION").to_owned()),
        #[cfg(target_os = "linux")]
        "ifaces" => rscapy_io::interface::system_names().map(|names| names.join("\n")),
        #[cfg(not(target_os = "linux"))]
        "ifaces" => Err("Linux only".into()),
        "layers" => rscapy_packet::standard::unified::registry().map(|registry| {
            registry
                .list()
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        }),
        "commands" => crate::api_inventory::callable(),
        "route" => routes("/proc/net/route"),
        "route6" => routes("/proc/net/ipv6_route"),
        "wireless" => Ok(rscapy_pcap::wireless::summary()),
        _ => return None,
    };
    Some(value.unwrap_or_else(|e| format!("Unavailable: {e}")))
}
