use rhai::{Dynamic, Engine, EvalAltResult};
use rscapy_packet::standard::catalog::Catalog;
use rscapy_pcap::collection::CaptureCollection;
use std::sync::{Arc, Mutex};

enum Grant {
    File(String),
    Packets,
}

enum Input {
    File(String),
    Packets(CaptureCollection),
}

#[derive(Default)]
pub struct ViewerPermission(Arc<Mutex<Option<Grant>>>);

pub(crate) struct SubmissionGrant<'a>(&'a ViewerPermission);

impl Drop for SubmissionGrant<'_> {
    fn drop(&mut self) {
        self.0.revoke();
    }
}

impl ViewerPermission {
    pub(crate) fn revoke_on_exit(&self) -> SubmissionGrant<'_> {
        SubmissionGrant(self)
    }
    pub fn authorize_once(&self, path: &str) {
        if let Ok(mut grant) = self.0.lock() {
            *grant = Some(Grant::File(path.to_owned()));
        }
    }

    /// Allow a trusted submission to show one in-memory capture. Replaces any file grant.
    pub fn authorize_packets_once(&self) {
        if let Ok(mut grant) = self.0.lock() {
            *grant = Some(Grant::Packets);
        }
    }

    pub fn revoke(&self) {
        if let Ok(mut grant) = self.0.lock() {
            *grant = None;
        }
    }
}

/// The host retains the grant handle. Dropping it leaves the engine denied.
pub fn register(engine: &mut Engine) -> ViewerPermission {
    install(engine, open_viewer)
}

impl Drop for ViewerPermission {
    fn drop(&mut self) {
        self.revoke();
    }
}

fn collection(value: Dynamic) -> Result<CaptureCollection, Box<EvalAltResult>> {
    let capture = if value.is::<CaptureCollection>() {
        value.cast::<CaptureCollection>()
    } else {
        let catalog = Catalog::current()?;
        let mut capture = CaptureCollection::default();
        for packet in crate::packet_list::NativePacketList::from_input(value)? {
            capture.push(crate::capture_api::record(&packet, &catalog)?)?;
        }
        capture
    };
    if capture.is_empty() {
        return Err("Cannot view an empty capture".into());
    }
    Ok(capture)
}

fn install(engine: &mut Engine, open: fn(Input) -> Result<(), String>) -> ViewerPermission {
    let permission = ViewerPermission::default();
    let grants = Arc::clone(&permission.0);
    engine.register_fn(
        "wireshark",
        move |value: Dynamic| -> Result<(), Box<EvalAltResult>> {
            // Consume before conversion, validation or launching the child.
            let grant = grants.lock().ok().and_then(|mut slot| slot.take());
            const DENIED: &str = "wireshark requires one-shot host authorization for this input";
            let input = match grant {
                Some(Grant::File(path)) if value.is_string() => {
                    if value.into_string().as_deref() != Ok(path.as_str()) {
                        return Err(DENIED.into());
                    }
                    Input::File(path)
                }
                Some(Grant::Packets) if !value.is_string() => Input::Packets(collection(value)?),
                _ => return Err(DENIED.into()),
            };
            open(input).map_err(Into::into)
        },
    );
    permission
}

#[cfg(not(target_os = "linux"))]
fn open_viewer(_: Input) -> Result<(), String> {
    Err("Wireshark privilege checks require Linux".into())
}

#[cfg(target_os = "linux")]
use linux::open_viewer;

#[cfg(target_os = "linux")]
mod linux {
    use super::{CaptureCollection, Catalog, Input};
    use rscapy_pcap::stream::CaptureStream;
    use std::{
        fs::{self, File, OpenOptions},
        io::{self, Read, Seek},
        os::unix::{
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawFd,
        },
        path::Path,
        process::{Command, Stdio},
    };

    const MAX_BYTES: u64 = 32 * 1024 * 1024;
    const VIEWER: &str = "/usr/bin/wireshark";

    fn unprivileged(status: &str) -> bool {
        let field = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .map(str::trim)
        };
        ["Uid:", "Gid:"].iter().all(|key| {
            let Some(ids) = field(key) else { return false };
            let mut ids = ids.split_whitespace();
            let Some(first) = ids.next() else {
                return false;
            };
            first.parse::<u32>().is_ok_and(|id| id != 0)
                && ids.clone().count() == 3
                && ids.all(|id| id == first)
        }) && field("Groups:").is_some_and(|groups| {
            groups
                .split_whitespace()
                .all(|g| g.parse::<u32>().is_ok_and(|id| id != 0))
        }) && ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"]
            .iter()
            .all(|key| field(key).is_some_and(|v| u64::from_str_radix(v, 16) == Ok(0)))
    }

    fn snapshot(path: &str) -> io::Result<File> {
        let path = Path::new(path);
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if !(ext.eq_ignore_ascii_case("pcap") || ext.eq_ignore_ascii_case("pcapng"))
            || !path.symlink_metadata()?.is_file()
        {
            return Err(io::Error::other("expected a regular .pcap or .pcapng file"));
        }
        // Linux O_NOFOLLOW | O_NONBLOCK: a replacement FIFO must not stall the host.
        let mut input = OpenOptions::new()
            .read(true)
            .custom_flags(0o400000 | 0o4000)
            .open(path)?;
        let meta = input.metadata()?;
        if !meta.is_file() || !(24..=MAX_BYTES).contains(&meta.len()) {
            return Err(io::Error::other("invalid capture type or size"));
        }
        let mut copy = anonymous()?;
        if io::copy(&mut input.by_ref().take(MAX_BYTES + 1), &mut copy)? != meta.len() {
            return Err(io::Error::other("capture size changed"));
        }
        validate_snapshot(copy)
    }

    fn anonymous() -> io::Result<File> {
        // Anonymous O_TMPFILE: no user-controlled filename reaches the child.
        OpenOptions::new()
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(0o20200000)
            .open("/tmp")
    }

    fn packet_snapshot(capture: &CaptureCollection) -> io::Result<File> {
        let catalog = Catalog::current().map_err(io::Error::other)?;
        let mut copy = anonymous()?;
        capture
            .write_pcapng_to(&mut copy, catalog.link_types())
            .map_err(io::Error::other)?;
        validate_snapshot(copy)
    }

    fn validate_snapshot(mut copy: File) -> io::Result<File> {
        if !(24..=MAX_BYTES).contains(&copy.metadata()?.len()) {
            return Err(io::Error::other("invalid capture size"));
        }
        copy.rewind()?;
        let mut magic = [0; 4];
        copy.read_exact(&mut magic)?;
        if !matches!(
            u32::from_be_bytes(magic),
            0xa1b2c3d4 | 0xd4c3b2a1 | 0xa1b23c4d | 0x4d3cb2a1 | 0x0a0d0d0a
        ) {
            return Err(io::Error::other("invalid capture signature"));
        }
        // Close the writable descriptor before validating the snapshot handed to stdin.
        let snapshot = File::open(format!("/proc/self/fd/{}", copy.as_raw_fd()))?;
        drop(copy);
        let fd = format!("/proc/self/fd/{}", snapshot.as_raw_fd());
        let records = CaptureStream::open(Path::new(&fd), usize::MAX, MAX_BYTES as usize)
            .map_err(io::Error::other)?;
        for record in records {
            record.map_err(io::Error::other)?;
        }
        Ok(snapshot)
    }

    pub(super) fn open_viewer(input: Input) -> Result<(), String> {
        let status = fs::read_to_string("/proc/thread-self/status").map_err(|e| e.to_string())?;
        if !unprivileged(&status) {
            return Err("privileged viewer execution denied".into());
        }
        let binary =
            fs::symlink_metadata(VIEWER).map_err(|e| format!("Wireshark unavailable: {e}"))?;
        if !binary.is_file() || binary.uid() != 0 || binary.mode() & 0o6022 != 0 {
            return Err("unsafe Wireshark executable".into());
        }
        let capture = match input {
            Input::File(path) => snapshot(&path),
            Input::Packets(capture) => packet_snapshot(&capture),
        }
        .map_err(|e| format!("invalid offline capture: {e}"))?;
        let mut command = Command::new(VIEWER);
        command
            .args(["-n", "-r", "/proc/self/fd/0"])
            .stdin(capture)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .current_dir("/")
            .env_clear();
        for key in [
            "HOME",
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "XAUTHORITY",
            "LANG",
        ] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        let status = command
            .status()
            .map_err(|e| format!("Wireshark launch or wait failed: {e}"))?;
        if !status.success() {
            return Err(format!("Wireshark failed: {status}"));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        include!("analyzer_linux_tests.rs");
    }
}

#[cfg(test)]
#[path = "analyzer_tests.rs"]
mod tests;
