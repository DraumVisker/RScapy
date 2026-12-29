use std::{io, path::Path};

use tempfile::NamedTempFile;

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub(crate) fn stage(path: &Path) -> Result<NamedTempFile, String> {
    NamedTempFile::new_in(parent(path)).map_err(|error| error.to_string())
}

pub(crate) fn publish(file: NamedTempFile, path: &Path) -> Result<(), String> {
    file.as_file()
        .sync_all()
        .map_err(|error| error.to_string())?;
    file.persist_noclobber(path).map_err(|error| {
        if error.error.kind() == io::ErrorKind::AlreadyExists {
            "Destination already exists".to_string()
        } else {
            error.error.to_string()
        }
    })?;
    Ok(())
}

/// Publish an offline report with the same private staging and no-clobber
/// semantics as capture exports. Never leave a partial destination file.
pub fn write_report(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut file = stage(path)?;
    file.write_all(bytes).map_err(|e| e.to_string())?;
    publish(file, path)
}

/// Convert through libpcap's nanosecond handle so that sub-microsecond
/// intervals survive. Classic PCAP has no per-packet interface identifiers.
pub fn convert_to_pcap(source: &Path, destination: &Path) -> Result<usize, String> {
    if destination.is_symlink() || destination.try_exists().map_err(|e| e.to_string())? {
        return Err("Destination already exists".into());
    }

    let mut capture = pcap::Capture::from_file_with_precision(source, pcap::Precision::Nano)
        .map_err(|error| error.to_string())?;

    // libpcap reopens the file by name, so isolate it in a private directory.
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let directory = builder
        .tempdir_in(parent(destination))
        .map_err(|error| error.to_string())?;
    let temporary = NamedTempFile::new_in(directory.path()).map_err(|e| e.to_string())?;
    let mut output = capture
        .savefile(temporary.path())
        .map_err(|error| error.to_string())?;

    let mut count = 0usize;

    loop {
        match capture.next_packet() {
            Ok(packet) => {
                if !(0..1_000_000_000).contains(&packet.header.ts.tv_usec) {
                    return Err("Invalid PCAP nanosecond timestamp".into());
                }
                output.write(&packet);
                count = count.saturating_add(1);
            }

            Err(pcap::Error::NoMorePackets) => break,

            Err(error) => return Err(error.to_string()),
        }
    }

    output.flush().map_err(|error| error.to_string())?;

    drop(output);
    publish(temporary, destination)?;
    Ok(count)
}
