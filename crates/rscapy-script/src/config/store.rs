use super::{
    Document,
    format::{self, LIMIT, Parsed},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Version {
    primary: Option<Vec<u8>>,
    backup: Option<Vec<u8>>,
    recovered: bool,
    pub repair: bool,
}

fn error(e: io::Error) -> String {
    format!("Configuration storage: {e}")
}

fn directory(dir: &Path, create: bool) -> Result<bool, String> {
    if dir.as_os_str().is_empty() {
        return Err("Empty configuration directory".into());
    }
    for path in dir.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match fs::symlink_metadata(path) {
            Ok(m) if m.is_dir() => (),
            Ok(_) => return Err("Configuration path contains a symlink or non-directory".into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(error(e)),
        }
    }
    if !dir.try_exists().map_err(error)? {
        if !create {
            return Ok(false);
        }
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir).map_err(error)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::symlink_metadata(dir)
            .map_err(error)?
            .permissions()
            .mode()
            & 0o022
            != 0
        {
            return Err("Configuration directory is writable by other users".into());
        }
    }
    Ok(true)
}

fn inspect(path: &Path) -> Result<bool, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(error(e)),
    };
    if !meta.is_file() || meta.len() > LIMIT as u64 {
        return Err("Unsafe or oversized configuration file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 || meta.mode() & 0o022 != 0 {
            return Err("Unsafe configuration links or permissions".into());
        }
    }
    Ok(true)
}

fn options() -> OpenOptions {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts
}
fn lock(dir: &Path) -> Result<File, String> {
    let path = dir.join("config.lock");
    inspect(&path)?;
    let file = options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(error)?;
    file.try_lock()
        .map_err(|e| format!("Configuration lock unavailable: {e}"))?;
    Ok(file)
}
fn read(path: &Path) -> Result<Option<Vec<u8>>, String> {
    if !inspect(path)? {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    options()
        .open(path)
        .map_err(error)?
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(error)?;
    if bytes.len() > LIMIT {
        return Err("Configuration exceeds 64 KiB".into());
    }
    Ok(Some(bytes))
}
fn decode(bytes: &[u8], source: &'static str) -> Result<Parsed, String> {
    format::parse(
        std::str::from_utf8(bytes).map_err(|_| "Invalid configuration UTF-8")?,
        source,
    )
}

pub(super) fn load(dir: &Path) -> Result<(Parsed, Version, String), String> {
    let mut version = Version::default();
    if !directory(dir, false)? {
        return Ok((Parsed::default(), version, String::new()));
    }
    let _guard = lock(dir)?;
    version.primary = read(&dir.join("config.toml"))?;
    version.backup = read(&dir.join("config.toml.bak"))?;
    let result = version
        .primary
        .as_deref()
        .map(|bytes| decode(bytes, "file"));
    if matches!(&result, Some(Err(e)) if e == format::UNSUPPORTED) {
        return Err(format::UNSUPPORTED.into());
    }
    if let Some(Ok(parsed)) = result {
        version.repair = parsed.migrated;
        return Ok((parsed, version, String::new()));
    }
    if let Some(bytes) = &version.backup {
        let parsed = decode(bytes, "backup")?;
        version.recovered = true;
        version.repair = true;
        return Ok((
            parsed,
            version,
            "Configuration missing or invalid; recovered backup".into(),
        ));
    }
    if let Some(Err(e)) = result {
        return Err(e);
    }
    Ok((Parsed::default(), version, String::new()))
}

fn replace(dir: &Path, name: &str, data: &[u8]) -> Result<(), String> {
    let temp = dir.join(format!(".config-{:016x}.tmp", fastrand::u64(..)));
    let mut file = options()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(error)?;
    let result = (|| {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, dir.join(name))
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result.map_err(error)?;
    #[cfg(unix)]
    File::open(dir).and_then(|d| d.sync_all()).map_err(error)?;
    Ok(())
}

pub(super) fn save(
    dir: &Path,
    version: &Version,
    document: &Document,
    saved: &Document,
) -> Result<Version, String> {
    directory(dir, true)?;
    let _guard = lock(dir)?;
    let primary = read(&dir.join("config.toml"))?;
    let backup = read(&dir.join("config.toml.bak"))?;
    if primary != version.primary || backup != version.backup {
        return Err("Configuration changed on disk; load before saving".into());
    }
    // Preserve user formatting and the last distinct backup on a clean save.
    // A first save, migration or recovery still needs to write the primary.
    if primary.is_some() && !version.repair && document == saved {
        return Ok(Version {
            primary,
            backup,
            ..Version::default()
        });
    }
    let text = format::encode(document);
    let mut next_backup = backup;
    if let Some(bytes) = primary
        && !version.recovered
    {
        decode(&bytes, "file")?;
        replace(dir, "config.toml.bak", &bytes)?;
        next_backup = Some(bytes);
    }
    replace(dir, "config.toml", text.as_bytes())?;
    Ok(Version {
        primary: Some(text.into_bytes()),
        backup: next_backup,
        ..Version::default()
    })
}
