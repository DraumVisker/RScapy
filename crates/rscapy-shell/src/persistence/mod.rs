use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::workspace::Workspace;

const SCHEMA_VERSION: u32 = 1;
const MAX_FILE_SIZE: u64 = 160 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct StoredSession<T> {
    version: u32,
    workspace: T,
}

pub fn state_directory() -> io::Result<PathBuf> {
    let directory = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|home| home.is_absolute())
                .map(|home| home.join(".local/state"))
        })
        .ok_or_else(|| io::Error::other("HOME unavailable"))?
        .join("rscapy");

    fs::create_dir_all(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;

    Ok(directory)
}

pub fn session_path(name: &str) -> io::Result<PathBuf> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b"-"[0] || byte == b"_"[0])
    {
        return Err(io::Error::other("Invalid session name"));
    }

    let directory = state_directory()?.join("sessions");

    fs::create_dir_all(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;

    Ok(directory.join(format!("{name}.json")))
}

pub fn save(path: &Path, workspace: &Workspace) -> io::Result<()> {
    workspace.validate().map_err(io::Error::other)?;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));

    fs::create_dir_all(parent)?;

    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;

    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;

    let session = StoredSession {
        version: SCHEMA_VERSION,
        workspace,
    };

    let mut writer = io::BufWriter::new(temporary.as_file_mut());
    serde_json::to_writer(&mut writer, &session).map_err(io::Error::other)?;
    writer.flush()?;
    drop(writer);
    temporary.as_file().sync_all()?;

    temporary.persist(path).map_err(|error| error.error)?;

    File::open(parent)?.sync_all()?;

    Ok(())
}

pub fn load(path: &Path) -> io::Result<Workspace> {
    let file = File::open(path)?;

    if file.metadata()?.len() > MAX_FILE_SIZE {
        return Err(io::Error::other("Session file too large"));
    }

    let mut data = Vec::new();

    file.take(MAX_FILE_SIZE + 1).read_to_end(&mut data)?;

    if data.len() as u64 > MAX_FILE_SIZE {
        return Err(io::Error::other("Session file too large"));
    }

    let session: StoredSession<Workspace> =
        serde_json::from_slice(&data).map_err(io::Error::other)?;

    if session.version != SCHEMA_VERSION {
        return Err(io::Error::other("Unsupported session version"));
    }

    session.workspace.validate().map_err(io::Error::other)?;

    Ok(session.workspace)
}
