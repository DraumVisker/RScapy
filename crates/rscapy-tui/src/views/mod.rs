use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub const MAX_HISTORY: usize = 256;
pub const MAX_BLOCK_SIZE: usize = 64 * 1024;
const MAX_HISTORY_FILE: u64 = 32 * 1024 * 1024;

pub fn load_history(path: &Path) -> io::Result<Vec<String>> {
    if !path.exists() {
        return Ok(Vec::new());
    }

    let file = File::open(path)?;
    let mut data = Vec::new();

    file.take(MAX_HISTORY_FILE + 1).read_to_end(&mut data)?;

    if data.len() as u64 > MAX_HISTORY_FILE {
        return Err(io::Error::other("History file too large"));
    }

    let history: Vec<String> = serde_json::from_slice(&data).map_err(io::Error::other)?;

    if history.len() > MAX_HISTORY || history.iter().any(|entry| entry.len() > MAX_BLOCK_SIZE) {
        return Err(io::Error::other("Invalid history limits"));
    }

    Ok(history)
}

pub fn save_history(path: &Path, history: &[String]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("Invalid history path"))?;

    fs::create_dir_all(parent)?;

    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;

    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;

    serde_json::to_writer(temporary.as_file_mut(), history).map_err(io::Error::other)?;

    temporary.flush()?;
    temporary.as_file().sync_all()?;

    temporary.persist(path).map_err(|error| error.error)?;

    File::open(parent)?.sync_all()?;

    Ok(())
}

pub fn push_history(history: &mut Vec<String>, block: String) {
    if block.is_empty() || block.len() > MAX_BLOCK_SIZE {
        return;
    }

    if history.last() == Some(&block) {
        return;
    }

    history.push(block);

    while history.len() > MAX_HISTORY {
        history.remove(0);
    }
}
