//! What is on disk now, compared with what the agent left there.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

/// The state of a path that does not exist.
pub const DELETED: &str = "deleted";
pub const DIRECTORY: &str = "dir";
/// A link, pipe or device: never read and never restored over.
pub const OTHER: &str = "not a regular file";

/// The SHA-256 of the file at `path`, or one of the words above.
pub fn state_of(path: &Path) -> io::Result<String> {
    let kind = match path.symlink_metadata() {
        Ok(metadata) => metadata.file_type(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(DELETED.into()),
        Err(e) => return Err(e),
    };
    if kind.is_dir() {
        return Ok(DIRECTORY.into());
    }
    // Opening a pipe would block for ever.
    if !kind.is_file() {
        return Ok(OTHER.into());
    }
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(hex::encode(hash.finalize()));
        }
        hash.update(&buffer[..read]);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{path}` changed since the agent wrote it: expected {expected}, found {current}")]
pub struct ConflictError {
    pub path: String,
    pub expected: String,
    pub current: String,
}

/// `after` is what the call left behind, unknown if it never answered.
pub fn check(path: &str, after: Option<&str>, current: &str) -> Result<(), ConflictError> {
    if after == Some(current) {
        return Ok(());
    }
    Err(ConflictError {
        path: path.to_string(),
        expected: after.unwrap_or("unknown (the call never answered)").into(),
        current: current.into(),
    })
}
