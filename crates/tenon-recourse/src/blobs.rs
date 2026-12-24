//! Content-addressed snapshots under `.tenon/blobs/<sha256>`.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tenon_protocol::canonical::sha256_hex;

#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("snapshot store: {0}")]
    Io(#[from] io::Error),
    #[error("the file is {size} bytes, over max_snapshot_bytes ({max})")]
    TooLarge { size: u64, max: u64 },
    #[error("the snapshot store is full (max_blob_bytes is {max})")]
    QuotaFull { max: u64 },
    #[error("snapshot {0} is missing or damaged")]
    Damaged(String),
}

#[derive(Debug, Clone)]
pub struct BlobStore {
    dir: PathBuf,
    max_file: u64,
    quota: u64,
}

/// Writes a whole file or nothing: a new file beside `target` is renamed over
/// it. A link planted at `target` is replaced, never written through. `mode` is
/// the Unix permission bits, or on Windows whether the file is read-only (1).
pub fn write_atomic(target: &Path, bytes: &[u8], mode: Option<u32>) -> io::Result<()> {
    static NUMBER: AtomicU64 = AtomicU64::new(0);
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("the path has no folder"))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let temporary = parent.join(format!(
        ".tenon-tmp-{}-{nanos}-{}",
        std::process::id(),
        NUMBER.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode & 0o7777))?;
        }
        file.sync_all()?;
        drop(file);
        replace(&temporary, target)?;
        if cfg!(windows) && mode == Some(1) {
            let mut permissions = fs::metadata(target)?.permissions();
            permissions.set_readonly(true);
            fs::set_permissions(target, permissions)?;
        }
        Ok(())
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

/// `rename`, which on Windows fails over a read-only file or one a scanner has
/// open for a moment.
fn replace(from: &Path, to: &Path) -> io::Result<()> {
    let mut attempts = 0;
    loop {
        let error = match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(error) => error,
        };
        attempts += 1;
        if !cfg!(windows) || error.kind() != io::ErrorKind::PermissionDenied || attempts > 10 {
            return Err(error);
        }
        clear_readonly(to);
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Only ever called on Windows, where the flag stops renaming and deleting.
pub(crate) fn clear_readonly(path: &Path) {
    if cfg!(windows)
        && let Ok(metadata) = path.symlink_metadata()
        && metadata.is_file()
        && metadata.permissions().readonly()
    {
        let mut permissions = metadata.permissions();
        #[allow(
            clippy::permissions_set_readonly_false,
            reason = "Windows only, where this clears one attribute"
        )]
        permissions.set_readonly(false);
        let _ = fs::set_permissions(path, permissions);
    }
}

/// A file name that is a hash, and so cannot lead anywhere else.
fn is_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl BlobStore {
    /// `max_file` caps one snapshot and `quota` the folder in all.
    pub fn new(dir: PathBuf, max_file: u64, quota: u64) -> Self {
        Self {
            dir,
            max_file,
            quota,
        }
    }

    pub fn max_file(&self) -> u64 {
        self.max_file
    }

    /// Reads a file to snapshot, giving up as soon as it is over the cap.
    pub fn read(&self, path: &Path) -> Result<Vec<u8>, BlobError> {
        let too_large = |size| BlobError::TooLarge {
            size,
            max: self.max_file,
        };
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        if size > self.max_file {
            return Err(too_large(size));
        }
        let mut bytes = Vec::new();
        file.take(self.max_file.saturating_add(1))
            .read_to_end(&mut bytes)?;
        match bytes.len() as u64 {
            // It grew while being read.
            size if size > self.max_file => Err(too_large(size)),
            _ => Ok(bytes),
        }
    }

    /// Stores `bytes` and returns their hash. When the folder is full, blobs
    /// outside `referenced` are deleted to make room.
    pub fn put(&self, bytes: &[u8], referenced: &BTreeSet<String>) -> Result<String, BlobError> {
        let size = bytes.len() as u64;
        if size > self.max_file {
            return Err(BlobError::TooLarge {
                size,
                max: self.max_file,
            });
        }
        let hash = sha256_hex(bytes);
        if self.get(&hash).is_ok() {
            return Ok(hash);
        }
        self.create_dir()?;
        if self.usage()?.saturating_add(size) > self.quota {
            self.prune(referenced)?;
            if self.usage()?.saturating_add(size) > self.quota {
                return Err(BlobError::QuotaFull { max: self.quota });
            }
        }
        write_atomic(&self.dir.join(&hash), bytes, None)?;
        Ok(hash)
    }

    fn create_dir(&self) -> io::Result<()> {
        tenon_protocol::state_dir::create_all(&self.dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    /// The snapshot, checked against its name.
    pub fn get(&self, hash: &str) -> Result<Vec<u8>, BlobError> {
        let damaged = || BlobError::Damaged(hash.to_string());
        if !is_hash(hash) {
            return Err(damaged());
        }
        let bytes = fs::read(self.dir.join(hash)).map_err(|_| damaged())?;
        match sha256_hex(&bytes) == hash {
            true => Ok(bytes),
            false => Err(damaged()),
        }
    }

    fn entries(&self) -> io::Result<Vec<(String, u64)>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut found = Vec::new();
        for entry in entries {
            let entry = entry?;
            // Another proxy may be pruning the same folder.
            if let Ok(metadata) = entry.metadata() {
                found.push((
                    entry.file_name().to_string_lossy().into_owned(),
                    metadata.len(),
                ));
            }
        }
        Ok(found)
    }

    /// Bytes held now.
    pub fn usage(&self) -> io::Result<u64> {
        Ok(self.entries()?.iter().map(|(_, size)| size).sum())
    }

    /// Deletes every blob that is not `referenced`.
    pub fn prune(&self, referenced: &BTreeSet<String>) -> io::Result<()> {
        for (name, _) in self.entries()? {
            if is_hash(&name) && !referenced.contains(&name) {
                match fs::remove_file(self.dir.join(&name)) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
        }
        Ok(())
    }
}
