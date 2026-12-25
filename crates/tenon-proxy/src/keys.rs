//! Secret key files: one hex seed, readable by its owner only.

use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

use tenon_protocol::crypto::Keypair;

pub fn load(path: &Path) -> Result<Keypair, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("could not read key {}: {e}", path.display()))?;
    Keypair::from_secret_hex(&text).map_err(|e| format!("bad key {}: {e}", path.display()))
}

/// Creates a new key. An existing file is never overwritten.
pub fn create(path: &Path) -> Result<Keypair, String> {
    let failed = |e: std::io::Error| format!("could not write key {}: {e}", path.display());
    if let Some(parent) = path.parent() {
        tenon_protocol::state_dir::create_all(parent).map_err(failed)?;
    }
    let keypair = Keypair::generate().map_err(|e| e.to_string())?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(failed)?;
    writeln!(file, "{}", keypair.secret_hex()).map_err(failed)?;
    Ok(keypair)
}

/// How long a key that another process is still writing is waited for.
const WRITTEN_WITHIN: Duration = Duration::from_secs(2);

/// The key at `path`, made now if there is none. A client starts every server of
/// a project at once, so several proxies can get here together: the one that
/// creates the file wins, and the others use its key.
pub fn load_or_create(path: &Path) -> Result<Keypair, String> {
    if !path.exists() {
        match create(path) {
            Ok(keypair) => return Ok(keypair),
            // Another process created it in the meantime.
            Err(_) if path.exists() => {}
            Err(error) => return Err(error),
        }
    }
    // Its creator may not have filled it in yet.
    let deadline = Instant::now() + WRITTEN_WITHIN;
    loop {
        match load(path) {
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            loaded => return loaded,
        }
    }
}
