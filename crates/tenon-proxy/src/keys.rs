//! Secret key files: one hex seed, readable by its owner only.

use std::io::Write;
use std::path::Path;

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

pub fn load_or_create(path: &Path) -> Result<Keypair, String> {
    if path.exists() {
        load(path)
    } else {
        create(path)
    }
}
