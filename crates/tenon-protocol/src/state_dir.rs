//! The gateway's state folder, `.tenon`. Keys, the bridge token and file
//! snapshots live there, none of which belong in a repository.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

const NAME: &str = ".tenon";

/// [`fs::create_dir_all`], which also gives a `.tenon` on the way a
/// `.gitignore` of `*`. An existing one is left alone, and no other folder gets
/// one.
pub fn create_all(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let Some(state) = dir
        .ancestors()
        .find(|a| a.file_name().is_some_and(|name| name == NAME))
    else {
        return Ok(());
    };
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    match options.open(state.join(".gitignore")) {
        Ok(mut file) => file.write_all(b"*\n"),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}
