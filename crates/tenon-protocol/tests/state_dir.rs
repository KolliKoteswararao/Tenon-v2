//! `.tenon` holds keys, the bridge token and file snapshots, so it keeps itself
//! out of the user's repository.

use std::fs;

use tenon_protocol::state_dir;

#[test]
fn a_new_state_folder_ignores_itself() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join(".tenon");
    state_dir::create_all(&state).unwrap();
    assert_eq!(fs::read_to_string(state.join(".gitignore")).unwrap(), "*\n");
}

#[test]
fn creating_a_folder_inside_it_marks_the_state_folder_itself() {
    let dir = tempfile::tempdir().unwrap();
    let blobs = dir.path().join(".tenon").join("blobs");
    state_dir::create_all(&blobs).unwrap();
    assert!(dir.path().join(".tenon").join(".gitignore").is_file());
    assert!(!blobs.join(".gitignore").exists());
}

#[test]
fn an_existing_ignore_file_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join(".tenon");
    fs::create_dir(&state).unwrap();
    fs::write(state.join(".gitignore"), "blobs/\n").unwrap();
    state_dir::create_all(&state).unwrap();
    assert_eq!(
        fs::read_to_string(state.join(".gitignore")).unwrap(),
        "blobs/\n"
    );
}

/// A key kept elsewhere must never get a project ignored wholesale.
#[test]
fn no_other_folder_gets_one() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    state_dir::create_all(&keys).unwrap();
    assert!(keys.is_dir());
    assert!(!keys.join(".gitignore").exists());
    assert!(!dir.path().join(".gitignore").exists());
}
