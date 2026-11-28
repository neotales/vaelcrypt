#![cfg(target_os = "linux")]

use std::{fs, io::Write, os::unix::fs::symlink};
use vaelcrypt_core::{Error, write_new_unnamed_file};

#[test]
fn plaintext_staging_has_no_name_and_a_late_collision_wins() {
    let dir = tempfile::tempdir().unwrap();
    let destination = dir.path().join("plaintext");
    let unrelated = dir.path().join("unrelated");
    let listed = || fs::read_dir(dir.path()).unwrap().count();

    let result = write_new_unnamed_file(&destination, |output| {
        output.write_all(b"unpublished fixture")?;
        assert_eq!(listed(), 0);
        Err(Error::CredentialMode)
    });
    assert!(matches!(result, Err(Error::CredentialMode)));
    assert_eq!(listed(), 0);

    let result = write_new_unnamed_file(&destination, |output| {
        output.write_all(b"unpublished fixture")?;
        assert_eq!(listed(), 0);
        fs::write(&unrelated, b"unchanged")?;
        symlink(&unrelated, &destination)?;
        Ok(())
    });
    assert!(matches!(result, Err(Error::OutputExists)));
    assert!(destination.symlink_metadata().unwrap().is_symlink());
    assert_eq!(fs::read(&unrelated).unwrap(), b"unchanged");
    assert_eq!(listed(), 2);
}
