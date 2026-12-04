#![cfg(any(
    target_os = "linux",
    all(target_os = "macos", feature = "experimental-private-output")
))]

use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    process::Command,
};
use vaelcrypt_core::{Error, KeyKind, generate_identity_unnamed, write_new_unnamed_file};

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

    let dangling = dir.path().join("dangling");
    let absent = dir.path().join("must-not-exist");
    let result = write_new_unnamed_file(&dangling, |output| {
        output.write_all(b"unpublished fixture")?;
        symlink(&absent, &dangling)?;
        Ok(())
    });
    assert!(matches!(result, Err(Error::OutputExists)));
    assert!(dangling.symlink_metadata().unwrap().is_symlink());
    assert!(!absent.exists());
}

#[test]
fn directory_spelling_does_not_publish_to_a_different_path() {
    let dir = tempfile::tempdir().unwrap();
    for suffix in ["/", "//", "/.", "/./", "/.."] {
        let mut raw = dir.path().join("new").into_os_string();
        raw.push(suffix);
        let requested = PathBuf::from(raw);
        let invalid_path = |result| matches!(result, Error::Io(error) if error.kind() == io::ErrorKind::InvalidInput);
        assert!(invalid_path(
            write_new_unnamed_file(&requested, |_| panic!("writer must not run")).unwrap_err()
        ));
        assert!(invalid_path(
            generate_identity_unnamed(&requested, KeyKind::Age).unwrap_err()
        ));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

#[test]
fn symlink_and_world_writable_ancestors_are_rejected_before_writing() {
    let dir = tempfile::tempdir().unwrap();
    let actual = dir.path().join("actual");
    fs::create_dir(&actual).unwrap();
    let alias = dir.path().join("alias");
    symlink(&actual, &alias).unwrap();
    assert!(matches!(
        write_new_unnamed_file(&alias.join("private"), |_| panic!("writer ran")),
        Err(Error::PrivateOutputUntrustedParent)
    ));
    let child = actual.join("child");
    fs::create_dir(&child).unwrap();
    fs::set_permissions(&actual, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        write_new_unnamed_file(&child.join("private"), |_| panic!("writer ran")),
        Err(Error::PrivateOutputUntrustedParent)
    ));
    assert_eq!(fs::read_dir(&child).unwrap().count(), 0);
    fs::set_permissions(&actual, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn parent_substitution_after_writing_prevents_publication_at_either_path() {
    let dir = tempfile::tempdir().unwrap();
    let ancestor = dir.path().join("selected");
    let parent = ancestor.join("parent");
    fs::create_dir_all(&parent).unwrap();
    let relocated = dir.path().join("original");
    let path = parent.join("private");
    let result = write_new_unnamed_file(&path, |file| {
        file.write_all(b"unpublished fixture")?;
        fs::rename(&ancestor, &relocated)?;
        fs::create_dir_all(&parent)?;
        Ok(())
    });
    assert!(matches!(result, Err(Error::PrivateOutputUntrustedParent)));
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
    assert_eq!(fs::read_dir(relocated.join("parent")).unwrap().count(), 0);
}

#[test]
fn published_private_output_has_mode_0600_even_under_a_restrictive_umask() {
    const OUTPUT: &str = "VAELCRYPT_TEST_PRIVATE_OUTPUT";
    if let Some(path) = std::env::var_os(OUTPUT) {
        write_new_unnamed_file(&PathBuf::from(path), |file| {
            file.write_all(b"private fixture")?;
            Ok(())
        })
        .unwrap();
        return;
    }

    // Isolate the process-wide umask from the parallel test harness.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("published");
    let status = Command::new("sh")
        .args(["-c", "umask 0777; exec \"$@\"", "sh"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "published_private_output_has_mode_0600_even_under_a_restrictive_umask",
        ])
        .env(OUTPUT, &path)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read(&path).unwrap(), b"private fixture");
}

#[cfg(target_os = "macos")]
#[test]
fn parent_with_extended_acl_is_rejected_before_plaintext_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let status = Command::new("/bin/chmod")
        .args(["+a", "everyone allow read,file_inherit"])
        .arg(dir.path())
        .status()
        .unwrap();
    assert!(status.success());
    assert!(matches!(
        write_new_unnamed_file(&dir.path().join("plaintext"), |_| panic!("writer ran")),
        Err(Error::PrivateOutputMacDestination)
    ));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[cfg(target_os = "macos")]
#[test]
fn newly_added_inheritable_acl_prevents_publication() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("plaintext");
    let result = write_new_unnamed_file(&output, |file| {
        file.write_all(b"never publish")?;
        assert!(
            Command::new("/bin/chmod")
                .args(["+a", "everyone allow read,file_inherit"])
                .arg(dir.path())
                .status()?
                .success()
        );
        Ok(())
    });
    assert!(matches!(result, Err(Error::PrivateOutputMacDestination)));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}
