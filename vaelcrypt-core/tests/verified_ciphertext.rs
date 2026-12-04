#![cfg(target_os = "linux")]

use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::Path};
use vaelcrypt_core::{Error, Publication, VerifiedCiphertextTarget};

fn fixture() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(".vaelcrypt-capability-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(directories::BaseDirs::new().unwrap().home_dir())
        .unwrap()
}

#[test]
fn ciphertext_publisher_refuses_a_late_collision_without_replacing_it() {
    let fixture = fixture();
    let output = fixture.path().join("sample.age");
    let target = VerifiedCiphertextTarget::acquire(&output, &|chain| {
        assert!(!chain.is_empty());
        Ok(())
    })
    .unwrap();
    assert!(matches!(
        target.seal(|stage| {
            stage.write_all(b"synthetic ciphertext")?;
            fs::write(&output, b"late contender")?;
            Ok(())
        }),
        Err(Error::OutputExists)
    ));
    assert_eq!(fs::read(&output).unwrap(), b"late contender");
    assert_eq!(fixture.path().read_dir().unwrap().count(), 1);
}

#[test]
fn changing_the_authorized_parent_never_publishes_to_the_replacement() {
    let fixture = fixture();
    let directory = fixture.path().join("target");
    let renamed = fixture.path().join("renamed");
    let make_directory = || {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
    };
    let mut log = Vec::new();
    let acquire = |path: &Path| VerifiedCiphertextTarget::acquire(path, &|_| Ok(())).unwrap();
    make_directory();
    let output = directory.join("sample.age");
    let acquired = acquire(&output);
    fs::rename(&directory, &renamed).unwrap();
    make_directory();
    assert!(
        acquired
            .seal(|_| {
                log.push("started");
                Ok(())
            })
            .is_err()
    );
    assert!(log.is_empty());
    fs::remove_dir(&renamed).unwrap();
    let acquired = acquire(&output);
    assert!(
        acquired
            .seal(|file| {
                file.write_all(b"synthetic ciphertext")?;
                fs::rename(&directory, &renamed)?;
                std::os::unix::fs::symlink(&renamed, &directory)?;
                Ok(())
            })
            .is_err()
    );
    assert!(!output.exists());
    assert_eq!(renamed.read_dir().unwrap().count(), 0);
    fs::remove_file(&directory).unwrap();
    fs::rename(&renamed, &directory).unwrap();
    assert_eq!(
        acquire(&output)
            .seal(|file| {
                file.write_all(b"synthetic ciphertext")?;
                Ok(())
            })
            .unwrap(),
        Publication::Synced
    );
    assert_eq!(fs::read(output).unwrap(), b"synthetic ciphertext");
}
