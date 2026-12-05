#![cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
))]

use std::{fs, io::Write, path::Path, sync::Barrier};

use age::secrecy::ExposeSecret;
use vaelcrypt_core::{
    Credentials, Encryption, Error, Identity, NoCallbacks, Publication, VerifiedCiphertextTarget,
    create_archive_to, decrypt, encrypt, is_ciphertext_stage_name,
};

fn fixture() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    builder.prefix("vaelcrypt-native-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let base = std::env::var_os("VAELCRYPT_TEST_PRIVATE_ROOT");
    #[cfg(not(target_os = "linux"))]
    let base = base.expect("set VAELCRYPT_TEST_PRIVATE_ROOT to a private native fixture");
    #[cfg(target_os = "linux")]
    let base = base.unwrap_or_else(|| std::env::home_dir().unwrap().into());
    builder.tempdir_in(base).unwrap()
}

fn committed(result: vaelcrypt_core::Result<Publication>) {
    assert_eq!(
        result.unwrap(),
        if cfg!(windows) {
            Publication::DurabilityUnconfirmed
        } else {
            Publication::Synced
        },
    );
}

#[test]
fn explicitly_created_library_accepts_only_finished_ciphertext_at_its_new_leaf() {
    let fixture = fixture();
    let root = fixture.path().join(if cfg!(windows) {
        "vaelcrypt/data/docs"
    } else {
        "vaelcrypt/docs"
    });
    let output = root.join("result.age");
    assert!(VerifiedCiphertextTarget::acquire(&output, |_| Ok(())).is_err());
    assert!(!root.exists(), "acquisition may not create Documents");
    let reviewed = match VerifiedCiphertextTarget::create_library(&root) {
        Err(Error::LibraryFilesystemUnsupported) if cfg!(target_os = "linux") => {
            // Linux automatic library output intentionally refuses non-Btrfs.
            assert!(!root.exists());
            return;
        }
        result => result.unwrap(),
    };
    assert!(reviewed.metadata().unwrap().is_dir());
    let mut target = VerifiedCiphertextTarget::acquire(&output, |chain| {
        assert!(!chain.is_empty());
        Ok(())
    })
    .unwrap();
    target.require_library_filesystem().unwrap();

    let key = age::x25519::Identity::generate();
    let recipients = [key.to_public().to_string().parse().unwrap()];
    committed(target.seal(|stage| {
        let names: Vec<_> = fs::read_dir(&root)?
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1);
        assert!(is_ciphertext_stage_name(&names[0]));
        assert!(!output.exists());
        encrypt(
            &b"synthetic round trip"[..],
            stage,
            Encryption::Recipients(&recipients),
            false,
        )
    }));
    let identity = Identity::read(key.to_string().expose_secret().as_bytes(), NoCallbacks).unwrap();
    let mut restored = Vec::new();
    decrypt(
        fs::File::open(&output).unwrap(),
        &mut restored,
        Credentials::Identities(&identity),
    )
    .unwrap();
    assert_eq!(restored, b"synthetic round trip");
    assert_eq!(root.read_dir().unwrap().count(), 1);
}

#[test]
fn late_alias_collision_never_replaces_the_existing_object() {
    let fixture = fixture();
    let output = fixture.path().join("Cafe\u{301}.age");
    let composed = fixture.path().join("Café.age");
    let case_variant = fixture.path().join("CAFE\u{301}.AGE");
    for contender in [&output, &composed, &case_variant] {
        let target = VerifiedCiphertextTarget::acquire(&output, |_| Ok(())).unwrap();
        let mut aliases = false;
        let result = target.seal(|stage| {
            stage.write_all(b"synthetic")?;
            fs::write(contender, b"existing")?;
            aliases = output.exists();
            Ok(())
        });
        if aliases {
            assert!(matches!(result, Err(Error::OutputExists)));
        } else {
            committed(result);
            fs::remove_file(&output).unwrap();
        }
        assert_eq!(fs::read(contender).unwrap(), b"existing");
        fs::remove_file(contender).unwrap();
        assert_eq!(fixture.path().read_dir().unwrap().count(), 0);
    }
}

#[test]
fn concurrent_publishers_commit_at_most_once_and_remove_the_loser_stage() {
    let fixture = fixture();
    let output = fixture.path().join("race.age");
    let barrier = Barrier::new(2);
    std::thread::scope(|scope| {
        let publish = |bytes: &[u8]| {
            let target = VerifiedCiphertextTarget::acquire(&output, |_| Ok(()));
            barrier.wait();
            target.and_then(|target| target.seal(|stage| Ok(stage.write_all(bytes)?)))
        };
        let first = scope.spawn(move || publish(b"first"));
        let second = scope.spawn(move || publish(b"second"));
        let (saved, expected) = match (first.join().unwrap(), second.join().unwrap()) {
            (saved @ Ok(_), Err(Error::OutputExists)) => (saved, b"first".as_slice()),
            (Err(Error::OutputExists), saved @ Ok(_)) => (saved, b"second".as_slice()),
            other => panic!("expected one publication and one collision, got {other:?}"),
        };
        committed(saved);
        assert_eq!(fs::read(&output).unwrap(), expected);
    });
    assert_eq!(fixture.path().read_dir().unwrap().count(), 1);
}

#[test]
fn late_policy_rejection_removes_only_the_journaled_stage() {
    let fixture = fixture();
    let outside = fixture.path().join("keep");
    fs::write(&outside, b"existing").unwrap();
    let output = fixture.path().join("result.age");
    let target = VerifiedCiphertextTarget::acquire(&output, |_| {
        if fixture.path().read_dir()?.count() != 1 {
            return Err(Error::LibraryOutputBoundary);
        }
        Ok(())
    })
    .unwrap();
    assert!(matches!(
        target.seal(|stage| Ok(stage.write_all(b"synthetic")?)),
        Err(Error::LibraryOutputBoundary)
    ));
    assert!(!output.exists());
    assert_eq!(fs::read(&outside).unwrap(), b"existing");
    assert_eq!(fixture.path().read_dir().unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn relocated_parent_and_replacement_symlink_do_not_receive_ciphertext() {
    use std::os::unix::fs::{DirBuilderExt, symlink};
    let fixture = fixture();
    let parent = fixture.path().join("chosen");
    let old = fixture.path().join("prior");
    fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
    let output = parent.join("result.age");
    let target = VerifiedCiphertextTarget::acquire(&output, |_| Ok(())).unwrap();
    let result = target.seal(|stage| {
        stage.write_all(b"synthetic")?;
        fs::rename(&parent, &old)?;
        symlink(&old, &parent)?;
        Ok(())
    });
    assert!(result.is_err());
    assert!(output.symlink_metadata().is_err());
    assert_eq!(old.read_dir().unwrap().count(), 0);
    assert!(VerifiedCiphertextTarget::acquire(&output, |_| Ok(())).is_err());
}

#[cfg(windows)]
#[test]
fn retained_parent_blocks_rename_and_a_late_open_file_is_not_overwritten() {
    use std::os::windows::fs::OpenOptionsExt;

    let fixture = fixture();
    let parent = fixture.path().join("chosen");
    fs::create_dir(&parent).unwrap();
    let output = parent.join("result.age");
    let target = VerifiedCiphertextTarget::acquire(&output, |_| Ok(())).unwrap();
    let mut occupied = None;
    let result = target.seal(|stage| {
        stage.write_all(b"synthetic")?;
        assert!(fs::rename(&parent, fixture.path().join("other")).is_err());
        let mut contender = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(&output)?;
        contender.write_all(b"already open")?;
        occupied = Some(contender);
        Ok(())
    });
    drop(occupied);
    assert!(matches!(result, Err(Error::OutputExists)));
    assert_eq!(fs::read(output).unwrap(), b"already open");
    assert_eq!(parent.read_dir().unwrap().count(), 1);
}

#[test]
fn verified_tar_round_trips_a_separate_tree_and_refuses_its_output_parent() {
    let fixture = fixture();
    let tree = fixture.path().join("source");
    fs::create_dir(&tree).unwrap();
    fs::create_dir(tree.join("empty")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tree.join("empty"), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let input = tree.join("source.txt");
    fs::write(&input, b"synthetic").unwrap();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_EXECUTE;
        // Deny execute to Everyone on this synthetic file only. The reader
        // should still be able to archive it without requesting FILE_EXECUTE.
        assert!(
            std::process::Command::new("icacls")
                .arg(&input)
                .args(["/deny", "*S-1-1-0:(X)"])
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            fs::OpenOptions::new()
                .access_mode(FILE_EXECUTE)
                .open(&input)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
    let output = fixture.path().join("result.tar.zst.age");
    let key = age::x25519::Identity::generate();
    let recipients = [key.to_public().to_string().parse().unwrap()];
    let mode = || Encryption::Recipients(&recipients);
    let acquire = |path: &Path| VerifiedCiphertextTarget::acquire(path, |_| Ok(())).unwrap();
    let error =
        create_archive_to(&[fixture.path().to_owned()], acquire(&output), mode()).unwrap_err();
    assert!(matches!(error, Error::ArchiveDestination(_)));
    assert!(!output.exists());
    assert_eq!(fixture.path().read_dir().unwrap().count(), 1);
    let nested = tree.join("empty").join("nested.tar.zst.age");
    assert!(matches!(
        create_archive_to(std::slice::from_ref(&tree), acquire(&nested), mode()),
        Err(Error::ArchiveDestination(_))
    ));
    assert_eq!(nested.parent().unwrap().read_dir().unwrap().count(), 0);
    committed(create_archive_to(&[tree], acquire(&output), mode()));
    let identity = Identity::read(key.to_string().expose_secret().as_bytes(), NoCallbacks).unwrap();
    let mut compressed = Vec::new();
    decrypt(
        fs::File::open(output).unwrap(),
        &mut compressed,
        Credentials::Identities(&identity),
    )
    .unwrap();
    let mut archive = tar::Archive::new(zstd::Decoder::new(compressed.as_slice()).unwrap());
    let mut found_empty = false;
    let mut restored = Vec::new();
    for entry in archive.entries().unwrap() {
        use std::io::Read;
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap();
        if path == Path::new("source/empty") {
            found_empty = entry.header().entry_type().is_dir();
        } else if path == Path::new("source/source.txt") {
            entry.read_to_end(&mut restored).unwrap();
        }
    }
    assert!(found_empty);
    assert_eq!(restored, b"synthetic");
}
