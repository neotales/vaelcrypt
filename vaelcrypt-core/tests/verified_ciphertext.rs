#![cfg(target_os = "linux")]

use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::Path};
use vaelcrypt_core::{
    Credentials, Encryption, Error, ProgressEvent, Publication, VerifiedCiphertextTarget,
    create_archive_to, create_recipient_zip_to, extract_checked_archive,
};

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
    let target = VerifiedCiphertextTarget::acquire(&output, |chain| {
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
fn concurrent_publishers_leave_exactly_one_complete_output() {
    let fixture = fixture();
    let output = fixture.path().join("race.age");
    let barrier = std::sync::Barrier::new(2);
    let acquire = || VerifiedCiphertextTarget::acquire(&output, |_| Ok(())).unwrap();
    let (first, second) = (acquire(), acquire());
    std::thread::scope(|scope| {
        let publish = |target: VerifiedCiphertextTarget, bytes: &'static [u8]| {
            barrier.wait();
            target.seal(|stage| {
                stage.write_all(bytes)?;
                Ok(())
            })
        };
        let one = scope.spawn(move || publish(first, b"first complete stream"));
        let two = scope.spawn(move || publish(second, b"second complete stream"));
        let (one, two) = (one.join().unwrap(), two.join().unwrap());
        let expected = match (one, two) {
            (Ok(_), Err(Error::OutputExists)) => b"first complete stream".as_slice(),
            (Err(Error::OutputExists), Ok(_)) => b"second complete stream",
            other => panic!("expected one publication and one collision: {other:?}"),
        };
        assert_eq!(fs::read(&output).unwrap(), expected);
    });
    assert_eq!(fixture.path().read_dir().unwrap().count(), 1);
}

#[test]
fn directory_and_dangling_link_are_not_vacant() {
    let fixture = fixture();
    let output = fixture.path().join("existing.age");
    let acquire = || VerifiedCiphertextTarget::acquire(&output, |_| Ok(()));
    fs::create_dir(&output).unwrap();
    assert!(matches!(acquire(), Err(Error::OutputExists)));
    fs::write(output.join("keep"), b"keep").unwrap();
    assert!(matches!(acquire(), Err(Error::OutputExists)));
    assert_eq!(fs::read(output.join("keep")).unwrap(), b"keep");
    fs::remove_dir_all(&output).unwrap();
    std::os::unix::fs::symlink("missing", &output).unwrap();
    assert!(matches!(acquire(), Err(Error::OutputExists)));
    assert_eq!(fs::read_link(output).unwrap(), Path::new("missing"));
}

#[test]
fn archive_rejects_its_own_destination_and_extraction_rejects_a_moved_parent() {
    let fixture = fixture();
    let source = fixture.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("file"), vec![b'x'; 8 * 1024]).unwrap();
    let identity = age::x25519::Identity::generate();
    let recipients = [identity.to_public().to_string().parse().unwrap()];
    let mode = || Encryption::Recipients(&recipients);
    let inside = fixture.path().join("inside.tar.zst.age");
    let acquire = |path: &Path| VerifiedCiphertextTarget::acquire(path, |_| Ok(())).unwrap();
    assert!(matches!(
        create_archive_to(&[fixture.path().to_owned()], acquire(&inside), mode()),
        Err(Error::ArchiveDestination(_))
    ));
    assert!(!inside.exists());
    assert_eq!(fixture.path().read_dir().unwrap().count(), 1);
    let archive = fixture.path().join("outside.tar.zst.age");
    assert_eq!(
        create_archive_to(&[source], acquire(&archive), mode()).unwrap(),
        Publication::Synced
    );

    use std::os::unix::fs::DirBuilderExt;
    let parent = fixture.path().join("parent");
    let moved = fixture.path().join("moved");
    let mkdir = || fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
    mkdir();
    let identity_file = age::secrecy::ExposeSecret::expose_secret(&identity.to_string()).to_owned();
    let identity =
        vaelcrypt_core::Identity::read(identity_file.as_bytes(), vaelcrypt_core::NoCallbacks)
            .unwrap();
    let mut replaced = false;
    let mut monitor = |event| {
        if !replaced && matches!(event, ProgressEvent::Bytes(_)) {
            fs::rename(&parent, &moved).unwrap();
            mkdir();
            replaced = true;
        }
    };
    assert!(
        extract_checked_archive(
            fs::File::open(archive).unwrap(),
            &parent.join("result"),
            Credentials::Identities(&identity),
            Some(&mut monitor),
            &|_| Ok(()),
        )
        .is_err()
    );
    assert!(replaced, "the parent must change during staged extraction");
    assert_eq!(parent.read_dir().unwrap().count(), 0);
    assert_eq!(moved.read_dir().unwrap().count(), 0);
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
    let acquire = |path: &Path| VerifiedCiphertextTarget::acquire(path, |_| Ok(())).unwrap();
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

#[test]
fn file_and_zip_targets_reattest_policy_after_staging_before_commit() {
    let fixture = fixture();
    let input = fixture.path().join("source.txt");
    fs::write(&input, b"synthetic input").unwrap();
    let library = fixture.path().join("library");
    let previous = fixture.path().join("prior-library");
    let outputs = fixture.path().join("outputs");
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&outputs).unwrap();

    let recipients = [age::x25519::Identity::generate()
        .to_public()
        .to_string()
        .parse()
        .unwrap()];
    for zip in [false, true] {
        fs::create_dir(&library).unwrap();
        let output = outputs.join(if zip { "bundle" } else { "encrypted.age" });
        let target = VerifiedCiphertextTarget::acquire(&output, |_: &[fs::File]| {
            let staged = outputs.read_dir()?.any(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .as_encoded_bytes()
                    .starts_with(b".vaelcrypt-stage-")
            });
            if staged {
                fs::rename(&library, &previous)?;
                fs::create_dir(&library)?;
                return Err(Error::LibraryOutputBoundary);
            }
            Ok(())
        })
        .unwrap();
        let result = if zip {
            create_recipient_zip_to(std::slice::from_ref(&input), target, &recipients)
        } else {
            target.seal(|stage| {
                stage.write_all(b"synthetic ciphertext")?;
                Ok(())
            })
        };
        assert!(matches!(result, Err(Error::LibraryOutputBoundary)));
        assert!(previous.exists(), "policy was checked after staging");
        assert_eq!(outputs.read_dir().unwrap().count(), 0);
        fs::remove_dir(&previous).unwrap();
        fs::remove_dir(&library).unwrap();
    }
}
