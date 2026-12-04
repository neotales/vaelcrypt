#![cfg(target_os = "linux")]

use std::{fs, os::unix::fs::PermissionsExt, panic};

use age::secrecy::ExposeSecret;
use vaelcrypt_core::{
    Credentials, Encryption, Error, Identity, NoCallbacks, ProgressEvent, Publication,
    create_archive, extract_archive, extract_archive_with_progress,
};

// This binary has only one test so a broken extraction slot cannot poison
// unrelated cases. The retry below deliberately runs in the same process.
#[test]
fn observer_panic_unwinds_cleans_staging_and_releases_extraction_slot() {
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::home_dir().unwrap())
        .unwrap();
    let root = temp.path();
    let key = age::x25519::Identity::generate();
    let recipient = key.to_public().to_string().parse().unwrap();
    let load_keys =
        || Identity::read(key.to_string().expose_secret().as_bytes(), NoCallbacks).unwrap();
    let source = root.join("source");
    fs::write(&source, b"payload").unwrap();
    let archive = root.join("archive.age");
    create_archive(&[source], &archive, Encryption::Recipients(&[recipient])).unwrap();
    let ciphertext = fs::read(archive).unwrap();
    let destination = root.join("destination");
    let competing = root.join("competing");

    let caught = panic::catch_unwind(|| {
        let keys = load_keys();
        let result = extract_archive_with_progress(
            ciphertext.as_slice(),
            &destination,
            Credentials::Identities(&keys),
            Some(&mut |event| match event {
                ProgressEvent::Streaming => {
                    let attempt = extract_archive(
                        ciphertext.as_slice(),
                        &competing,
                        Credentials::Identities(&keys),
                    );
                    assert!(matches!(attempt, Err(Error::ArchiveLimit(_))));
                }
                ProgressEvent::Finalizing => panic::panic_any("test observer panic"),
                _ => {}
            }),
        );
        panic!("did not propagate the observer panic: {result:?}");
    });
    assert_eq!(
        caught.unwrap_err().downcast_ref::<&str>(),
        Some(&"test observer panic")
    );
    assert!(!destination.exists() && !competing.exists());
    assert!(!fs::read_dir(root).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".vaelcrypt-stage-")
    }));

    let publication = extract_archive(
        ciphertext.as_slice(),
        &destination,
        Credentials::Identities(&load_keys()),
    )
    .unwrap();
    assert_eq!(publication, Publication::Synced);
    assert_eq!(fs::read(destination.join("source")).unwrap(), b"payload");
}
