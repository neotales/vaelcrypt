#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Stdio};

use vaelcrypt_core::{
    Error, ProgressEvent, Recipient, ZipPasswordDelivery, create_encrypted_zip,
    create_encrypted_zip_with_progress,
};
use zeroize::Zeroizing;

fn seven_zip_tests(archive: &Path, password: &str) -> bool {
    let mut child = Command::new("7z")
        .args(["t", "-bd", "--"])
        .arg(archive)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("7-Zip CLI required");
    writeln!(child.stdin.take().unwrap(), "{password}").unwrap();
    child.wait().unwrap().success()
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::home_dir().unwrap())
        .unwrap()
}

#[test]
fn bad_sources_and_destinations_leave_no_output() {
    let dir = private_dir();
    let file = dir.path().join("report.txt");
    let duplicate = dir.path().join("REPORT.txt");
    let reserved = dir.path().join("NUL.txt");
    let link = dir.path().join("link.txt");
    let out = dir.path().join("out");
    for source in [&file, &duplicate, &reserved] {
        fs::write(source, b"fixture").unwrap();
    }
    symlink(&file, &link).unwrap();
    for inputs in [
        vec![],
        vec![link.clone()],
        vec![file.clone(), link.clone()],
        vec![file.clone(), duplicate],
        vec![reserved],
        vec![dir.path().to_owned()],
    ] {
        let mut never = |_: &str| panic!("unexpected password handoff");
        assert!(matches!(
            create_encrypted_zip(
                &inputs,
                &out,
                ZipPasswordDelivery::PlaintextHandoff(&mut never)
            ),
            Err(Error::ZipInput)
        ));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 4);
    }
    let inputs = &[file];
    assert!(matches!(
        create_encrypted_zip(inputs, &out, ZipPasswordDelivery::Recipients(&[])),
        Err(Error::NoKeys)
    ));
    let recipients: [Recipient; 1] = [age::x25519::Identity::generate()
        .to_public()
        .to_string()
        .parse()
        .unwrap()];
    let untrusted = dir.path().join("untrusted");
    fs::create_dir(&untrusted).unwrap();
    fs::set_permissions(&untrusted, fs::Permissions::from_mode(0o770)).unwrap();
    let linked_parent = dir.path().join("linked-parent");
    symlink(dir.path(), &linked_parent).unwrap();
    for parent in [&untrusted, &linked_parent] {
        assert!(matches!(
            create_encrypted_zip(
                inputs,
                &parent.join("out"),
                ZipPasswordDelivery::Recipients(&recipients)
            ),
            Err(Error::ZipDestination)
        ));
    }
    assert!(matches!(
        create_encrypted_zip(
            inputs,
            &out.join("."),
            ZipPasswordDelivery::Recipients(&recipients)
        ),
        Err(Error::ZipDestination)
    ));
    symlink(&inputs[0], &out).unwrap();
    assert!(matches!(
        create_encrypted_zip(inputs, &out, ZipPasswordDelivery::Recipients(&recipients)),
        Err(Error::OutputExists)
    ));
    assert_eq!(fs::read(&out).unwrap(), b"fixture");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 7);
    assert_eq!(fs::read_dir(&untrusted).unwrap().count(), 0);
}

#[test]
fn zip_rejects_shared_ancestry_public_parent_and_nonportable_leaf_before_handoff() {
    let private = private_dir();
    let shared = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let public = private.path().join("public");
    fs::create_dir(&public).unwrap();
    fs::set_permissions(&public, fs::Permissions::from_mode(0o755)).unwrap();
    let mut never = |_: &str| panic!("unsafe destination reached handoff");
    for destination in [
        shared.path().join("bundle"),
        public.join("bundle"),
        private.path().join("CONOUT$.zip"),
        private.path().join("bad:leaf"),
        private.path().join("bad."),
    ] {
        assert!(matches!(
            create_encrypted_zip(
                &["source.txt".into()],
                &destination,
                ZipPasswordDelivery::PlaintextHandoff(&mut never)
            ),
            Err(Error::ZipDestination)
        ));
        assert!(!destination.exists());
    }
    assert_eq!(shared.path().read_dir().unwrap().count(), 0);
    assert_eq!(public.read_dir().unwrap().count(), 0);
    assert_eq!(private.path().read_dir().unwrap().count(), 1);
}

#[test]
fn plaintext_handoff_failure_rolls_back_and_late_contender_is_preserved() {
    let dir = private_dir();
    let file = dir.path().join("source.txt");
    let out = dir.path().join("out");
    fs::write(&file, b"fixture").unwrap();
    let mut deny = |_: &str| Err(io::Error::other("test channel failed"));
    assert!(matches!(
        create_encrypted_zip(
            std::slice::from_ref(&file),
            &out,
            ZipPasswordDelivery::PlaintextHandoff(&mut deny)
        ),
        Err(Error::ZipPasswordHandoff)
    ));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

    let mut race = |_: &str| fs::create_dir(&out);
    assert!(matches!(
        create_encrypted_zip(
            std::slice::from_ref(&file),
            &out,
            ZipPasswordDelivery::PlaintextHandoff(&mut race)
        ),
        Err(Error::OutputExists)
    ));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    fs::remove_dir(&out).unwrap();

    let mut password = Zeroizing::new(String::new());
    let mut deliver = |value: &str| {
        assert!(!out.exists());
        password.push_str(value);
        Ok(())
    };
    create_encrypted_zip(
        &[file],
        &out,
        ZipPasswordDelivery::PlaintextHandoff(&mut deliver),
    )
    .unwrap();
    assert!(seven_zip_tests(&out.join("archive.zip"), &password));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
#[ignore = "streams 4 GiB twice; run in release profile"]
fn zip64_sparse_member_streams_through_7zip() {
    let dir = private_dir();
    let input = dir.path().join("sparse.dat");
    let out = dir.path().join("out");
    let size = (1u64 << 32) + 123;
    File::create(&input).unwrap().set_len(size).unwrap();
    let mut password = Zeroizing::new(String::new());
    let mut deliver = |value: &str| {
        password.push_str(value);
        Ok(())
    };
    let mut input_bytes = 0;
    create_encrypted_zip_with_progress(
        &[input],
        &out,
        ZipPasswordDelivery::PlaintextHandoff(&mut deliver),
        Some(&mut |event| {
            if let ProgressEvent::Bytes(bytes) = event {
                input_bytes = bytes;
            }
        }),
    )
    .unwrap();
    assert_eq!(input_bytes, size);
    let archive = out.join("archive.zip");
    let archive_len = fs::metadata(&archive).unwrap().len();
    assert!(archive_len < 64 * 1024 * 1024);
    let mut reader = zip::ZipArchive::new(File::open(&archive).unwrap()).unwrap();
    assert_eq!(
        reader
            .by_index_decrypt(0, password.as_bytes())
            .unwrap()
            .size(),
        size
    );
    assert!(seven_zip_tests(&archive, &password));
    eprintln!("ZIP64 verified: {size} input bytes, {archive_len} ZIP bytes");
}
