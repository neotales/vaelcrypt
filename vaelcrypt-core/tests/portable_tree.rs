#![cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]

use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use age::secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use vaelcrypt_core::{
    Credentials, Encryption, Error, Identity, NoCallbacks, ProgressEvent, Recipient,
    ZipPasswordDelivery, create_encrypted_zip_with_progress, decrypt, encrypt,
    extract_archive_with_progress,
};
use zeroize::Zeroizing;

fn fixture() -> tempfile::TempDir {
    let builder = tempfile::Builder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::PermissionsExt;
        let mut builder = builder;
        builder.permissions(fs::Permissions::from_mode(0o700));
        builder
    };
    let base = std::env::var_os("VAELCRYPT_TEST_PRIVATE_ROOT");
    #[cfg(not(target_os = "linux"))]
    let base = base.expect("set VAELCRYPT_TEST_PRIVATE_ROOT to a private native fixture");
    #[cfg(target_os = "linux")]
    let base = base.unwrap_or_else(|| std::env::home_dir().unwrap().into());
    builder.tempdir_in(base).unwrap()
}

fn keys() -> (Recipient, Vec<Identity>) {
    let key = age::x25519::Identity::generate();
    let public = key.to_public().to_string().parse().unwrap();
    let private = Identity::read(key.to_string().expose_secret().as_bytes(), NoCallbacks).unwrap();
    (public, private)
}

fn tar_stream(paths: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for &(name, kind, bytes) in paths {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o7777); // Untrusted archive metadata must not be applied.
        header.set_entry_type(kind);
        header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        header.set_cksum();
        tar.append(&header, bytes).unwrap();
    }
    tar.into_inner().unwrap()
}

fn sealed_stream(recipient: &Recipient, compressed: &[u8]) -> Vec<u8> {
    let mut ciphertext = Vec::new();
    encrypt(
        compressed,
        &mut ciphertext,
        Encryption::Recipients(std::slice::from_ref(recipient)),
        false,
    )
    .unwrap();
    ciphertext
}

fn archive(recipient: &Recipient, paths: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
    sealed_stream(
        recipient,
        &zstd::encode_all(tar_stream(paths).as_slice(), 1).unwrap(),
    )
}

fn assert_published(result: vaelcrypt_core::Result<()>, windows: fn(Error) -> bool) {
    if cfg!(windows) {
        assert!(windows(
            result.expect_err("NTFS parent durability is unconfirmed")
        ));
    } else {
        result.unwrap();
    }
}

#[test]
fn authenticated_archive_transactions_are_no_clobber_and_leave_no_partial_tree() {
    let dir = fixture();
    let dest = dir.path().join("out");
    let (recipient, keys) = keys();
    let regular = tar::EntryType::Regular;
    let directory = tar::EntryType::Directory;
    let sealed = archive(
        &recipient,
        &[
            ("root/empty", directory, b""),
            ("root/Café.txt", regular, b"payload"),
        ],
    );
    let extract = |cipher: &[u8], observer: Option<&mut dyn FnMut(ProgressEvent)>| {
        extract_archive_with_progress(cipher, &dest, Credentials::Identities(&keys), observer)
    };

    // Force several authenticated chunks so the late failures can happen after
    // earlier bytes have reached staging, not just while opening the ciphertext.
    let mut bulk = vec![0; 160 * 1024];
    getrandom::fill(&mut bulk).unwrap();
    let multichunk = archive(&recipient, &[("root/bulk.bin", regular, &bulk)]);
    assert!(multichunk.len() > 128 * 1024);
    let mut corrupt = multichunk.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let truncated = &multichunk[..multichunk.len() - 1];

    let tar = tar_stream(&[("root/member", regular, b"x")]);
    let first_frame = zstd::encode_all(tar.as_slice(), 1).unwrap();
    let mut concatenated = first_frame.clone();
    concatenated.extend(&first_frame);
    let concatenated = sealed_stream(&recipient, &concatenated);
    let bad_trailer = zstd::encode_all(&tar[..tar.len() - 1], 1).unwrap();
    let bad_trailer = sealed_stream(&recipient, &bad_trailer);
    for invalid in [corrupt.as_slice(), truncated, &concatenated, &bad_trailer] {
        assert!(matches!(extract(invalid, None), Err(Error::ArchiveStream)));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    for paths in [
        vec![
            ("nested/good", regular, b"x".as_slice()),
            ("nested/COM¹.txt", regular, b"bad"),
        ],
        vec![
            ("café/x", regular, b"x"),
            ("cafe\u{301}/y", regular, b"alias"),
        ],
        vec![
            ("nested/good", regular, b"x"),
            ("nested/name:ads", regular, b"bad"),
        ],
    ] {
        assert!(matches!(
            extract(&archive(&recipient, &paths), None),
            Err(Error::ArchiveEntry)
        ));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    let mut contender = |event| {
        if matches!(event, ProgressEvent::Finalizing) {
            fs::create_dir(&dest).unwrap();
        }
    };
    assert!(matches!(
        extract(&sealed, Some(&mut contender)),
        Err(Error::OutputExists)
    ));
    // An ordinary replacing POSIX rename could replace this empty directory.
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    fs::remove_dir_all(&dest).unwrap();

    assert_published(extract(&sealed, None), |e| {
        matches!(e, Error::ArchivePublishedNotSynced)
    });
    assert_eq!(fs::read(dest.join("root/Café.txt")).unwrap(), b"payload");
    assert!(dest.join("root/empty").is_dir());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            fs::metadata(dest.join("root/Café.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
    }
}

fn seven_zip(archive: &Path, password: &str) -> bool {
    let command = std::env::var_os("VAELCRYPT_TEST_7ZIP").unwrap_or_else(|| "7z".into());
    let mut child = Command::new(command)
        .args(["t", "-bd", "--"])
        .arg(archive)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("a maintained 7-Zip CLI is required");
    writeln!(child.stdin.take().unwrap(), "{password}").unwrap();
    child.wait().unwrap().success()
}

#[test]
fn zip_pair_commit_and_late_collision_have_no_partial_output() {
    let dir = fixture();
    let destination = dir.path().join("bundle");
    let inputs = [dir.path().join("report.txt"), dir.path().join("empty.txt")];
    fs::write(&inputs[0], b"fixture").unwrap();
    fs::write(&inputs[1], b"").unwrap();

    let mut contender = |event| {
        if matches!(event, ProgressEvent::Finalizing) {
            fs::write(&destination, b"preexisting").unwrap();
        }
    };
    let (recipient, keys) = keys();
    let result = create_encrypted_zip_with_progress(
        &inputs,
        &destination,
        ZipPasswordDelivery::Recipients(std::slice::from_ref(&recipient)),
        Some(&mut contender),
    );
    assert!(matches!(result, Err(Error::OutputExists)));
    assert_eq!(fs::read(&destination).unwrap(), b"preexisting");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
    fs::remove_file(&destination).unwrap();

    assert_published(
        vaelcrypt_core::create_encrypted_zip(
            &inputs,
            &destination,
            ZipPasswordDelivery::Recipients(&[recipient]),
        ),
        |e| matches!(e, Error::ZipPublishedNotSynced),
    );
    assert_eq!(fs::read_dir(&destination).unwrap().count(), 2);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
    let zip = destination.join("archive.zip");
    let envelope = fs::read(destination.join("password.age")).unwrap();
    let mut plain = Zeroizing::new(Vec::new());
    decrypt(&envelope[..], &mut *plain, Credentials::Identities(&keys)).unwrap();
    let mut lines = std::str::from_utf8(&plain).unwrap().lines();
    assert_eq!(lines.next(), Some("vaelcrypt-zip-password-v1"));
    let digest = format!("sha256:{:x}", Sha256::digest(fs::read(&zip).unwrap()));
    assert_eq!(lines.next(), Some(digest.as_str()));
    let password = lines.next().unwrap().strip_prefix("password:").unwrap();
    assert!(seven_zip(&zip, password));
    assert!(!seven_zip(&zip, "incorrect"));
}

#[cfg(any(target_os = "macos", windows))]
#[test]
fn inherited_allow_acl_and_linked_directory_are_refused() {
    let dir = fixture();
    let source = dir.path().join("source.txt");
    let broad = dir.path().join("broad");
    let linked = dir.path().join("linked");
    let inherited = broad.join("inherited");
    fs::write(&source, b"fixture").unwrap();
    fs::create_dir(&broad).unwrap();

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        fs::set_permissions(&broad, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            Command::new("chmod")
                .args([
                    "+a",
                    "everyone allow list,search,file_inherit,directory_inherit"
                ])
                .arg(&broad)
                .status()
                .unwrap()
                .success()
        );
        symlink(dir.path(), &linked).unwrap();
    }
    #[cfg(windows)]
    {
        assert!(
            Command::new("icacls")
                .arg(&broad)
                .args(["/grant", "*S-1-1-0:(OI)(CI)(RX)"])
                .status()
                .unwrap()
                .success()
        );
        assert!(Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "New-Item -ItemType Junction -Path $env:VC_TEST_LINK -Target $env:VC_TEST_TARGET | Out-Null"])
            .env("VC_TEST_LINK", &linked)
            .env("VC_TEST_TARGET", dir.path())
            .status().unwrap().success());
    }

    fs::create_dir(&inherited).unwrap();
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&inherited, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let (recipient, _) = keys();
    for parent in [&broad, &inherited, &linked] {
        let result = vaelcrypt_core::create_encrypted_zip(
            std::slice::from_ref(&source),
            &parent.join("out"),
            ZipPasswordDelivery::Recipients(std::slice::from_ref(&recipient)),
        );
        assert!(matches!(result, Err(Error::ZipDestination)));
    }
    assert!(!dir.path().join("out").exists());
    assert_eq!(fs::read_dir(&broad).unwrap().count(), 1);
    assert_eq!(fs::read_dir(&inherited).unwrap().count(), 0);
    #[cfg(windows)]
    fs::remove_dir(linked).unwrap();
}

#[cfg(not(target_os = "linux"))]
#[test]
fn native_opt_in_still_refuses_plaintext_zip_delivery_before_work() {
    let dir = fixture();
    assert!(matches!(
        create_encrypted_zip_with_progress(
            &["source.txt".into()],
            &dir.path().join("out"),
            ZipPasswordDelivery::PlaintextHandoff(&mut |_| panic!("unexpected password handoff")),
            Some(&mut |_| panic!("unexpected progress"))
        ),
        Err(Error::ZipUnsupported)
    ));
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}
