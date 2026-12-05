use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use vaelcrypt_core::{Error, FetchedKeys, Keybook, Recipient};

#[test]
fn recipient_rejects_noncanonical_ssh_and_x25519_encodings() {
    // A fixed 2048-bit RSA public-key shape; no private or operational key.
    let mut ssh = b"\0\0\0\x07ssh-rsa\0\0\0\x03\x01\0\x01\0\0\x01\x01\0".to_vec();
    ssh.extend([0x81; 256]);
    let format_ssh = |ssh: &[u8]| format!("ssh-rsa {}", STANDARD_NO_PAD.encode(ssh));
    assert!(format_ssh(&ssh).parse::<Recipient>().is_ok());
    ssh.push(1);
    assert!(matches!(
        format_ssh(&ssh).parse::<Recipient>(),
        Err(Error::Recipient)
    ));

    let format_age = |bytes: &[u8]| {
        bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("age").unwrap(), bytes).unwrap()
    };
    let mut x = [0; 32];
    x[0] = 9;
    assert!(format_age(&x).parse::<Recipient>().is_ok());
    x[31] = 0x80; // RFC 7748 masks this bit, but the wire format must be canonical.
    assert!(matches!(
        format_age(&x).parse::<Recipient>(),
        Err(Error::Recipient)
    ));
    x = [0xff; 32];
    x[0] = 0xf6; // p + 9
    x[31] = 0x7f;
    assert!(matches!(
        format_age(&x).parse::<Recipient>(),
        Err(Error::Recipient)
    ));
}

#[test]
fn pin_approvals_cannot_be_applied_to_another_keybook() {
    let fixture = tempfile::tempdir().unwrap();
    // SQLite's NOFOLLOW checks ancestors, including aliases in the test temp path.
    let root = fixture.path().canonicalize().unwrap();
    let path = root.join("first.db");
    let mut first = Keybook::open(&path).unwrap();
    let mut same_file = Keybook::open(&path).unwrap();
    let mut second = Keybook::open(&root.join("second.db")).unwrap();
    let format_ed = |public: [u8; 32]| {
        let mut ssh = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
        ssh.extend(public);
        format!("ssh-ed25519 {}", STANDARD_NO_PAD.encode(&ssh))
    };
    let base = curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    let old = format_ed(base.compress().to_bytes());
    let new = format_ed((base + base).compress().to_bytes());
    let fetched =
        |body: &str| FetchedKeys::parse("github:alice".parse().unwrap(), body.as_bytes()).unwrap();

    let proposal = first.preview_import(fetched(&old)).unwrap();
    assert!(matches!(
        second.apply_pins(proposal),
        Err(Error::WrongKeybook)
    ));
    let proposal = first.preview_import(fetched(&old)).unwrap();
    assert!(matches!(
        same_file.apply_pins(proposal),
        Err(Error::WrongKeybook)
    ));
    assert!(first.contacts(None).unwrap().is_empty());
    assert!(second.contacts(None).unwrap().is_empty());

    let proposal = first.preview_import(fetched(&old)).unwrap();
    first.apply_pins(proposal).unwrap();
    let proposal = second.preview_import(fetched(&old)).unwrap();
    second.apply_pins(proposal).unwrap();

    let proposal = first.preview_refresh(fetched(&new)).unwrap();
    assert!(matches!(
        second.apply_pins(proposal),
        Err(Error::WrongKeybook)
    ));
    let proposal = first.preview_refresh(fetched(&new)).unwrap();
    first.apply_pins(proposal).unwrap();
    assert_eq!(first.contacts(None).unwrap()[0].keys[0].as_str(), new);
    assert_eq!(second.contacts(None).unwrap()[0].keys[0].as_str(), old);
}

#[cfg(unix)]
#[test]
fn keybook_refuses_a_symlinked_ancestor_of_a_new_database() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let physical = root.join("physical");
    let alias = root.join("alias");
    std::fs::create_dir(&physical).unwrap();
    std::os::unix::fs::symlink(&physical, &alias).unwrap();

    assert!(matches!(
        Keybook::open(&alias.join("pins.db")),
        Err(Error::Database(rusqlite::Error::SqliteFailure(error, _)))
            if error.extended_code == rusqlite::ffi::SQLITE_CANTOPEN_SYMLINK
    ));
    assert_eq!(physical.read_dir().unwrap().count(), 0);
    assert!(Keybook::open(&physical.join("pins.db")).is_ok());
}

#[cfg(not(any(
    target_os = "linux",
    all(
        feature = "experimental-private-output",
        any(target_os = "macos", windows)
    )
)))]
#[test]
fn private_output_fails_closed_before_writing_or_prompting() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("plain");
    assert!(matches!(
        vaelcrypt_core::write_new_file(&output, |_| panic!("private writer invoked")),
        Err(Error::PrivateOutputUnsupported)
    ));
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_vcrypt"))
        .current_dir(root.path())
        .args(["decrypt", "--passphrase", "-o", "plain", "not-opened.age"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("private file output is not available")
    );
    assert_eq!(root.path().read_dir().unwrap().count(), 0);
}

#[cfg(windows)]
#[test]
fn windows_unnamed_policy_never_uses_the_named_backend() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("plain");
    assert!(matches!(
        vaelcrypt_core::write_new_unnamed_file(&output, |_| panic!("private writer invoked")),
        Err(Error::PrivateOutputUnsupported)
    ));
    assert!(matches!(
        vaelcrypt_core::generate_identity_unnamed(&output, vaelcrypt_core::KeyKind::Age),
        Err(Error::PrivateOutputUnsupported)
    ));
    assert_eq!(root.path().read_dir().unwrap().count(), 0);
}
