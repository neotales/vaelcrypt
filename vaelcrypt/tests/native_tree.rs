#![cfg(any(target_os = "macos", windows))]

use std::process::Command;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vcrypt"))
}

#[cfg(not(feature = "experimental-archive-output"))]
#[test]
fn default_cli_refuses_tree_operations_before_opening_input() {
    let fixture = tempfile::tempdir().unwrap();
    let output = fixture.path().join("out");
    let missing = fixture.path().join("missing");
    let extract = cli()
        .args(["extract", "-i"])
        .arg(&missing)
        .arg(&missing)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert_eq!(extract.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&extract.stderr).contains("disabled in this build"));
    let zip = cli()
        .args(["zip", "create", "--no-self", "--to", "invalid-recipient"])
        .arg(&missing)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert_eq!(zip.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&zip.stderr).contains("unavailable in this build"));
    assert_eq!(fixture.path().read_dir().unwrap().count(), 0);
}

#[cfg(feature = "experimental-archive-output")]
#[test]
fn native_cli_publishes_extraction_and_recipient_zip_without_retrying() {
    use age::secrecy::ExposeSecret;
    use std::fs;

    let root = std::env::var_os("VAELCRYPT_TEST_PRIVATE_ROOT").expect("configure a native fixture");
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let fixture = builder.prefix("native-").tempdir_in(root).unwrap();
    let key = age::x25519::Identity::generate();
    let recipient = key.to_public().to_string();
    let identity = fixture.path().join("identity");
    fs::write(&identity, key.to_string().expose_secret()).unwrap();
    let input = fixture.path().join("report.txt");
    let payload = b"native CLI archive fixture";
    fs::write(&input, payload).unwrap();
    let ciphertext = fixture.path().join("archive.age");
    assert!(
        cli()
            .args(["archive", "--no-self", "--to", &recipient, "-o"])
            .arg(&ciphertext)
            .arg(&input)
            .status()
            .unwrap()
            .success()
    );
    let restored = fixture.path().join("restored");
    let extract = || {
        cli()
            .args(["extract", "-i"])
            .arg(&identity)
            .arg("-o")
            .arg(&restored)
            .arg(&ciphertext)
            .output()
            .unwrap()
    };
    let bundle = fixture.path().join("bundle");
    let zip = || {
        cli()
            .args(["zip", "create", "--no-self", "--to", &recipient, "-o"])
            .arg(&bundle)
            .arg(&input)
            .output()
            .unwrap()
    };

    for run in [&extract as &dyn Fn() -> _, &zip] {
        let first = run();
        let warning = String::from_utf8_lossy(&first.stderr);
        assert!(first.status.success(), "{warning}");
        assert!(first.stdout.is_empty());
        if cfg!(windows) {
            assert!(
                warning.contains("durability") && warning.contains("do not retry"),
                "{warning}"
            );
        }
        let second = run();
        assert_eq!(second.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&second.stderr).contains("already exists"));
    }
    assert_eq!(fs::read(restored.join("report.txt")).unwrap(), payload);
    assert_eq!(bundle.read_dir().unwrap().count(), 2);
    assert!(bundle.join("archive.zip").is_file() && bundle.join("password.age").is_file());
    assert_eq!(fixture.path().read_dir().unwrap().count(), 5);
}
