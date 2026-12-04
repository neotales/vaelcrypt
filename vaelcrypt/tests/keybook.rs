use std::{fs, io::Read, process::Command};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};

#[test]
fn manual_keys_and_overlapping_groups_share_one_recipient_set() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_vcrypt"))
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap()
    };
    let ok = |args: &[&str]| {
        let output = run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let identity = age::x25519::Identity::generate();
    let age_key = identity.to_public().to_string();
    // Synthetic public-only Edwards point, without a production key or SSH tool dependency.
    let mut ssh_blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
    ssh_blob.extend(curve25519_dalek::constants::ED25519_BASEPOINT_COMPRESSED.to_bytes());
    let ssh_key = format!("ssh-ed25519 {} fixture", STANDARD_NO_PAD.encode(ssh_blob));
    for (name, key) in [("alice", &age_key), ("bob", &ssh_key)] {
        ok(&["key", "add", "--db=pins.db", "--name", name, key]);
    }
    for name in ["north", "south"] {
        ok(&["group", "create", "--db=pins.db", name]);
    }
    ok(&["group", "add", "--db=pins.db", "north", "alice", "bob"]);
    ok(&["group", "add", "--db=pins.db", "south", "@north", "alice"]);

    fs::write(dir.path().join("plain"), "fixture").unwrap();
    let encrypt = [
        "encrypt",
        "--db=pins.db",
        "--no-self",
        "--to",
        "alice",
        "--to",
        &age_key,
        "--to",
        &ssh_key,
        "--group",
        "north",
        "--group",
        "south",
        "plain",
    ];
    let mut mixed = encrypt.to_vec();
    mixed.push("--passphrase");
    assert_eq!(run(&mixed).status.code(), Some(2));
    assert!(!dir.path().join("plain.age").exists());
    ok(&encrypt);
    let sealed = fs::read(dir.path().join("plain.age")).unwrap();
    let stanzas: Vec<_> = sealed
        .split(|&byte| byte == b'\n')
        .take_while(|line| !line.starts_with(b"--- "))
        .filter_map(|line| line.strip_prefix(b"-> "))
        .map(|line| line.split(|&byte| byte == b' ').next().unwrap())
        .collect();
    // age can include a GREASE stanza; only count real recipients.
    for kind in [b"X25519".as_slice(), b"ssh-ed25519"] {
        assert_eq!(stanzas.iter().filter(|&&s| s == kind).count(), 1);
    }
    let mut plaintext = String::new();
    age::Decryptor::new(sealed.as_slice())
        .unwrap()
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .unwrap()
        .read_to_string(&mut plaintext)
        .unwrap();
    assert_eq!(plaintext, "fixture");

    ok(&["group", "remove", "--db=pins.db", "south", "alice"]);
    assert_eq!(ok(&["group", "show", "--db=pins.db", "south"]), "@north\n");
    assert_eq!(
        ok(&["group", "show", "--db=pins.db", "north"]),
        "alice\nbob\n"
    );
    ok(&["group", "add", "--db=pins.db", "south", "bob"]);
    ok(&["group", "delete", "--db=pins.db", "north"]);
    assert_eq!(ok(&["group", "list", "--db=pins.db"]), "south\n");
    assert_eq!(ok(&["group", "show", "--db=pins.db", "south"]), "bob\n");
    let keys = ok(&["key", "list", "--db=pins.db"]);
    for key in [&age_key, &ssh_key] {
        let key = key.parse::<vaelcrypt_core::Recipient>().unwrap();
        assert!(keys.contains(&key.fingerprint()));
    }
    assert!(
        !run(&["group", "delete", "--db=pins.db", "north"])
            .status
            .success()
    );
    ok(&["group", "create", "--db=pins.db", "north"]);
    assert!(ok(&["group", "show", "--db=pins.db", "north"]).is_empty());

    ok(&["group", "add", "--db=pins.db", "south", &ssh_key]);
    let display = ok(&["group", "show", "--db=pins.db", "south"]);
    assert!(display.contains("ssh-ed25519 SHA256:"));
    let operands = ok(&["group", "show", "--db=pins.db", "--raw-members", "south"]);
    let operand = operands
        .lines()
        .find(|line| line.starts_with("ssh-ed25519 "))
        .unwrap();
    ok(&["group", "remove", "--db=pins.db", "south", operand]);
    assert_eq!(ok(&["group", "show", "--db=pins.db", "south"]), "bob\n");
}
