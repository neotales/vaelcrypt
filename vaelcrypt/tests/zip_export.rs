#![cfg(target_os = "linux")]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vcrypt"))
}

fn seven_zip(verb: &str, archive: &Path, password: &str, output: Option<&Path>) -> bool {
    let mut process = Command::new("7z");
    process.args([verb, "-bd"]);
    if let Some(path) = output {
        process.arg(format!("-o{}", path.display()));
    }
    let mut child = process
        .arg("--")
        .arg(archive)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("7-Zip CLI required");
    writeln!(child.stdin.take().unwrap(), "{password}").unwrap();
    child.wait().unwrap().success()
}

fn check_aes_extra(bytes: &[u8], start: usize) {
    let mut pos = start;
    while bytes[pos..pos + 2] != [0x01, 0x99] {
        pos += 4 + u16::from_le_bytes(bytes[pos + 2..pos + 4].try_into().unwrap()) as usize;
    }
    assert_eq!(&bytes[pos + 2..pos + 11], b"\x07\x00\x02\x00AE\x03\x08\x00");
}

#[test]
fn recipient_delivery_is_atomic_and_7zip_reads_ae2() {
    let dir = tempfile::tempdir().unwrap();
    let private = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::home_dir().unwrap())
        .unwrap();
    let report = dir.path().join("Example.txt");
    let empty = dir.path().join("Empty");
    let contents = b"A synthetic fixture longer than twenty bytes to exercise AE-2.\n";
    fs::write(&report, contents).unwrap();
    fs::write(&empty, []).unwrap();
    let alice = age::x25519::Identity::generate();
    let bob = age::x25519::Identity::generate();
    let bundle = private.path().join("bundle");
    let create = || {
        cli()
            .args(["zip", "create", "--no-self", "-o"])
            .arg(&bundle)
            .args([
                "--to",
                &alice.to_public().to_string(),
                "--to",
                &bob.to_public().to_string(),
            ])
            .args([&report, &empty])
            .output()
            .unwrap()
    };
    let created = create();
    assert!(
        created.status.success(),
        "ZIP create returned {}",
        created.status
    );
    assert!(created.stdout.is_empty() && created.stderr.is_empty());
    assert_eq!(
        fs::metadata(&bundle).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(fs::read_dir(&bundle).unwrap().count(), 2);
    let archive = bundle.join("archive.zip");
    let envelope = bundle.join("password.age");
    for path in [&archive, &envelope] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let ciphertext = fs::read(&envelope).unwrap();
    let bytes = fs::read(&archive).unwrap();
    assert!(!create().status.success());
    assert_eq!(fs::read(&envelope).unwrap(), ciphertext);
    assert_eq!(fs::read(&archive).unwrap(), bytes);
    let decoded = Zeroizing::new(age::decrypt(&alice, &ciphertext).unwrap());
    let other = Zeroizing::new(age::decrypt(&bob, &ciphertext).unwrap());
    assert!(decoded.as_slice() == other.as_slice());
    assert!(age::decrypt(&age::x25519::Identity::generate(), &ciphertext).is_err());

    let mut lines = std::str::from_utf8(&decoded).unwrap().lines();
    assert_eq!(lines.next(), Some("vaelcrypt-zip-password-v1"));
    assert_eq!(
        lines.next().unwrap(),
        format!("sha256:{:x}", Sha256::digest(&bytes))
    );
    let password = lines.next().unwrap().strip_prefix("password:").unwrap();
    let mut raw_password = Zeroizing::new([0u8; 32]);
    assert_eq!(password.len(), 43);
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode_slice(password, raw_password.as_mut())
            .ok(),
        Some(32)
    );
    assert!(lines.next().is_none());

    let eocd = bytes.len() - 22;
    assert_eq!(&bytes[eocd..eocd + 4], b"PK\x05\x06");
    let central = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    assert_eq!(&bytes[central..central + 4], b"PK\x01\x02");
    for (header, flags, method, crc, name) in [(0, 6, 8, 14, 30), (central, 8, 10, 16, 46)] {
        assert_eq!(bytes[header + flags] & 9, 9);
        assert_eq!(&bytes[header + method..header + method + 2], &[99, 0]);
        assert_eq!(&bytes[header + crc..header + crc + 4], &[0; 4]);
        assert_eq!(&bytes[header + name..header + name + 11], b"Example.txt");
        check_aes_extra(&bytes, header + name + 11);
    }
    let output = dir.path().join("extracted");
    assert!(seven_zip("x", &archive, password, Some(&output)));
    assert_eq!(fs::read(output.join("Example.txt")).unwrap(), contents);
    assert_eq!(fs::metadata(output.join("Empty")).unwrap().len(), 0);
    assert!(!seven_zip("t", &archive, "wrong-test-password", None));

    let mut renamed = bytes.clone();
    renamed[30..41].copy_from_slice(b"Renamed.txt");
    renamed[central + 46..central + 57].copy_from_slice(b"Renamed.txt");
    assert_ne!(Sha256::digest(&bytes), Sha256::digest(&renamed));
    let renamed_path = dir.path().join("renamed.zip");
    fs::write(&renamed_path, renamed).unwrap();
    assert!(seven_zip("t", &renamed_path, password, None));

    // The AES authentication tag is the last ten bytes of the member's compressed data.
    let compressed =
        u32::from_le_bytes(bytes[central + 20..central + 24].try_into().unwrap()) as usize;
    let extra_len = u16::from_le_bytes(bytes[28..30].try_into().unwrap()) as usize;
    let mut damaged = bytes;
    damaged[41 + extra_len + compressed - 1] ^= 1;
    let damaged_path = dir.path().join("damaged.zip");
    fs::write(&damaged_path, damaged).unwrap();
    assert!(!seven_zip("t", &damaged_path, password, None));
}

#[test]
fn extraction_is_disabled_and_plaintext_delivery_never_falls_back_to_redirects() {
    let dir = tempfile::tempdir().unwrap();
    let nonexistent = dir.path().join("missing.zip");
    let source = dir.path().join("source.txt");
    let out = dir.path().join("out");
    fs::write(&source, b"fixture").unwrap();
    for verb in ["extract", "decrypt"] {
        let result = cli()
            .args(["zip", verb, "-o"])
            .arg(&out)
            .arg(&nonexistent)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        assert_eq!(
            result.stderr,
            b"vcrypt: ZIP extraction is disabled; no archive was opened\n"
        );
    }
    let result = cli()
        .args(["zip", "create", "-o"])
        .arg(&out)
        .arg(&source)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let result = Command::new("setsid")
        .arg("--wait")
        .arg(env!("CARGO_BIN_EXE_vcrypt"))
        .args(["zip", "create", "--show-password", "-o"])
        .arg(&out)
        .arg(&source)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert_eq!(result.stderr, b"vcrypt: ZIP password handoff requires a working foreground controlling terminal; nothing was published\n");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}
