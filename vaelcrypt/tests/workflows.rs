#![cfg(any(
    target_os = "linux",
    all(target_os = "macos", feature = "experimental-private-output")
))]

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tempfile::tempdir;
use vaelcrypt_core::{
    Credentials, Encryption, Error, FetchedKeys, KeyKind, Keybook, Member, Recipient, RemoteSource,
    decrypt, encrypt, generate_identity, identity_recipients, write_new_file,
};

fn cli(directory: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vcrypt"));
    command
        .current_dir(directory)
        .env("XDG_CONFIG_HOME", directory.join("config"))
        .env("XDG_DATA_HOME", directory.join("data"))
        .args(args);
    command
}

#[cfg(target_os = "linux")]
#[test]
fn default_keybook_protects_metadata_without_changing_existing_permissions() {
    let fixture = tempdir().unwrap();
    let root = fixture.path();
    let app = root.join("data/vaelcrypt");
    let book = app.join("keybook.sqlite3");
    ok(&mut cli(root, &["group", "create", "synthetic-team"]));
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&app), 0o700);
    assert_eq!(mode(&book), 0o600);
    fs::set_permissions(&book, fs::Permissions::from_mode(0o644)).unwrap();
    let before = fs::read(&book).unwrap();
    let refused = cli(root, &["group", "delete", "synthetic-team"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("mode 0700"));
    assert_eq!(fs::read(&book).unwrap(), before);
    assert_eq!(mode(&book), 0o644);
    fs::set_permissions(&book, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&app, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        !cli(root, &["group", "list"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(mode(&app), 0o755);
    fs::set_permissions(&app, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        ok(&mut cli(root, &["group", "list"])).stdout,
        b"synthetic-team\n"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn default_keybook_rejects_a_replaceable_ancestor_before_touching_sqlite() {
    let fixture = tempdir().unwrap();
    let root = fixture.path();
    let app = root.join("data/vaelcrypt");
    let book = app.join("keybook.sqlite3");
    ok(&mut cli(root, &["group", "create", "synthetic-team"]));
    let before = fs::read(&book).unwrap();
    fs::set_permissions(root.join("data"), fs::Permissions::from_mode(0o777)).unwrap();
    let refused = cli(root, &["group", "delete", "synthetic-team"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("mode 0700"));
    assert_eq!(fs::read(&book).unwrap(), before);
    assert!(fs::read_dir(&app).unwrap().count() == 1);
    let new = root.join("data/missing");
    assert!(
        !cli(root, &["group", "list"])
            .env("XDG_DATA_HOME", &new)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!new.exists());
    fs::set_permissions(root.join("data"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        ok(&mut cli(root, &["group", "list"])).stdout,
        b"synthetic-team\n"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn configured_sender_uses_ordinary_age_recipients_for_files_and_bundles() {
    let root = tempdir().unwrap();
    let root = root.path();
    fs::write(root.join("plain"), b"file payload").unwrap();
    let sender = generate_identity(&root.join("sender"), KeyKind::Age).unwrap();
    let other = generate_identity(&root.join("other"), KeyKind::Age).unwrap();
    ok(&mut cli(root, &["key", "self", "set", sender.as_str()]));
    assert_eq!(
        ok(&mut cli(root, &["key", "self", "show"])).stdout,
        format!("{}\n", sender.as_str()).as_bytes()
    );
    assert!(!root.join("data").exists()); // The default keybook is not created or changed.
    ok(&mut cli(
        root,
        &["group", "create", "--db", "pins.db", "team"],
    ));
    ok(&mut cli(
        root,
        &["group", "add", "--db", "pins.db", "team", other.as_str()],
    ));
    for command in ["encrypt", "bundle"] {
        for opt_out in [false, true] {
            let file = format!("{command}-{opt_out}.age");
            let mut args = vec![command, "-o", &file, "plain"];
            if command == "encrypt" {
                args.extend(["--to", other.as_str()]);
            } else {
                args.extend(["--db", "pins.db", "--group", "team"]);
            }
            if opt_out {
                args.push("--no-self");
            }
            let output = ok(&mut cli(root, &args));
            assert!(output.stdout.is_empty());
            assert!(output.stderr.is_empty());
            let payload = ok(&mut external(root, "age", &["-d", "-i", "other", &file])).stdout;
            if command == "encrypt" {
                assert_eq!(payload, b"file payload");
            } else {
                let archive = zstd_fixture(&payload);
                assert_eq!(archive, b"file payload");
            }
            let result = external(root, "age", &["-d", "-i", "sender", &file])
                .output()
                .unwrap();
            assert_eq!(result.status.success(), !opt_out);
            if !opt_out {
                assert_eq!(result.stdout, payload);
            }
        }
    }

    // The switch controls auto-inclusion, not explicitly requested entries.
    ok(&mut cli(
        root,
        &["encrypt", "--no-self", "--to", sender.as_str(), "plain"],
    ));
    assert_eq!(
        ok(&mut external(
            root,
            "age",
            &["-d", "-i", "sender", "plain.age"]
        ))
        .stdout,
        b"file payload"
    );
    ok(&mut cli(root, &["key", "self", "clear"]));
    assert!(!root.join("config/vaelcrypt/sender-recipient").exists());
    assert!(root.join("sender").is_file());
    let result = ok(&mut cli(
        root,
        &[
            "encrypt",
            "--to",
            other.as_str(),
            "-o",
            "missing.age",
            "plain",
        ],
    ));
    assert!(String::from_utf8_lossy(&result.stderr).contains("no own public key configured"));
    assert_eq!(
        ok(&mut external(
            root,
            "age",
            &["-d", "-i", "other", "missing.age"]
        ))
        .stdout,
        b"file payload"
    );
}

#[cfg(target_os = "linux")]
fn zstd_fixture(payload: &[u8]) -> Vec<u8> {
    let root = tempdir().unwrap();
    fs::write(root.path().join("bundle.tar.zst"), payload).unwrap();
    ok(&mut external(
        root.path(),
        "tar",
        &["--zstd", "-xOf", "bundle.tar.zst", "plain"],
    ))
    .stdout
}

#[cfg(target_os = "linux")]
#[test]
fn dangling_sender_config_directory_blocks_encryption_unless_opted_out() {
    let root = tempdir().unwrap();
    let root = root.path();
    let recipient = generate_identity(&root.join("recipient"), KeyKind::Age).unwrap();
    ok(&mut cli(root, &["key", "self", "set", recipient.as_str()]));
    let config = root.join("config/vaelcrypt");
    let saved = root.join("saved-config");
    fs::rename(&config, &saved).unwrap();
    symlink("missing-target", &config).unwrap();
    fs::write(root.join("plain"), b"fixture").unwrap();
    let args = ["encrypt", "--to", recipient.as_str(), "plain"];
    fails(
        &mut cli(root, &args),
        "could not read own public key settings",
    );
    assert!(!root.join("plain.age").exists());
    ok(cli(root, &args).arg("--no-self"));
    fs::remove_file(root.join("plain.age")).unwrap();
    fs::remove_file(&config).unwrap();

    // A redirect higher up the path must not make a missing descendant look
    // like a legitimately absent sender entry either.
    fs::remove_dir(root.join("config")).unwrap();
    symlink("missing-target", root.join("config")).unwrap();
    fails(
        &mut cli(root, &args),
        "could not read own public key settings",
    );
    assert!(!root.join("plain.age").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn invalid_sender_settings_fail_closed_without_echoing_input() {
    let root = tempdir().unwrap();
    let root = root.path();
    let sender = generate_identity(&root.join("sender"), KeyKind::SshEd25519).unwrap();
    let settings = root.join("config/vaelcrypt/sender-recipient");
    let unexpected = "synthetic-private-material";
    let initial = format!("{} {unexpected}", sender.as_str());
    ok(&mut cli(root, &["key", "self", "set", &initial]));
    assert_eq!(
        fs::read_to_string(&settings).unwrap(),
        format!("{}\n", sender.as_str())
    );
    let malformed = cli(root, &["key", "self", "set", unexpected])
        .output()
        .unwrap();
    assert!(!malformed.status.success());
    assert!(malformed.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&malformed.stderr).contains(unexpected));
    assert_eq!(
        fs::read_to_string(&settings).unwrap().trim(),
        sender.as_str()
    );

    fs::write(root.join("plain"), b"payload").unwrap();
    for input in [
        vec![0xff],
        Vec::new(),
        vec![b'x'; 20_000],
        format!("{}\n{unexpected}\n", sender.as_str()).into_bytes(),
        initial.into_bytes(),
    ] {
        fs::write(&settings, input).unwrap();
        let result = cli(root, &["encrypt", "--to", sender.as_str(), "plain"])
            .output()
            .unwrap();
        assert!(!result.status.success());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("own public key settings are invalid"),
            "{stderr}"
        );
        assert!(!stderr.contains(unexpected));
        assert!(result.stdout.is_empty());
        assert!(!root.join("plain.age").exists());
    }
    fs::remove_file(&settings).unwrap();
    fs::create_dir(&settings).unwrap();
    fails(
        &mut cli(root, &["encrypt", "--to", sender.as_str(), "plain"]),
        "could not read own public key settings",
    );
    fs::remove_dir(&settings).unwrap();
    symlink("missing-target", &settings).unwrap();
    fails(
        &mut cli(root, &["key", "self", "show"]),
        "could not read own public key settings",
    );
    ok(&mut cli(
        root,
        &["encrypt", "--to", sender.as_str(), "--no-self", "plain"],
    ));
    ok(&mut cli(root, &["key", "self", "clear"]));
    assert!(!settings.is_symlink());
    fails(
        &mut cli(root, &["encrypt", "--passphrase", "--no-self", "plain"]),
        "invalid arguments",
    );
    fails(
        &mut cli(
            root,
            &[
                "bundle",
                "--passphrase",
                "--no-self",
                "-o",
                "bundle.age",
                "plain",
            ],
        ),
        "invalid arguments",
    );
}

fn external(directory: &Path, program: &str, args: &[&str]) -> Command {
    let mut command = Command::new(program);
    command.current_dir(directory).args(args);
    command
}

fn ok(command: &mut Command) -> Output {
    let result = command
        .output()
        .expect("could not launch required test command");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn fails(command: &mut Command, message: &str) {
    let result = command.output().unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains(message),
        "{result:?}"
    );
}

#[test]
fn cli_interoperates_with_age_and_seals_pinned_groups_offline() {
    let root = tempdir().unwrap();
    let root = root.path();
    let mut bytes = vec![0; 512 * 1024 + 9];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = index as u8;
    }
    fs::write(root.join("plain"), &bytes).unwrap();

    let printed = ok(&mut cli(root, &["key", "generate", "age", "-o", "native"])).stdout;
    let recipient = std::str::from_utf8(&printed).unwrap().trim();
    assert!(recipient.starts_with("age1"));
    assert_eq!(
        ok(&mut cli(root, &["key", "public", "native"])).stdout,
        printed
    );
    assert_eq!(
        ok(&mut external(root, "age-keygen", &["-y", "native"])).stdout,
        printed
    );
    assert_eq!(
        fs::metadata(root.join("native"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    fails(
        &mut cli(root, &["key", "generate", "age", "-o", "native"]),
        "output already exists",
    );
    assert_eq!(
        ok(&mut cli(root, &["key", "public", "native"])).stdout,
        printed
    );

    ok(&mut cli(
        root,
        &[
            "key", "add", "--db", "pins.db", "--name", "alice", recipient,
        ],
    ));
    let list = ok(&mut cli(
        root,
        &["key", "list", "--db", "pins.db", "--search", "ALIC"],
    ))
    .stdout;
    assert!(String::from_utf8(list).unwrap().contains("alice"));
    ok(&mut cli(
        root,
        &["group", "create", "--db", "pins.db", "eng"],
    ));
    ok(&mut cli(
        root,
        &["group", "create", "--db", "pins.db", "ops"],
    ));
    ok(&mut cli(
        root,
        &["group", "add", "--db", "pins.db", "eng", "alice", recipient],
    ));
    ok(&mut cli(
        root,
        &["group", "add", "--db", "pins.db", "ops", "@eng"],
    ));
    assert_eq!(
        ok(&mut cli(root, &["group", "show", "--db", "pins.db", "ops"])).stdout,
        b"@eng\n"
    );

    ok(&mut cli(
        root,
        &[
            "encrypt",
            "--db",
            "pins.db",
            "--group",
            "ops",
            "--group",
            "eng",
            "--to",
            "alice",
            "--to",
            recipient,
            "--armor",
            "--no-self",
            "plain",
        ],
    ));
    assert!(
        fs::read(root.join("plain.age"))
            .unwrap()
            .starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    );
    ok(&mut external(
        root,
        "age",
        &["-d", "-i", "native", "-o", "age.out", "plain.age"],
    ));
    assert_eq!(fs::read(root.join("age.out")).unwrap(), bytes);

    ok(&mut external(
        root,
        "age",
        &["-r", recipient, "-o", "incoming.age", "plain"],
    ));
    ok(&mut cli(root, &["decrypt", "-i", "native", "incoming.age"]));
    assert_eq!(fs::read(root.join("incoming")).unwrap(), bytes);
    fails(
        &mut cli(
            root,
            &["decrypt", "-i", "native", "-o", "plain", "incoming.age"],
        ),
        "output already exists",
    );
    assert_eq!(fs::read(root.join("plain")).unwrap(), bytes);

    let mut command = cli(
        root,
        &[
            "encrypt",
            "--no-self",
            "--to",
            recipient,
            "-o",
            "stdin.age",
            "-",
        ],
    );
    let mut child = command
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&bytes).unwrap();
    let status = child.wait_with_output().unwrap();
    assert!(status.status.success(), "{status:?}");
    assert_eq!(
        ok(&mut external(
            root,
            "age",
            &["-d", "-i", "native", "stdin.age"]
        ))
        .stdout,
        bytes
    );
    fails(
        &mut cli(
            root,
            &["encrypt", "--to", recipient, "--passphrase", "plain"],
        ),
        "invalid arguments",
    );
    fails(
        &mut cli(
            root,
            &["key", "refresh", "--db", "never.db", "github:alice"],
        ),
        "interactive terminal",
    );
    assert!(!root.join("never.db").exists());
}

#[test]
fn openssh_keys_interoperate_in_both_directions() {
    let root = tempdir().unwrap();
    let root = root.path();
    fs::write(root.join("plain"), b"this is an SSH age payload").unwrap();
    let printed = ok(&mut cli(
        root,
        &["key", "generate", "ssh-ed25519", "-o", "ed"],
    ))
    .stdout;
    assert!(printed.starts_with(b"ssh-ed25519 "));
    assert_eq!(ok(&mut cli(root, &["key", "public", "ed"])).stdout, printed);
    assert_eq!(
        ok(&mut external(root, "ssh-keygen", &["-y", "-f", "ed"])).stdout,
        printed
    );
    assert_eq!(
        fs::metadata(root.join("ed")).unwrap().permissions().mode() & 0o777,
        0o600
    );

    ok(&mut external(
        root,
        "ssh-keygen",
        &["-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", "rsa"],
    ));
    let rsa = fs::read_to_string(root.join("rsa.pub")).unwrap();
    let ed = std::str::from_utf8(&printed).unwrap().trim();
    ok(&mut cli(
        root,
        &[
            "encrypt",
            "--no-self",
            "--to",
            ed,
            "--to",
            rsa.trim(),
            "-o",
            "both.age",
            "plain",
        ],
    ));
    for identity in ["ed", "rsa"] {
        let out = ok(&mut external(
            root,
            "age",
            &["-d", "-i", identity, "both.age"],
        ));
        assert_eq!(out.stdout, b"this is an SSH age payload");
    }
    ok(&mut cli(
        root,
        &[
            "decrypt", "-i", "ed", "-i", "rsa", "-o", "rsa.out", "both.age",
        ],
    ));
    assert_eq!(
        fs::read(root.join("rsa.out")).unwrap(),
        b"this is an SSH age payload"
    );
    ok(&mut external(
        root,
        "age",
        &["-R", "rsa.pub", "-o", "in.age", "plain"],
    ));
    ok(&mut cli(root, &["decrypt", "-i", "rsa", "in.age"]));
    assert_eq!(
        fs::read(root.join("in")).unwrap(),
        b"this is an SSH age payload"
    );
}

#[test]
fn encrypted_ssh_unlock_checks_matching_stanzas_and_bounds_work() {
    use age_core::format::{FileKey, Stanza};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use std::collections::HashSet;
    use vaelcrypt_core::{Identity, NoCallbacks};

    let root = tempdir().unwrap();
    let root = root.path();
    // Synthetic OpenSSH test identity only, generated and discarded in this test.
    ok(&mut external(
        root,
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "test-only", "-f", "locked"],
    ));
    let key_file = fs::read(root.join("locked")).unwrap();
    let public = identity_recipients(key_file.as_slice()).unwrap().remove(0);
    let unrelated = generate_identity(&root.join("unrelated"), KeyKind::SshEd25519).unwrap();
    let prompts = Arc::new(AtomicUsize::new(0));
    let password = TestPassword {
        count: Arc::clone(&prompts),
        value: "test-only",
    };
    let identities = Identity::read(key_file.as_slice(), password.clone()).unwrap();

    let mut envelope = Vec::new();
    encrypt(
        &b"unrelated"[..],
        &mut envelope,
        Encryption::Recipients(std::slice::from_ref(&unrelated)),
        false,
    )
    .unwrap();
    assert!(matches!(
        decrypt(
            envelope.as_slice(),
            io::sink(),
            Credentials::Identities(&identities)
        ),
        Err(Error::Decrypt(age::DecryptError::NoMatchingKeys))
    ));
    assert_eq!(prompts.load(Ordering::Relaxed), 0);

    // Put unrelated stanzas before a same-tag candidate whose ephemeral key
    // age skips, then a genuine matching stanza. All are in a valid age header.
    struct WithExtraStanzas {
        recipient: age::ssh::Recipient,
        include_match: bool,
    }
    impl age::Recipient for WithExtraStanzas {
        fn wrap_file_key(
            &self,
            file_key: &FileKey,
        ) -> std::result::Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
            let (mut stanzas, labels) = self.recipient.wrap_file_key(file_key)?;
            let stanza = stanzas.first().unwrap();
            let unrelated_type = Stanza {
                tag: "example-unknown".into(),
                args: stanza.args.clone(),
                body: stanza.body.clone(),
            };
            if !self.include_match {
                return Ok((vec![unrelated_type], labels));
            }
            let skipped_candidate = Stanza {
                tag: stanza.tag.clone(),
                args: vec![stanza.args[0].clone(), "x".into()],
                body: stanza.body.clone(),
            };
            stanzas.splice(0..0, [unrelated_type, skipped_candidate]);
            Ok((stanzas, labels))
        }
    }
    let other: age::ssh::Recipient = unrelated.as_str().parse().unwrap();
    let seal_fixture = |include_match| {
        let recipient = WithExtraStanzas {
            recipient: public.as_str().parse().unwrap(),
            include_match,
        };
        let mut envelope = Vec::new();
        let mut output = age::Encryptor::with_recipients(
            [&other as &dyn age::Recipient, &recipient].into_iter(),
        )
        .unwrap()
        .wrap_output(&mut envelope)
        .unwrap();
        output.write_all(b"locked").unwrap();
        output.finish().unwrap();
        envelope
    };
    assert!(matches!(
        decrypt(
            seal_fixture(false).as_slice(),
            io::sink(),
            Credentials::Identities(&identities)
        ),
        Err(Error::Decrypt(age::DecryptError::NoMatchingKeys))
    ));
    assert_eq!(prompts.load(Ordering::Relaxed), 0);

    let envelope = seal_fixture(true);
    let mut plain = Vec::new();
    decrypt(
        envelope.as_slice(),
        &mut plain,
        Credentials::Identities(&identities),
    )
    .unwrap();
    assert_eq!(plain, b"locked");
    assert_eq!(prompts.load(Ordering::Relaxed), 1);

    // A wrong password on the first identity does not preempt another match.
    let mut fallback = Identity::read(
        key_file.as_slice(),
        TestPassword {
            value: "wrong",
            ..password.clone()
        },
    )
    .unwrap();
    fallback
        .extend(Identity::read(File::open(root.join("unrelated")).unwrap(), NoCallbacks).unwrap());
    decrypt(
        envelope.as_slice(),
        io::sink(),
        Credentials::Identities(&fallback),
    )
    .unwrap();
    assert_eq!(prompts.load(Ordering::Relaxed), 2);

    // Change only the round count on the generated container. This creates a
    // structurally valid invalid fixture without performing the requested KDF.
    let text = std::str::from_utf8(&key_file).unwrap();
    let mut wire = STANDARD
        .decode(
            text.lines()
                .filter(|line| !line.starts_with('-'))
                .collect::<String>(),
        )
        .unwrap();
    fn wire_len(bytes: &[u8]) -> usize {
        u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize
    }
    let mut offset = b"openssh-key-v1\0".len();
    for _ in 0..2 {
        offset += 4 + wire_len(&wire[offset..]);
    }
    let rounds = offset + 8 + wire_len(&wire[offset + 4..]);
    wire[rounds..rounds + 4].copy_from_slice(&65u32.to_be_bytes());
    let encoded = STANDARD.encode(wire);
    let mut modified = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for line in encoded.as_bytes().chunks(70) {
        modified.push_str(std::str::from_utf8(line).unwrap());
        modified.push('\n');
    }
    modified.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    assert!(matches!(
        Identity::read(modified.as_bytes(), password),
        Err(Error::SshWorkFactor)
    ));
    assert_eq!(prompts.load(Ordering::Relaxed), 2);
}

#[derive(Clone)]
struct TestPassword {
    count: Arc<AtomicUsize>,
    value: &'static str,
}

impl vaelcrypt_core::Callbacks for TestPassword {
    fn display_message(&self, _: &str) {}
    fn confirm(&self, _: &str, _: &str, _: Option<&str>) -> Option<bool> {
        None
    }
    fn request_public_string(&self, _: &str) -> Option<String> {
        None
    }
    fn request_passphrase(&self, _: &str) -> Option<vaelcrypt_core::SecretString> {
        self.count.fetch_add(1, Ordering::Relaxed);
        Some(self.value.into())
    }
}

#[test]
fn file_publication_preserves_existing_entries_and_hides_failures() {
    let root = tempdir().unwrap();
    let root = root.path();
    let path = root.join("out");
    let error = write_new_file(&path, |file| {
        assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
        file.write_all(b"unpublished bytes")?;
        Err(io::Error::from(io::ErrorKind::InvalidData).into())
    })
    .unwrap_err();
    assert!(matches!(error, Error::Io(_)));
    assert_eq!(root.read_dir().unwrap().count(), 0);

    let error = write_new_file(&path, |file| {
        file.write_all(b"this shouldn't win")?;
        fs::write(&path, b"racing writer won")?;
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(error, Error::OutputExists));
    assert_eq!(fs::read(&path).unwrap(), b"racing writer won");
    assert_eq!(root.read_dir().unwrap().count(), 1);

    let dangling = root.join("dangling");
    symlink("missing", &dangling).unwrap();
    assert!(matches!(
        write_new_file(&dangling, |_| panic!("writer ran for occupied path")),
        Err(Error::OutputExists)
    ));
    assert!(dangling.symlink_metadata().unwrap().is_symlink());
    assert!(!root.join("missing").exists());

    let public = generate_identity(&root.join("private"), KeyKind::Age).unwrap();
    let mut ciphertext = Vec::new();
    encrypt(
        &vec![5; 256 * 1024][..],
        &mut ciphertext,
        Encryption::Recipients(&[public]),
        false,
    )
    .unwrap();
    let identities = vaelcrypt_core::Identity::read(
        File::open(root.join("private")).unwrap(),
        vaelcrypt_core::NoCallbacks,
    )
    .unwrap();
    let broken = root.join("broken.out");
    ciphertext.pop();
    assert!(
        write_new_file(&broken, |output| {
            decrypt(
                ciphertext.as_slice(),
                output,
                Credentials::Identities(&identities),
            )
        })
        .is_err()
    );
    assert!(!broken.exists());
    assert_eq!(root.read_dir().unwrap().count(), 3);
}

#[test]
fn remote_preview_requires_application_and_stale_changes_fail_atomically() {
    let root = tempdir().unwrap();
    let root = root.path();
    let source: RemoteSource = "github:ALIce".parse().unwrap();
    assert_eq!(source.to_string(), "github:alice");
    for (account, endpoint) in [
        ("github:ALIce", "https://github.com/alice.keys"),
        ("gitlab:B-ob", "https://gitlab.com/b-ob.keys"),
        ("codeberg:Carol", "https://codeberg.org/carol.keys"),
        ("srht:dan", "https://meta.sr.ht/~dan.keys"),
    ] {
        assert_eq!(
            account.parse::<RemoteSource>().unwrap().endpoint(),
            endpoint
        );
    }
    for invalid in [
        "https://host/x",
        "github:../bob",
        "gitlab:a?x",
        "srht:/a",
        "github:%2e",
        "github:a\n",
    ] {
        assert!(invalid.parse::<RemoteSource>().is_err());
    }
    let one = generate_identity(&root.join("one"), KeyKind::SshEd25519).unwrap();
    let two = generate_identity(&root.join("two"), KeyKind::SshEd25519).unwrap();
    let three = generate_identity(&root.join("three"), KeyKind::SshEd25519).unwrap();
    ok(&mut external(
        root,
        "ssh-keygen",
        &["-q", "-t", "ecdsa", "-N", "", "-f", "ecdsa"],
    ));
    let unsupported = fs::read_to_string(root.join("ecdsa.pub")).unwrap();
    let first_body = format!(
        "{} ignored comment\n{}\n{unsupported}",
        one.as_str(),
        one.as_str()
    );
    let first = FetchedKeys::parse(source.clone(), first_body.as_bytes()).unwrap();
    assert_eq!(first.keys().len(), 1);
    assert_eq!(first.skipped().get("ecdsa-sha2-nistp256"), Some(&1));

    let physical_root = root.canonicalize().unwrap();
    let database = physical_root.join("keybook");
    let mut book = Keybook::open(&database).unwrap();
    let mut concurrent = Keybook::open(&database).unwrap();
    let import = book.preview_import(first).unwrap();
    assert_eq!(import.added().len(), 1);
    assert!(book.contacts(None).unwrap().is_empty());
    book.apply_pins(import).unwrap();
    assert_eq!(book.contacts(Some(&one.fingerprint())).unwrap().len(), 1);
    assert_eq!(book.contacts(Some("ssh-ed25519")).unwrap().len(), 1);
    assert!(book.contacts(Some("%")).unwrap().is_empty());
    let contact = Member::Contact(source.to_string());
    book.create_group("parent").unwrap();
    book.create_group("nested").unwrap();
    assert!(matches!(
        book.resolve(&[Member::Group("parent".into())]),
        Err(Error::EmptyGroup)
    ));
    book.add_members("parent", &[Member::Group("nested".into())])
        .unwrap();
    assert!(matches!(
        book.add_members("nested", &[contact.clone(), Member::Group("parent".into())]),
        Err(Error::GroupCycle)
    ));
    assert!(book.group_members("nested").unwrap().is_empty());
    book.add_members("nested", &[contact.clone(), Member::Key(one.clone())])
        .unwrap();
    assert_eq!(
        book.resolve(&[Member::Group("parent".into()), contact.clone()])
            .unwrap()
            .len(),
        1
    );

    for invalid in [
        b"".as_slice(),
        b"ssh-ed25519 bad\n",
        b"<html>server outage</html>\n",
    ] {
        assert!(matches!(
            FetchedKeys::parse(source.clone(), invalid),
            Err(Error::RemoteKeys)
        ));
    }
    assert!(matches!(
        FetchedKeys::parse(source.clone(), unsupported.as_bytes()),
        Err(Error::RemoteUnsupported(1))
    ));
    assert!(matches!(
        FetchedKeys::parse(source.clone(), &vec![b'x'; 300_000]),
        Err(Error::RemoteResponse)
    ));
    let slow = book
        .preview_refresh(FetchedKeys::parse(source.clone(), two.as_str().as_bytes()).unwrap())
        .unwrap();
    assert_eq!(slow.added()[0].as_str(), two.as_str());
    assert_eq!(slow.removed()[0].as_str(), one.as_str());
    assert_eq!(
        book.resolve(std::slice::from_ref(&contact)).unwrap()[0].as_str(),
        one.as_str()
    );
    let fast = concurrent
        .preview_refresh(FetchedKeys::parse(source.clone(), three.as_str().as_bytes()).unwrap())
        .unwrap();
    concurrent.apply_pins(fast).unwrap();
    assert!(matches!(book.apply_pins(slow), Err(Error::StaleUpdate)));
    assert_eq!(
        book.resolve(&[contact]).unwrap()[0].as_str(),
        three.as_str()
    );
    let unchanged = book
        .preview_refresh(FetchedKeys::parse(source, three.as_str().as_bytes()).unwrap())
        .unwrap();
    assert!(!unchanged.changed());
    book.apply_pins(unchanged).unwrap();

    let unrelated = physical_root.join("unrelated");
    let connection = rusqlite::Connection::open(&unrelated).unwrap();
    connection
        .execute_batch("CREATE TABLE data (value TEXT); INSERT INTO data VALUES ('keep');")
        .unwrap();
    assert!(matches!(Keybook::open(&unrelated), Err(Error::Schema)));
    let preserved: String = connection
        .query_row("SELECT value FROM data", [], |row| row.get(0))
        .unwrap();
    assert_eq!(preserved, "keep");
}

#[test]
fn passphrase_mode_interoperates_with_age_backend_and_rejects_wrong_credentials() {
    use age::secrecy::SecretString;
    let password = || SecretString::from("generated test passphrase only");
    let mut encrypted = Vec::new();
    encrypt(
        &b"topology"[..],
        &mut encrypted,
        Encryption::Passphrase(password()),
        false,
    )
    .unwrap();
    let decryptor = age::Decryptor::new(encrypted.as_slice()).unwrap();
    assert!(decryptor.is_scrypt());
    let identity = age::scrypt::Identity::new(password());
    let mut plaintext = Vec::new();
    decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .unwrap()
        .read_to_end(&mut plaintext)
        .unwrap();
    assert_eq!(plaintext, b"topology");
    assert!(matches!(
        decrypt(
            encrypted.as_slice(),
            io::sink(),
            Credentials::Identities(&[])
        ),
        Err(Error::CredentialMode)
    ));
    assert!(
        decrypt(
            encrypted.as_slice(),
            io::sink(),
            Credentials::Passphrase("wrong".into())
        )
        .is_err()
    );
    let mut plaintext = Vec::new();
    decrypt(
        encrypted.as_slice(),
        &mut plaintext,
        Credentials::Passphrase(password()),
    )
    .unwrap();
    assert_eq!(plaintext, b"topology");
    assert!(matches!(
        encrypt(
            io::empty(),
            io::sink(),
            Encryption::Passphrase("".into()),
            false
        ),
        Err(Error::EmptyPassphrase)
    ));
}

#[test]
fn rejects_low_order_public_keys_and_oversized_headers() {
    let zero_key =
        bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("age").unwrap(), &[0; 32]).unwrap();
    assert!(matches!(
        zero_key.parse::<Recipient>(),
        Err(Error::Recipient)
    ));
    let mut binary = b"age-encryption.org/v1\n-> ".to_vec();
    binary.extend(std::iter::repeat_n(b'a', 256 * 1024));
    let error = decrypt(binary.as_slice(), io::sink(), Credentials::Identities(&[])).unwrap_err();
    assert!(matches!(error, Error::Decrypt(_)));
    let armor = b"-----BEGIN AGE ENCRYPTED FILE-----\n"
        .as_slice()
        .chain(io::repeat(b'A').take(64 * 1024));
    assert!(decrypt(armor, io::sink(), Credentials::Identities(&[])).is_err());
    assert!(identity_recipients(io::repeat(b'a').take(1024 * 1024 + 1)).is_err());
}

#[test]
fn flat_bundles_are_interoperable_and_reject_unsafe_inputs() {
    let root = tempdir().unwrap();
    let root = root.path();
    let recipient = generate_identity(&root.join("private"), KeyKind::Age).unwrap();
    fs::write(root.join("one.txt"), b"one").unwrap();
    fs::create_dir(root.join("sub")).unwrap();
    fs::write(root.join("sub/two.txt"), b"two").unwrap();
    fs::write(root.join("sub/ONE.TXT"), b"collision").unwrap();
    fs::write(root.join("NUL.txt"), b"reserved").unwrap();
    symlink("one.txt", root.join("link")).unwrap();
    ok(&mut cli(
        root,
        &[
            "bundle",
            "--no-self",
            "--to",
            recipient.as_str(),
            "-o",
            "files.tar.zst.age",
            "one.txt",
            "sub/two.txt",
        ],
    ));
    ok(&mut external(
        root,
        "age",
        &[
            "-d",
            "-i",
            "private",
            "-o",
            "files.tar.zst",
            "files.tar.zst.age",
        ],
    ));
    assert_eq!(
        ok(&mut external(
            root,
            "tar",
            &["--zstd", "-tf", "files.tar.zst"]
        ))
        .stdout,
        b"one.txt\ntwo.txt\n"
    );
    assert_eq!(
        ok(&mut external(
            root,
            "tar",
            &["--zstd", "-xOf", "files.tar.zst", "two.txt"]
        ))
        .stdout,
        b"two"
    );
    for bad in ["sub/ONE.TXT", "NUL.txt", "link", "sub"] {
        fails(
            &mut cli(
                root,
                &[
                    "bundle",
                    "--no-self",
                    "--to",
                    recipient.as_str(),
                    "-o",
                    "invalid.age",
                    "one.txt",
                    bad,
                ],
            ),
            "distinct portable",
        );
        assert!(!root.join("invalid.age").exists());
    }
}
