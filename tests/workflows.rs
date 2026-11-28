#![cfg(unix)]

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use tempfile::tempdir;
use vaelcrypt_core::{
    Credentials, Encryption, Error, FetchedKeys, KeyKind, Keybook, Member, Recipient, RemoteSource,
    decrypt, encrypt, generate_identity, identity_recipients, write_new_file,
};

fn cli(directory: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vcrypt"));
    command.current_dir(directory).args(args);
    command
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
            "encrypt", "--db", "pins.db", "--group", "ops", "--group", "eng", "--to", "alice",
            "--to", recipient, "--armor", "plain",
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
        &["encrypt", "--to", recipient, "-o", "stdin.age", "-"],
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

    // Synthetic OpenSSH test identity only, generated and discarded in this test.
    ok(&mut external(
        root,
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "test-only", "-f", "locked"],
    ));
    let public = ok(&mut cli(root, &["key", "public", "locked"])).stdout;
    let public = std::str::from_utf8(&public).unwrap().trim();
    let mut envelope = Vec::new();
    encrypt(
        &b"locked"[..],
        &mut envelope,
        Encryption::Recipients(&[public.parse().unwrap()]),
        false,
    )
    .unwrap();
    let identities =
        vaelcrypt_core::Identity::read(File::open(root.join("locked")).unwrap(), TestPassword)
            .unwrap();
    let mut plain = Vec::new();
    decrypt(
        envelope.as_slice(),
        &mut plain,
        Credentials::Identities(&identities),
    )
    .unwrap();
    assert_eq!(plain, b"locked");
}

#[derive(Clone)]
struct TestPassword;

impl vaelcrypt_core::Callbacks for TestPassword {
    fn display_message(&self, _: &str) {}
    fn confirm(&self, _: &str, _: &str, _: Option<&str>) -> Option<bool> {
        None
    }
    fn request_public_string(&self, _: &str) -> Option<String> {
        None
    }
    fn request_passphrase(&self, _: &str) -> Option<vaelcrypt_core::SecretString> {
        Some("test-only".into())
    }
}

#[test]
fn file_publication_preserves_existing_entries_and_hides_failures() {
    let root = tempdir().unwrap();
    let root = root.path();
    let path = root.join("out");
    let error = write_new_file(&path, |file| {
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

    let database = root.join("keybook");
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

    let unrelated = root.join("unrelated");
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
