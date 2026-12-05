use std::{
    ffi::OsStr,
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

use age::secrecy::ExposeSecret;

fn cli(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vcrypt"));
    command
        .current_dir(dir)
        .env("XDG_CONFIG_HOME", dir.join("config"));
    command
}

fn key(dir: &Path, filename: &str) -> String {
    let identity = age::x25519::Identity::generate();
    tempfile::NamedTempFile::new_in(dir)
        .and_then(|mut file| {
            writeln!(file, "{}", identity.to_string().expose_secret())?;
            file.persist_noclobber(dir.join(filename))
                .map_err(|e| e.error)?;
            Ok(())
        })
        .unwrap();
    identity.to_public().to_string()
}

fn run(dir: &Path, args: &[&str]) -> Output {
    cli(dir).args(args).output().unwrap()
}

fn ok(output: Output) -> Output {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn document_commands_are_explicit_and_never_treat_preview_as_verification() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let public = key(root, "synthetic.identity");
    fs::write(root.join("original"), b"\0synthetic\0\xff").unwrap();
    let seal = [
        "document",
        "seal",
        "--no-self",
        "--mime=text/plain",
        "-o",
        "renamed",
        "--to",
        &public,
        "original",
    ];
    assert_eq!(run(root, &seal).status.code(), Some(2));
    assert!(!root.join("renamed").exists());
    let mut seal = seal.to_vec();
    seal.insert(2, "--public-metadata");
    let sealed = ok(run(root, &seal));
    assert!(sealed.stdout.is_empty());
    let warning = String::from_utf8(sealed.stderr).unwrap();
    assert!(warning.contains("anyone holding"));
    assert!(!warning.contains("text/plain"));

    let wrapper = fs::read(root.join("renamed")).unwrap();
    let len = usize::from(u16::from_be_bytes([wrapper[11], wrapper[12]]));
    fs::write(root.join("header-only"), &wrapper[..len]).unwrap();
    for input in ["renamed", "header-only"] {
        let preview = ok(run(root, &["document", "inspect", input]));
        assert!(preview.stderr.is_empty());
        let preview = String::from_utf8(preview.stdout).unwrap();
        assert!(preview.contains("Declared / unverified (encrypted body not checked)"));
        assert!(preview.contains("MIME: text/plain"));
        assert!(
            preview
                .lines()
                .any(|line| line.starts_with("Encryption time (UTC): ") && line.ends_with('Z'))
        );
    }
    let mut stdin = cli(root)
        .args(["document", "inspect", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    stdin
        .stdin
        .take()
        .unwrap()
        .write_all(&wrapper[..len])
        .unwrap();
    let preview = ok(stdin.wait_with_output().unwrap());
    assert!(
        preview
            .stdout
            .windows(b"Declared / unverified".len())
            .any(|bytes| bytes == b"Declared / unverified")
    );
    assert_eq!(
        run(
            root,
            &[
                "document",
                "inspect",
                "--identity=synthetic.identity",
                "renamed"
            ]
        )
        .status
        .code(),
        Some(2)
    );
    let ordinary = ok(run(
        root,
        &["encrypt", "--no-self", "--to", &public, "original"],
    ));
    assert!(ordinary.stdout.is_empty());
    assert!(
        fs::read(root.join("original.age"))
            .unwrap()
            .starts_with(b"age-encryption.org/v1\n")
    );
    assert!(
        !run(root, &["document", "inspect", "original.age"])
            .status
            .success()
    );
}

#[test]
fn export_requires_independent_output_selection_and_preserves_exact_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let source = key(root, "source.identity");
    let export = key(root, "export.identity");
    let original = b"vaelcrypt:bound-document:v1\0\xff";
    fs::write(root.join("message"), original).unwrap();
    ok(run(
        root,
        &[
            "document",
            "seal",
            "--public-metadata",
            "--no-self",
            "-o",
            "message.vcrypt",
            "--to",
            &source,
            "message",
        ],
    ));
    let export_args = [
        "document",
        "export-age",
        "-i",
        "source.identity",
        "-o",
        "standard.age",
    ];
    assert_eq!(
        run(root, &[&export_args[..], &["message.vcrypt"]].concat())
            .status
            .code(),
        Some(2)
    );
    let explicit = [&export_args[..], &["--to", &export, "message.vcrypt"]].concat();
    ok(run(root, &explicit));
    let ciphertext = fs::read(root.join("standard.age")).unwrap();
    assert!(ciphertext.starts_with(b"age-encryption.org/v1\n"));
    let decrypt = |key_name: &str| {
        use vaelcrypt_core::{Credentials, Identity, NoCallbacks};
        let private =
            Identity::read(fs::File::open(root.join(key_name)).unwrap(), NoCallbacks).unwrap();
        let mut bytes = Vec::new();
        vaelcrypt_core::decrypt(
            &ciphertext[..],
            &mut bytes,
            Credentials::Identities(&private),
        )
        .map(|()| bytes)
    };
    assert_eq!(decrypt("export.identity").unwrap(), original);
    assert!(decrypt("source.identity").is_err());
    #[cfg(target_os = "linux")]
    {
        let stock = ok(Command::new("age")
            .current_dir(root)
            .args(["-d", "-i", "export.identity", "standard.age"])
            .output()
            .unwrap());
        assert_eq!(stock.stdout, original);
    }
    assert!(!run(root, &explicit).status.success());
    assert_eq!(fs::read(root.join("standard.age")).unwrap(), ciphertext);

    let mut wrapper = fs::read(root.join("message.vcrypt")).unwrap();
    wrapper[23] = b'b'; // syntactically valid but not the bound MIME
    fs::write(root.join("tampered"), wrapper).unwrap();
    let failure = run(
        root,
        &[
            "document",
            "export-age",
            "-i",
            "source.identity",
            "-o",
            "not-written",
            "--to",
            &export,
            "tampered",
        ],
    );
    assert!(!failure.status.success());
    assert!(
        String::from_utf8(failure.stderr)
            .unwrap()
            .contains("not bound")
    );
    assert!(!root.join("not-written").exists());
}

#[test]
fn recovery_revalidates_the_source_and_preserves_no_replace() {
    let temporary = match std::env::var_os("VAELCRYPT_TEST_PRIVATE_ROOT") {
        Some(path) => tempfile::tempdir_in(path).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    let root = temporary.path();
    let recipient = key(root, "synthetic.identity");
    fs::write(root.join("message"), b"exact\0\xff").unwrap();
    ok(run(
        root,
        &[
            "document",
            "seal",
            "--public-metadata",
            "--no-self",
            "-o",
            "wrapper",
            "--to",
            &recipient,
            "message",
        ],
    ));
    let recover = [
        "document",
        "recover",
        "-i",
        "synthetic.identity",
        "-o",
        "recovered",
        "wrapper",
    ];
    if !vaelcrypt_core::PRIVATE_FILE_OUTPUT_AVAILABLE {
        let failure = run(root, &recover);
        assert!(!failure.status.success());
        assert!(
            String::from_utf8(failure.stderr)
                .unwrap()
                .contains("private file output")
        );
        assert!(!root.join("recovered").exists());
        return;
    }
    let original_wrapper = fs::read(root.join("wrapper")).unwrap();
    ok(run(root, &["document", "inspect", "wrapper"]));
    let mut corrupt = original_wrapper.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(root.join("wrapper"), corrupt).unwrap();
    assert!(!run(root, &recover).status.success());
    assert!(!root.join("recovered").exists());
    fs::write(root.join("wrapper"), original_wrapper).unwrap();
    ok(run(root, &recover));
    assert_eq!(fs::read(root.join("recovered")).unwrap(), b"exact\0\xff");
    assert!(!run(root, &recover).status.success());
    assert_eq!(fs::read(root.join("recovered")).unwrap(), b"exact\0\xff");
    assert!(fs::read_dir(root).unwrap().all(|entry| {
        ["message", "recovered", "wrapper", "synthetic.identity"]
            .iter()
            .any(|name| entry.as_ref().unwrap().file_name() == OsStr::new(name))
    }));
}
