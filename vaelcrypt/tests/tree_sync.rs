#![cfg(all(target_os = "linux", target_env = "gnu"))]

use age::secrecy::ExposeSecret;
use std::{
    fs::{self, File},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output, Stdio},
};
use vaelcrypt_core::{
    Credentials, Encryption, Error, Identity, NoCallbacks, Publication, VerifiedCiphertextTarget,
    ZipPasswordDelivery, create_encrypted_zip, create_encrypted_zip_report, extract_archive,
};

const CORE_CHILD: &str = "VAELCRYPT_TEST_CORE_SYNC_FIXTURE";

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vcrypt"))
}

fn stderr(output: &Output) -> String {
    assert!(output.stdout.is_empty());
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn failed_precommit_flush_rolls_back_but_failed_parent_flush_is_a_successful_warning() {
    if let Some(work) = std::env::var_os(CORE_CHILD) {
        check_core_publication(Path::new(&work));
        return;
    }

    let work = tempfile::tempdir().unwrap();
    let preload = work.path().join("fail-tree-sync.so");
    let c = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fail-tree-sync.c");
    assert!(
        Command::new("cc")
            .args(["-Wall", "-Wextra", "-Werror", "-shared", "-fPIC"])
            .arg(c)
            .arg("-o")
            .arg(&preload)
            .arg("-ldl")
            .status()
            .unwrap()
            .success()
    );
    let out = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::home_dir().unwrap())
        .unwrap();
    let parent = out.path().canonicalize().unwrap();
    let tree = work.path().join("tree");
    let nested = tree.join("nested");
    fs::create_dir_all(&nested).unwrap();
    let input = nested.join("file.txt");
    let payload = b"tree sync integration fixture";
    fs::write(&input, payload).unwrap();
    let sealed = work.path().join("tree.age");
    let key = age::x25519::Identity::generate();
    let public = key.to_public().to_string();
    let identity = work.path().join("identity");
    fs::write(&identity, key.to_string().expose_secret()).unwrap();
    let pack = cli()
        .args(["archive", "--no-self", "--to", &public, "-o"])
        .arg(&sealed)
        .arg(&tree)
        .output()
        .unwrap();
    assert!(pack.status.success(), "{}", stderr(&pack));

    // A fresh process lets the test-only fsync fault affect direct core calls
    // without changing the parent test harness or adding a production hook.
    let direct = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "failed_precommit_flush_rolls_back_but_failed_parent_flush_is_a_successful_warning",
        ])
        .env("LD_PRELOAD", &preload)
        .env("VAELCRYPT_TEST_SYNC_PARENT", &parent)
        .env("VAELCRYPT_TEST_SYNC_PHASE", "parent")
        .env(CORE_CHILD, work.path())
        .output()
        .unwrap();
    assert!(
        direct.status.success(),
        "{}",
        String::from_utf8_lossy(&direct.stdout)
    );

    for (verb, before) in [("extract", "descendant"), ("zip", "root")] {
        let dest = parent.join(verb);
        let run = |dest: &Path, phase: Option<&str>, stderr_sink: Option<Stdio>| {
            let mut command = cli();
            match verb {
                "extract" => {
                    command.args(["extract", "-i"]).arg(&identity).arg(&sealed);
                }
                _ => {
                    command
                        .args(["zip", "create", "--no-self", "--to", &public])
                        .arg(&input);
                }
            }
            command.arg("-o").arg(dest);
            if let Some(phase) = phase {
                command
                    .env("LD_PRELOAD", &preload)
                    .env("VAELCRYPT_TEST_SYNC_PARENT", &parent)
                    .env("VAELCRYPT_TEST_SYNC_PHASE", phase);
            }
            if let Some(sink) = stderr_sink {
                command.stderr(sink);
            }
            command.output().unwrap()
        };
        let count = parent.read_dir().unwrap().count();
        let failed = run(&dest, Some(before), None);
        assert_eq!(failed.status.code(), Some(1), "{}", stderr(&failed));
        assert!(stderr(&failed).contains("staging I/O failed"));
        assert!(!dest.exists());
        assert_eq!(parent.read_dir().unwrap().count(), count);

        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let full = File::options().write(true).open("/dev/full").unwrap();
        let sinks = [
            ("writable", None),
            ("full", Some(full.into())),
            ("closed-pipe", Some(writer.into())),
        ];
        for (index, (sink_name, sink)) in sinks.into_iter().enumerate() {
            let dest = if sink.is_none() {
                dest.clone()
            } else {
                parent.join(format!("{verb}-{sink_name}"))
            };
            let warning = run(&dest, Some("parent"), sink);
            let message = stderr(&warning);
            assert_eq!(
                warning.status.code(),
                Some(0),
                "{verb}, stderr={sink_name}: {message}"
            );
            if index == 0 {
                assert!(
                    message.contains("warning:")
                        && message.contains("durability")
                        && message.contains("do not retry"),
                    "{message}"
                );
                assert!(!message.contains("leftovers"), "{message}");
            }
            let expected_count = count + index + 1;
            assert_eq!(parent.read_dir().unwrap().count(), expected_count);

            let artifacts = if verb == "extract" {
                let file = dest.join("tree/nested/file.txt");
                assert_eq!(fs::read(&file).unwrap(), payload);
                vec![file]
            } else {
                vec![dest.join("archive.zip"), dest.join("password.age")]
            };
            let bytes: Vec<_> = artifacts
                .iter()
                .map(|file| fs::read(file).unwrap())
                .collect();
            assert!(bytes.iter().all(|data| !data.is_empty()));
            let contender = run(&dest, None, None);
            assert_eq!(contender.status.code(), Some(1), "{}", stderr(&contender));
            assert!(stderr(&contender).contains("already exists"));
            for (file, original) in artifacts.iter().zip(&bytes) {
                assert_eq!(&fs::read(file).unwrap(), original);
            }
            assert_eq!(parent.read_dir().unwrap().count(), expected_count);
        }
    }
}

fn check_core_publication(work: &Path) {
    let parent = std::path::PathBuf::from(std::env::var_os("VAELCRYPT_TEST_SYNC_PARENT").unwrap());
    let identity = Identity::read(File::open(work.join("identity")).unwrap(), NoCallbacks).unwrap();
    let recipient =
        vaelcrypt_core::identity_recipients(File::open(work.join("identity")).unwrap()).unwrap();
    let input = [work.join("tree/nested/file.txt")];
    let delivery = || ZipPasswordDelivery::Recipients(&recipient);
    let restore = parent.join("core-restored");
    let zip = parent.join("core-zip");
    let legacy_zip = parent.join("legacy-zip");
    let extraction = extract_archive(
        File::open(work.join("tree.age")).unwrap(),
        &restore,
        Credentials::Identities(&identity),
    );
    assert_eq!(extraction.unwrap(), Publication::DurabilityUnconfirmed);
    assert_eq!(
        fs::read(restore.join("tree/nested/file.txt")).unwrap(),
        fs::read(&input[0]).unwrap()
    );
    assert_eq!(
        create_encrypted_zip_report(&input, &zip, delivery()).unwrap(),
        Publication::DurabilityUnconfirmed
    );
    assert!(matches!(
        create_encrypted_zip(&input, &legacy_zip, delivery()),
        Err(Error::ZipPublishedNotSynced)
    ));
    for destination in [zip, legacy_zip] {
        assert!(destination.join("archive.zip").is_file());
        assert!(destination.join("password.age").is_file());
    }
    let age = parent.join("guarded.age");
    let acquire = || VerifiedCiphertextTarget::acquire(&age, &|_| Ok(()));
    let plain = fs::read(&input[0]).unwrap();
    assert_eq!(
        acquire()
            .unwrap()
            .seal(|file| vaelcrypt_core::encrypt(
                plain.as_slice(),
                file,
                Encryption::Recipients(&recipient),
                false,
            ))
            .unwrap(),
        Publication::DurabilityUnconfirmed
    );
    let mut decoded = Vec::new();
    vaelcrypt_core::decrypt(
        File::open(&age).unwrap(),
        &mut decoded,
        Credentials::Identities(&identity),
    )
    .unwrap();
    assert_eq!(decoded, plain);
    let bytes = fs::read(&age).unwrap();
    assert!(matches!(acquire(), Err(Error::OutputExists)));
    assert_eq!(fs::read(&age).unwrap(), bytes);
    assert_eq!(parent.read_dir().unwrap().count(), 4);
}
