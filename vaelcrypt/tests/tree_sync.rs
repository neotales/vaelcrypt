#![cfg(all(target_os = "linux", target_env = "gnu"))]

use age::secrecy::ExposeSecret;
use std::{
    fs::{self, File},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vcrypt"))
}

fn stderr(output: &Output) -> String {
    assert!(output.stdout.is_empty());
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn failed_precommit_flush_rolls_back_but_failed_parent_flush_is_a_successful_warning() {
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

    for (verb, before) in [("extract", "descendant"), ("zip", "root")] {
        let dest = parent.join(verb);
        let run = |dest: &Path, phase: Option<&str>, stderr_sink: Option<File>| {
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

        for (index, fail_stderr) in [false, true].into_iter().enumerate() {
            let dest = if fail_stderr {
                parent.join(format!("{verb}-full"))
            } else {
                dest.clone()
            };
            let sink = fail_stderr.then(|| File::options().write(true).open("/dev/full").unwrap());
            let warning = run(&dest, Some("parent"), sink);
            let message = stderr(&warning);
            assert_eq!(
                warning.status.code(),
                Some(0),
                "{verb}, failing stderr={fail_stderr}: {message}"
            );
            if !fail_stderr {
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
