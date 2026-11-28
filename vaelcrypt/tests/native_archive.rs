#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Output};

fn ok(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn private_dir() -> tempfile::TempDir {
    let home = std::env::home_dir().expect("a home directory for private extraction tests");
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(home)
        .unwrap()
}

fn vcrypt(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vcrypt"));
    command.current_dir(dir);
    command
}

#[test]
fn extract_help_warns_about_named_plaintext_and_safe_recovery() {
    let help = ok(Command::new(env!("CARGO_BIN_EXE_vcrypt")).arg("--help"));
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("named plaintext staging"));
    assert!(help.contains("owner-only .vaelcrypt-stage-*"));
    assert!(help.contains("Check the output's parent for leftovers once no extraction is running"));
}

#[test]
fn native_cli_roundtrip_with_age_and_gnu_tar_in_both_directions() {
    let temp = private_dir();
    let dir = temp.path();
    fs::create_dir_all(dir.join("tree/empty")).unwrap();
    fs::create_dir_all(dir.join("tree/nested")).unwrap();
    fs::write(dir.join("tree/nested/a.txt"), b"folder payload\n").unwrap();
    fs::write(dir.join("loose.txt"), b"loose payload\n").unwrap();
    let output = ok(vcrypt(dir).args(["key", "generate", "age", "-o", "identity"]));
    let recipient = String::from_utf8(output.stdout).unwrap();
    let recipient = recipient.trim();
    let make = || {
        let mut command = vcrypt(dir);
        command.args([
            "archive",
            "--no-self",
            "--to",
            recipient,
            "-o",
            "native.tar.zst.age",
            "tree",
            "loose.txt",
        ]);
        command
    };
    ok(&mut make());
    let native = fs::read(dir.join("native.tar.zst.age")).unwrap();
    let conflict = make().output().unwrap();
    assert!(!conflict.status.success());
    assert!(
        String::from_utf8_lossy(&conflict.stderr).contains("unused archive output path with -o")
    );
    assert_eq!(fs::read(dir.join("native.tar.zst.age")).unwrap(), native);

    let bad_parent = vcrypt(dir)
        .args([
            "extract",
            "--identity",
            "identity",
            "-o",
            "missing/out",
            "native.tar.zst.age",
        ])
        .output()
        .unwrap();
    assert!(!bad_parent.status.success());
    let message = String::from_utf8_lossy(&bad_parent.stderr);
    assert!(message.contains("destination or staging I/O failed"));
    assert!(message.contains("under an existing private parent (mode 0700)"));
    assert!(!message.contains("could not verify"));
    assert!(!dir.join("missing").exists());

    let restricted = Command::new("sh")
        .current_dir(dir)
        .args([
            "-c",
            "umask 0777; exec \"$@\"",
            "sh",
            env!("CARGO_BIN_EXE_vcrypt"),
        ])
        .args([
            "extract",
            "--identity",
            "identity",
            "-o",
            "restricted",
            "native.tar.zst.age",
        ])
        .output()
        .unwrap();
    assert!(!restricted.status.success());
    let message = String::from_utf8_lossy(&restricted.stderr);
    assert!(message.contains("check the umask or creation policy"));
    assert!(!message.contains("cleanup also failed"));
    assert!(message.contains("once no extraction is running"));
    assert!(!dir.join("restricted").exists());
    assert!(!fs::read_dir(dir).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".vaelcrypt-stage-")
    }));

    ok(vcrypt(dir).args([
        "extract",
        "--identity",
        "identity",
        "-o",
        "out",
        "native.tar.zst.age",
    ]));
    assert_eq!(
        fs::read(dir.join("out/loose.txt")).unwrap(),
        b"loose payload\n"
    );
    assert_eq!(
        fs::read(dir.join("out/tree/nested/a.txt")).unwrap(),
        b"folder payload\n"
    );
    assert!(dir.join("out/tree/empty").is_dir());
    for leaf in ["out", "out/tree", "out/tree/empty", "out/tree/nested"] {
        assert_eq!(
            fs::metadata(dir.join(leaf)).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    assert_eq!(
        fs::metadata(dir.join("out/loose.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    ok(Command::new("age").current_dir(dir).args([
        "--decrypt",
        "-i",
        "identity",
        "-o",
        "decoded.tar.zst",
        "native.tar.zst.age",
    ]));
    let extracted = ok(Command::new("tar").current_dir(dir).args([
        "--zstd",
        "-xOf",
        "decoded.tar.zst",
        "tree/nested/a.txt",
    ]));
    assert_eq!(extracted.stdout, b"folder payload\n");

    ok(Command::new("tar").current_dir(dir).args([
        "--zstd",
        "-cf",
        "external.tar.zst",
        "tree",
        "loose.txt",
    ]));
    ok(Command::new("age").current_dir(dir).args([
        "-r",
        recipient,
        "-o",
        "external.age",
        "external.tar.zst",
    ]));
    ok(vcrypt(dir).args([
        "extract",
        "--identity",
        "identity",
        "-o",
        "external-out",
        "external.age",
    ]));
    assert_eq!(
        fs::read(dir.join("external-out/loose.txt")).unwrap(),
        b"loose payload\n"
    );
    assert!(dir.join("external-out/tree/empty").is_dir());
}

#[test]
fn refuses_unsafe_ancestors_even_for_a_private_parent_and_relative_output() {
    let temp = private_dir();
    let dir = temp.path();
    let output = ok(vcrypt(dir).args(["key", "generate", "age", "-o", "identity"]));
    let recipient = String::from_utf8(output.stdout).unwrap();
    fs::write(dir.join("payload"), b"archive fixture").unwrap();
    ok(vcrypt(dir).args([
        "archive",
        "--no-self",
        "--to",
        recipient.trim(),
        "-o",
        "ciphertext",
        "payload",
    ]));

    for (ancestor, mode) in [("shared", 0o777), ("sticky", 0o1777), ("group", 0o770)] {
        let path = dir.join(ancestor).join("private");
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(mode)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let output = vcrypt(&path)
            .args(["extract", "--identity"])
            .arg(dir.join("identity"))
            .args(["-o", "out"])
            .arg(dir.join("ciphertext"))
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("every ancestor"));
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
    }
    let path = dir.join("readable");
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o750)).unwrap();
    let output = vcrypt(dir)
        .args([
            "extract",
            "--identity",
            "identity",
            "-o",
            "readable/out",
            "ciphertext",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("parent must be private"));
    assert_eq!(fs::read_dir(&path).unwrap().count(), 0);

    symlink(dir, dir.join("alias")).unwrap();
    let output = vcrypt(dir)
        .args([
            "extract",
            "--identity",
            "identity",
            "-o",
            "alias/out",
            "ciphertext",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("symlink or non-directory"));
    assert!(!dir.join("out").exists());
}

#[test]
fn refuses_output_inside_input_and_cleans_up_after_rejected_input() {
    let temp = private_dir();
    let dir = temp.path();
    fs::create_dir(dir.join("tree")).unwrap();
    fs::write(dir.join("tree/file"), b"fixture").unwrap();
    symlink("file", dir.join("tree/link")).unwrap();
    let output = ok(vcrypt(dir).args(["key", "generate", "age", "-o", "identity"]));
    let recipient = String::from_utf8(output.stdout).unwrap();
    for destination in ["tree/archive.age", "rejected.age"] {
        let output = vcrypt(dir)
            .args([
                "archive",
                "--no-self",
                "--to",
                recipient.trim(),
                "-o",
                destination,
                "tree",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(if destination.starts_with("tree") {
            "inside a selected tree"
        } else {
            "unsupported input"
        }));
        assert!(!dir.join(destination).exists());
    }
    assert_eq!(fs::read_dir(dir).unwrap().count(), 2);
    assert_eq!(fs::read_dir(dir.join("tree")).unwrap().count(), 2);

    fs::create_dir(dir.join("stable")).unwrap();
    symlink("stable", dir.join("linked")).unwrap();
    for link in ["linked/", "linked/."] {
        let output = vcrypt(dir)
            .args([
                "archive",
                "--no-self",
                "--to",
                recipient.trim(),
                "-o",
                "rejected.age",
                link,
            ])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("unsupported input"));
        assert!(!dir.join("rejected.age").exists());
    }
}
