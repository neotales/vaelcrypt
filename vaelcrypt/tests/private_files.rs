#![cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-private-output",
        any(target_os = "macos", windows)
    )
))]

use std::{fs, path::Path, process::Command};

fn run(root: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_vcrypt"))
        .current_dir(root)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn both_identity_formats_decrypt_without_replacing_or_leaving_plaintext_staging() {
    let body = b"cross-platform private output fixture".repeat(4096);
    for kind in ["age", "ssh-ed25519"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let generated = run(root, &["key", "generate", kind, "-o", "identity"]);
        assert!(
            generated.status.success(),
            "key generation failed for {kind}"
        );
        assert!(
            !run(root, &["key", "generate", kind, "-o", "identity"])
                .status
                .success()
        );
        let public = run(root, &["key", "public", "identity"]);
        assert!(public.status.success());
        assert_eq!(public.stdout, generated.stdout);
        let recipient = std::str::from_utf8(&public.stdout).unwrap().trim();
        fs::write(root.join("input"), &body).unwrap();

        assert!(
            run(
                root,
                &[
                    "encrypt",
                    "--no-self",
                    "--to",
                    recipient,
                    "-o",
                    "sealed",
                    "input"
                ]
            )
            .status
            .success()
        );
        let decrypt = |output| run(root, &["decrypt", "-i", "identity", "-o", output, "sealed"]);
        assert!(decrypt("result").status.success());
        assert_eq!(fs::read(root.join("result")).unwrap(), body);
        assert!(!decrypt("result").status.success());
        assert_eq!(fs::read(root.join("result")).unwrap(), body);

        let mut truncated = fs::read(root.join("sealed")).unwrap();
        truncated.pop();
        fs::write(root.join("sealed"), truncated).unwrap();
        assert!(!decrypt("must-not-exist").status.success());
        assert!(!root.join("must-not-exist").exists());
        assert_eq!(fs::read_dir(root).unwrap().count(), 4);
    }
}
