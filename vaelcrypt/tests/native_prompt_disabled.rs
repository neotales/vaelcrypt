#![cfg(all(
    any(target_os = "macos", windows),
    not(feature = "experimental-native-terminal-prompts")
))]

use std::{fs, process::Command};

#[test]
fn default_build_refuses_native_password_prompts_without_publication() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("input"), b"synthetic fixture").unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_vcrypt"))
        .current_dir(root.path())
        .args([
            "document",
            "seal",
            "--public-metadata",
            "--passphrase",
            "-o",
            "wrapped",
            "input",
        ])
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(1));
    assert!(run.stdout.is_empty());
    assert!(String::from_utf8_lossy(&run.stderr).contains("password prompting is disabled"));
    assert!(!root.path().join("wrapped").exists());
}
