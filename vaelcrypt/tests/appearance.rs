#![cfg(target_os = "linux")]

use std::{
    fs,
    os::unix::{fs::PermissionsExt, fs::symlink},
    process::{Command, Output},
};

#[test]
fn terminal_preferences_validate_before_saving_and_do_not_touch_sender() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("vaelcrypt");
    let run = |args: &[&str]| -> Output {
        Command::new(env!("CARGO_BIN_EXE_vcrypt"))
            .args(args)
            .env("XDG_CONFIG_HOME", dir.path())
            .env("TERM", "xterm-256color")
            .env("COLORTERM", "truecolor")
            .env_remove("NO_COLOR")
            .output()
            .unwrap()
    };
    assert_eq!(run(&["theme", "show"]).stdout, b"plain\n");
    assert!(!settings.exists());
    let help = run(&["--help"]).stdout;
    fs::create_dir(&settings).unwrap();
    let sender = settings.join("sender-recipient");
    fs::write(&sender, b"persistent sender fixture").unwrap();
    for theme in ["light", "dark", "plain"] {
        assert!(run(&["theme", "set", theme]).status.success());
        assert_eq!(
            run(&["theme", "show"]).stdout,
            format!("{theme}\n").as_bytes()
        );
    }
    assert!(
        run(&["theme", "set", "custom", "--text=#E4E4E4"])
            .status
            .success()
    );
    assert_eq!(run(&["theme", "show"]).stdout, b"custom #e4e4e4\n");
    let custom = [
        "theme",
        "set",
        "custom",
        "--text=#E4E4E4",
        "--background=#111111",
    ];
    assert!(run(&custom).status.success());
    let canonical = b"custom #e4e4e4 #111111\n";
    let preference = settings.join("terminal-theme");
    assert_eq!(fs::read(&preference).unwrap(), canonical);
    assert_eq!(
        fs::metadata(&preference).unwrap().permissions().mode() & 0o077,
        0
    );
    assert_eq!(run(&["theme", "show"]).stdout, canonical);
    assert_eq!(
        run(&["--help"]).stdout,
        help,
        "redirected help must stay plain"
    );
    for (invalid, reason) in [
        ("--text=#222222", b"4.5:1".as_slice()),
        ("--text=\x1b]11;malicious", b"#RRGGBB".as_slice()),
    ] {
        let result = run(&["theme", "set", "custom", invalid, "--background=#111111"]);
        assert!(!result.status.success());
        assert!(
            result
                .stderr
                .windows(reason.len())
                .any(|window| window == reason)
        );
        assert!(!result.stderr.contains(&0x1b));
        assert_eq!(fs::read(&preference).unwrap(), canonical);
    }
    fs::remove_file(&preference).unwrap();
    symlink(&sender, &preference).unwrap();
    assert!(!run(&["theme", "show"]).status.success());
    assert!(
        run(&custom).status.success(),
        "an explicit save replaces the link itself"
    );
    assert_eq!(fs::read(&sender).unwrap(), b"persistent sender fixture");
    assert_eq!(fs::read(&preference).unwrap(), canonical);
    fs::write(&preference, b"x".repeat(129)).unwrap();
    let malformed = run(&["theme", "show"]);
    assert!(!malformed.status.success());
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("replace it with"));
    assert_eq!(run(&["--help"]).stdout, help);
    fs::remove_file(&preference).unwrap();
    fs::create_dir(&preference).unwrap();
    let fixture = preference.join("untouched");
    fs::write(&fixture, b"synthetic fixture").unwrap();
    for result in [run(&["theme", "show"]), run(&custom)] {
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        let diagnostic = String::from_utf8_lossy(&result.stderr);
        assert!(diagnostic.contains("check terminal-theme and its config directory"));
        assert!(!diagnostic.contains("replace it with"));
        assert!(!diagnostic.contains(dir.path().to_str().unwrap()));
    }
    assert_eq!(fs::read(fixture).unwrap(), b"synthetic fixture");
}
