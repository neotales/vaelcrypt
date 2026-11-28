use std::{fs, process::Command};

#[test]
fn vault_help_displays_the_vault_usage_without_opening_a_profile() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_vcrypt"))
            .args(args)
            .current_dir(dir.path())
            .env("XDG_CONFIG_HOME", dir.path().join("config"))
            .env("XDG_DATA_HOME", dir.path().join("data"))
            .env("TERM", "xterm-256color")
            .env("COLORTERM", "truecolor")
            .env_remove("NO_COLOR")
            .output()
            .unwrap()
    };
    let top = run(&["--help"]);
    assert_eq!(top.status.code(), Some(0));
    let top = String::from_utf8(top.stdout).unwrap();
    assert!(top.contains("vcrypt encrypt"));

    let flag = run(&["vault", "--help"]);
    let command = run(&["vault", "help"]);
    for output in [&flag, &command] {
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
    }
    assert_eq!(flag.stdout, command.stdout);
    assert!(!flag.stdout.contains(&0x1b));
    assert!(top.contains("'vcrypt vault --help'"));

    let help = String::from_utf8(flag.stdout).unwrap();
    assert!(help.contains("Linux only"));
    let (_, help) = help.split_once("Usage:\n").unwrap();
    let (usage, options) = help.split_once("\nOptions:\n").unwrap();
    assert!(usage.contains("vcrypt vault (--help | help)"));
    for pattern in top
        .lines()
        .filter(|line| line.starts_with("  vcrypt vault "))
    {
        assert!(usage.lines().any(|line| line == pattern), "{pattern}");
    }
    assert!(!usage.contains("vcrypt encrypt"));
    for option in [
        "--help",
        "--profile=<dir>",
        "--backup=<file>",
        "--backup-id=<id>",
        "--new-backup=<file>",
        "--keep-original",
        "-o --output=<output>",
    ] {
        assert!(
            options
                .lines()
                .any(|line| line.trim_start().starts_with(option)),
            "{option}"
        );
    }
    assert!(!options.contains("--passphrase"));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn vault_help_does_not_relax_argument_matching() {
    for args in [
        &["vault"][..],
        &["vault", "help", "init"],
        &["vault", "--help", "--unknown"],
        &["vault", "init"],
        &["encrypt", "help"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_vcrypt"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(
            output.stderr,
            b"vcrypt: invalid arguments; see 'vcrypt --help'\n",
        );
    }
}
