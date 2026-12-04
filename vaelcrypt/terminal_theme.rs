//! Styles fixed human-facing labels, never command data or terminal state.

use std::{
    env,
    io::{self, IsTerminal, Write},
};
use vaelcrypt_core::appearance::{AppearanceFile, Client, Rgb};

#[derive(Clone, Copy, Default)]
enum Theme {
    #[default]
    Plain,
    Light,
    Dark,
    Custom {
        text: Rgb,
        background: Option<Rgb>,
    },
}

impl Theme {
    fn custom(text: &str, background: Option<&str>) -> Result<Self, &'static str> {
        let parse = |color: &str| {
            color
                .parse::<Rgb>()
                .map_err(|_| "Use colors in #RRGGBB format.")
        };
        let text = parse(text)?;
        let background = background.map(parse).transpose()?;
        if background.is_some_and(|bg| text.contrast(bg) < 4.5) {
            return Err("Text and background need at least 4.5:1 contrast.");
        }
        Ok(Self::Custom { text, background })
    }

    fn load(file: &AppearanceFile) -> Result<Self, &'static str> {
        const INVALID: &str = "Invalid terminal theme; replace it with 'vcrypt theme set plain'.";
        let Some(value) = file.load().map_err(|error| match error.kind() {
            io::ErrorKind::InvalidData => INVALID,
            _ => "Could not read the terminal theme; check terminal-theme and its config directory for permissions or blocking entries.",
        })? else {
            return Ok(Self::Plain);
        };
        match value
            .strip_suffix('\n')
            .unwrap_or(&value)
            .split(' ')
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["plain"] => Ok(Self::Plain),
            ["light"] => Ok(Self::Light),
            ["dark"] => Ok(Self::Dark),
            ["custom", text] => Self::custom(text, None).map_err(|_| INVALID),
            ["custom", text, background] => {
                Self::custom(text, Some(background)).map_err(|_| INVALID)
            }
            _ => Err(INVALID),
        }
    }

    fn encode(self) -> String {
        match self {
            Self::Plain => "plain".into(),
            Self::Light => "light".into(),
            Self::Dark => "dark".into(),
            Self::Custom {
                text,
                background: None,
            } => format!("custom {text}"),
            Self::Custom {
                text,
                background: Some(bg),
            } => format!("custom {text} {bg}"),
        }
    }

    fn label(self, label: &'static str) -> String {
        let (text, background) = match self {
            Self::Plain => return label.into(),
            Self::Light => (Rgb([26, 99, 77]), None),
            Self::Dark => (Rgb([180, 236, 156]), None),
            Self::Custom { text, background } => (text, background),
        };
        let [r, g, b] = text.0;
        if let Some(Rgb([br, bg, bb])) = background {
            format!("\x1b[38;2;{r};{g};{b};48;2;{br};{bg};{bb}m{label}\x1b[39;49m")
        } else {
            format!("\x1b[38;2;{r};{g};{b}m{label}\x1b[39m")
        }
    }
}

/// Appearance is resolved independently for stdout and stderr, once per invocation.
#[derive(Default)]
pub(super) struct TerminalStyle {
    stdout: Theme,
    stderr: Theme,
}

impl TerminalStyle {
    /// Loads an optional theme only when an output stream supports truecolor.
    /// Missing, malformed or unreadable appearance preferences never block work.
    pub(super) fn detect() -> Self {
        if !cfg!(unix)
            || env::var_os("NO_COLOR").is_some()
            || !env::var("TERM").is_ok_and(|term| !term.is_empty() && term != "dumb")
            || !env::var("COLORTERM")
                .is_ok_and(|term| matches!(term.as_str(), "truecolor" | "24bit"))
        {
            return Self::default();
        }
        let (stdout, stderr) = (io::stdout().is_terminal(), io::stderr().is_terminal());
        if !stdout && !stderr {
            return Self::default();
        }
        let theme = AppearanceFile::for_user(Client::Terminal)
            .ok()
            .and_then(|file| Theme::load(&file).ok())
            .unwrap_or_default();
        Self {
            stdout: if stdout { theme } else { Theme::Plain },
            stderr: if stderr { theme } else { Theme::Plain },
        }
    }

    /// Writes help, styling only known headings and leaving the rest byte-for-byte plain.
    pub(super) fn help(&self, help: &str) {
        const TITLE: &str = "Vaelcrypt — local age encryption and pinned public keys.";
        let mut help = help.to_owned();
        for heading in [TITLE, super::VAULT_HELP_TITLE, "Usage:", "Options:"] {
            help = help.replacen(heading, &self.stdout.label(heading), 1);
        }
        let _ = writeln!(io::stdout().lock(), "{help}");
    }

    /// Writes a best-effort diagnostic. A failed stderr write never changes
    /// the command's status, including after output has already committed.
    pub(super) fn report(&self, message: std::fmt::Arguments<'_>) {
        let _ = writeln!(
            io::stderr().lock(),
            "{} {message}",
            self.stderr.label("vcrypt:")
        );
    }
}

/// Shows the canonical terminal setting or atomically saves an explicitly selected theme.
pub(super) fn configure(args: &super::Args) -> Result<(), &'static str> {
    let file = AppearanceFile::for_user(Client::Terminal)
        .map_err(|_| "No per-user terminal theme location is available.")?;
    if args.cmd_show {
        return writeln!(io::stdout().lock(), "{}", Theme::load(&file)?.encode())
            .map_err(|_| "Could not write the terminal theme to stdout.");
    }
    let theme = if args.cmd_custom {
        Theme::custom(
            args.flag_text
                .as_deref()
                .ok_or("Provide --text for a custom theme.")?,
            args.flag_background.as_deref(),
        )?
    } else if args.cmd_light {
        Theme::Light
    } else if args.cmd_dark {
        Theme::Dark
    } else {
        Theme::Plain
    };
    file.save(&theme.encode())
        .map_err(|_| "Could not save the terminal theme; check terminal-theme and its config directory for permissions or blocking entries.")
}
