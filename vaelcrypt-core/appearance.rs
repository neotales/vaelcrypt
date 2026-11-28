//! Shared color validation and independent, nonsecret appearance preferences.

use std::{
    fmt, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    str::FromStr,
};

const MAX_BYTES: usize = 128;

/// An opaque sRGB color, expressed as three 8-bit channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub [u8; 3]);

impl Rgb {
    /// Returns the WCAG contrast ratio (1:1 through 21:1) against another opaque color.
    pub fn contrast(self, other: Self) -> f64 {
        fn luminance(Rgb(channels): Rgb) -> f64 {
            let [r, g, b] = channels.map(|byte| {
                let component = f64::from(byte) / 255.0;
                if component <= 0.04045 {
                    component / 12.92
                } else {
                    ((component + 0.055) / 1.055).powf(2.4)
                }
            });
            0.2126 * r + 0.7152 * g + 0.0722 * b
        }
        let (left, right) = (luminance(self), luminance(other));
        (left.max(right) + 0.05) / (left.min(right) + 0.05)
    }
}

/// The input was not an opaque `#RRGGBB` sRGB color.
#[derive(Debug, thiserror::Error)]
#[error("Use colors in #RRGGBB format, such as #B4EC9C.")]
pub struct InvalidColor;

impl FromStr for Rgb {
    type Err = InvalidColor;

    /// Accepts exactly `#` followed by six ASCII hex digits (case insensitive).
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let hex = value.strip_prefix('#').ok_or(InvalidColor)?;
        if hex.len() != 6 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(InvalidColor);
        }
        let number = u32::from_str_radix(hex, 16).map_err(|_| InvalidColor)?;
        let [_, red, green, blue] = number.to_be_bytes();
        Ok(Self([red, green, blue]))
    }
}

impl fmt::Display for Rgb {
    /// Writes the canonical lowercase `#rrggbb` form.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [red, green, blue] = self.0;
        write!(formatter, "#{red:02x}{green:02x}{blue:02x}")
    }
}

/// Selects which client's appearance preference to read or replace.
pub enum Client {
    /// The Rune desktop palette.
    Desktop,
    /// The CLI's terminal decorations.
    Terminal,
}

/// A single appearance preference, separate from sender-recipient and keybook settings.
pub struct AppearanceFile(PathBuf);

impl AppearanceFile {
    /// Selects the client's preference file under the native per-user config directory.
    /// Does not access the file. Keep the config directory under your control.
    pub fn for_user(client: Client) -> io::Result<Self> {
        let dirs =
            directories::ProjectDirs::from("", "", "vaelcrypt").ok_or(io::ErrorKind::NotFound)?;
        let name = match client {
            Client::Desktop => "desktop-theme",
            Client::Terminal => "terminal-theme",
        };
        Ok(Self::at(dirs.config_dir().join(name)))
    }

    /// Selects an explicit preference file; the caller must control its parent.
    /// Bare filenames use the working directory at the time of load or save.
    pub fn at(path: PathBuf) -> Self {
        Self(path)
    }

    /// Reads at most 128 bytes of UTF-8, preserving any trailing LF;
    /// a missing file returns `None`.
    /// Rejects symlinks and non-regular entries. The caller validates the palette syntax.
    pub fn load(&self) -> io::Result<Option<String>> {
        let file = match crate::config_file::open_setting(&self.0) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut text = String::new();
        file.take((MAX_BYTES + 1) as u64)
            .read_to_string(&mut text)?;
        if text.len() > MAX_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(text))
    }

    /// Atomically replaces this preference only. Creates a missing parent directory.
    /// Accepts up to 127 UTF-8 bytes with no Unicode control characters, appends
    /// one LF, and leaves the old file intact on failure.
    ///
    /// ```
    /// use vaelcrypt_core::appearance::AppearanceFile;
    /// let config = tempfile::tempdir()?;
    /// let preference = AppearanceFile::at(config.path().join("desktop-theme"));
    /// preference.save("dark")?;
    /// assert_eq!(preference.load()?.as_deref(), Some("dark\n"));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn save(&self, value: &str) -> io::Result<()> {
        if value.len() >= MAX_BYTES || value.chars().any(char::is_control) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let parent = self.0.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        writeln!(file, "{value}")?;
        file.as_file().sync_all()?;
        file.persist(&self.0)?;
        Ok(())
    }
}
