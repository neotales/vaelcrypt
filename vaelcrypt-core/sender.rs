use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use zeroize::Zeroizing;

use crate::{Error, Recipient, Result, crypto::MAX_RECIPIENTS};

const MAX_SETTING_BYTES: usize = 16 * 1024 + 2;

/// An explicitly configured sender public key, independent of the keybook.
/// Use a settings location writable only by the user: changing this setting
/// changes who can decrypt future files. No private identity is discovered or stored.
pub struct SenderSettings(PathBuf);

impl SenderSettings {
    /// Selects the native per-user Vaelcrypt config directory shared by both clients.
    /// Does not touch the filesystem. Fails if no user config location is available.
    pub fn for_user() -> Result<Self> {
        let dirs =
            directories::ProjectDirs::from("", "", "vaelcrypt").ok_or(Error::SenderSettingsRead)?;
        Ok(Self::at(dirs.config_dir().join("sender-recipient")))
    }

    /// Selects an explicit file path without accessing it. The caller controls its parent.
    pub fn at(path: PathBuf) -> Self {
        Self(path)
    }

    /// Loads a single canonical public key. Only a missing file returns `None`;
    /// malformed, unreadable and non-regular entries are errors, not fallbacks.
    pub fn load(&self) -> Result<Option<Recipient>> {
        let file = match open_setting(&self.0) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // ENOENT alone cannot tell a missing component from a dangling
                // redirect in the configuration directory.
                check_existing_parent(&self.0).map_err(|_| Error::SenderSettingsRead)?;
                return Ok(None);
            }
            Err(_) => return Err(Error::SenderSettingsRead),
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_SETTING_BYTES + 1));
        file.take((MAX_SETTING_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::SenderSettingsRead)?;
        if bytes.len() > MAX_SETTING_BYTES {
            return Err(Error::SenderSettingsInvalid);
        }
        let line = std::str::from_utf8(&bytes).map_err(|_| Error::SenderSettingsInvalid)?;
        let line = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line);
        let key: Recipient = line.parse().map_err(|_| Error::SenderSettingsInvalid)?;
        if key.as_str() != line {
            return Err(Error::SenderSettingsInvalid);
        }
        Ok(Some(key))
    }

    /// Saves only the canonical public recipient, atomically replacing the setting.
    /// Creates a missing parent directory. A failed save does not change the old setting.
    pub fn set(&self, key: &Recipient) -> Result<()> {
        self.write(key).map_err(|_| Error::SenderSettingsWrite)
    }

    /// Removes the setting without following a symlink at its path. Missing is a no-op.
    pub fn clear(&self) -> Result<()> {
        match fs::remove_file(&self.0) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(Error::SenderSettingsWrite),
        }
    }

    /// Adds the configured sender unless already selected. Requires at least one
    /// explicit recipient and enforces the age recipient limit (128 total).
    /// Returns `false` when no sender is configured. Errors leave `recipients` unchanged.
    pub fn include(&self, recipients: &mut Vec<Recipient>) -> Result<bool> {
        if recipients.is_empty() {
            return Err(Error::NoKeys);
        }
        if recipients.len() > MAX_RECIPIENTS {
            return Err(Error::Limit);
        }
        let Some(key) = self.load()? else {
            return Ok(false);
        };
        if !recipients.iter().any(|item| item.as_str() == key.as_str()) {
            if recipients.len() == MAX_RECIPIENTS {
                return Err(Error::Limit);
            }
            recipients.push(key);
        }
        Ok(true)
    }

    fn write(&self, key: &Recipient) -> io::Result<()> {
        let parent = self
            .0
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut dirs = fs::DirBuilder::new();
        dirs.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dirs.mode(0o700);
        }
        dirs.create(parent)?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        writeln!(file, "{}", key.as_str())?;
        file.persist(&self.0)?;
        Ok(())
    }
}

fn check_existing_parent(path: &Path) -> io::Result<()> {
    for parent in path
        .ancestors()
        .skip(1)
        .filter(|p| !p.as_os_str().is_empty())
    {
        match fs::symlink_metadata(parent) {
            Ok(_) => {
                if fs::metadata(parent)?.is_dir() {
                    return Ok(());
                }
                return Err(io::ErrorKind::NotADirectory.into());
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn open_setting(path: &Path) -> io::Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        File::from(open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
            Mode::empty(),
        )?)
    };
    #[cfg(not(unix))]
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}
