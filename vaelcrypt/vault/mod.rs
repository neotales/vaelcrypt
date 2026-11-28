//! Linux manual-password pilot. No native custody, agent, shared sessions, or
//! plaintext identity export. All secret-bearing paths run in one invocation.
mod crypto;
mod identity;
mod storage;
mod store;
mod terminal;

use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::Arc,
};

use age::secrecy::SecretString;
use subtle::ConstantTimeEq;
use vaelcrypt_core::{Callbacks, Credentials, decrypt, write_new_unnamed_file};

use self::store::{Existing, ProfileSetup, Secret};
use super::Args;

type Id = [u8; 16];
type Result<T> = std::result::Result<T, Error>;

/// Sanitized failure reasons; never carry command argument strings or paths.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(super) enum Error {
    #[error("invalid vault arguments")]
    Arguments,
    #[error("--backup-id must be exactly 32 hex digits")]
    BackupId,
    #[error("record ID must be exactly 32 hex digits")]
    RecordId,
    #[error("cannot prevent secret-bearing process dumps; no vault operation attempted")]
    DumpProtection,
    #[error("vault passwords require a private foreground controlling terminal")]
    Terminal,
    #[error("vault password entry cancelled")]
    Cancelled,
    #[error("enter a nonempty UTF-8 password of at most 1024 bytes")]
    PasswordLength,
    #[error("master password confirmation did not match")]
    Confirmation,
    #[error(
        "use an absolute path with safe ancestors, an owned 0700 directory and single-link 0600 files"
    )]
    PrivatePath,
    #[error("vault requires trusted local storage (ext2/3/4, XFS, Btrfs, or overlayfs)")]
    Filesystem,
    #[error("choose a separate private backup directory outside the profile")]
    BackupLocation,
    #[error("choose a new backup filename ending in .sqlite; SQLite sidecar names are reserved")]
    BackupName,
    #[error("choose a plaintext output outside the profile tree and the backup's directory")]
    OutputLocation,
    #[error("identity file needs an absolute safe path and an owned single-link 0600 regular file")]
    IdentityPath,
    #[error("path already exists; vault commands never overwrite")]
    AlreadyExists,
    #[error("setup needs an empty private profile directory")]
    ProfileNotEmpty,
    #[error("vault or backup directory is in use by another command")]
    Busy,
    #[error("vault filesystem operation failed: {0:?}")]
    Io(io::ErrorKind),
    #[error("vault database operation failed")]
    Sql,
    #[error("publication occurred but crash durability is unknown")]
    DurabilityUnknown,
    #[error("invalid or unsupported vault format")]
    Format,
    #[error("vault authentication failed (incorrect master password or damaged data)")]
    Authentication,
    #[error("snapshot inventory authentication failed; records may be missing or altered")]
    Inventory,
    #[error("OS entropy unavailable; no key created")]
    Entropy,
    #[error("vault password derivation failed")]
    Kdf,
    #[error("database does not match the independently pinned ID")]
    VaultMismatch,
    #[error("profile pin missing; restore from verified backup into a new profile")]
    MissingPin,
    #[error(
        "profile pin exists but database is missing; restore from verified backup into a new profile"
    )]
    PinnedDatabaseMissing,
    #[error(
        "rollback journal present; do not delete it; restore from verified backup into a new profile"
    )]
    JournalPresent,
    #[error("the encrypted backup does not match this profile; choose the latest verified backup")]
    BackupMismatch,
    #[error("vault field, count, or storage limit exceeded")]
    Limit,
    #[error("no identity for that record ID")]
    MissingRecord,
    #[error(
        "record committed but its receipt could not be written; verify with the new backup, then list"
    )]
    RecordReceiptLost,
    #[error(
        "expected one supported age X25519 or already-encrypted OpenSSH identity (at most 64 bcrypt rounds)"
    )]
    Identity,
    #[error(
        "decryption failed; verify the ciphertext, selected identity, any SSH passphrase, and private unused output path"
    )]
    Decryption,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::AlreadyExists => Self::AlreadyExists,
            kind => Self::Io(kind),
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked, DiskFull};
        match error.sqlite_error_code() {
            Some(DatabaseBusy | DatabaseLocked) => Self::Busy,
            Some(DiskFull) => Self::Limit,
            _ => Self::Sql,
        }
    }
}

/// Dispatch a single foreground operation. Guard dumps before reading any secret
/// and hold directory locks until buffers and SQLite handles are dropped.
pub(super) fn run(args: &Args) -> Result<()> {
    use rustix::process::{DumpableBehavior, set_dumpable_behavior};

    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| Error::DumpProtection)?;
    // SAFETY: umask has no pointer arguments; this command is single-threaded,
    // and never returns to the ordinary CLI or spawns a child.
    unsafe { libc::umask(0o077) };
    std::panic::set_hook(Box::new(|_| eprintln!("internal vault error")));

    let profile = args.flag_profile.as_deref().ok_or(Error::Arguments)?;
    let backup_path = args.flag_backup.as_deref().ok_or(Error::Arguments)?;
    let fresh = args.flag_new_backup.as_deref();
    let paths = [Some(backup_path), fresh];
    let backups: Vec<_> = paths.into_iter().flatten().collect();
    let _guards = storage::lock_directories(profile, &backups)?;

    if args.cmd_init {
        let setup = ProfileSetup::new(profile)?;
        storage::backup_destination(backup_path)?;
        let tty = terminal::foreground()?;
        return setup.init(backup_path, || confirmed_master(&tty), backup_receipt);
    }

    let backup_id = parse_id(args.flag_backup_id.as_deref()).ok_or(Error::BackupId)?;
    if args.cmd_restore {
        let setup = ProfileSetup::new(profile)?;
        let backup = Existing::backup(backup_path, backup_id)?;
        let tty = terminal::foreground()?;
        return setup.restore(backup, || master(&tty));
    }

    if let Some(path) = fresh {
        storage::backup_destination(path)?;
    }
    let record = if args.cmd_public || args.cmd_decrypt {
        Some(parse_id(args.arg_record_id.as_deref()).ok_or(Error::RecordId)?)
    } else {
        None
    };
    let output = if args.cmd_decrypt {
        let path = args.flag_output.as_deref().ok_or(Error::Arguments)?;
        storage::decrypted_output(path, profile, backup_path)?;
        Some(path)
    } else {
        None
    };
    let identity_path = if args.cmd_add {
        if !args.flag_keep_original {
            return Err(Error::Arguments);
        }
        let path = args.arg_identity_file.as_deref().ok_or(Error::Arguments)?;
        identity_input(path)?;
        Some(path)
    } else {
        None
    };
    let live = Existing::profile(profile, args.cmd_add)?;
    let backup = Existing::backup(backup_path, backup_id)?;
    let tty = terminal::foreground()?;
    live.with_matching_backup(
        backup,
        || master(&tty),
        |vault, password| {
            if args.cmd_verify {
                return Ok(());
            }
            if args.cmd_list {
                let mut stdout = io::stdout().lock();
                for id in vault.records() {
                    writeln!(stdout, "{}", display_id(id))?;
                }
                return Ok(());
            }
            if args.cmd_export {
                return backup_receipt(vault.export(fresh.ok_or(Error::Arguments)?, &password)?);
            }
            if args.cmd_add {
                let input = identity_input(identity_path.ok_or(Error::Arguments)?)?;
                let id = vault.import(
                    input,
                    fresh.ok_or(Error::Arguments)?,
                    &password,
                    backup_receipt,
                )?;
                return print_receipt("record-id", id).map_err(|_| Error::RecordReceiptLost);
            }
            drop(password);
            vault.with_identity(record.ok_or(Error::Arguments)?, |kind, bytes| {
                if args.cmd_public {
                    let mut stdout = io::stdout().lock();
                    for key in identity::public(kind, bytes)? {
                        writeln!(stdout, "{}", key.as_str())?;
                    }
                    return Ok(());
                }
                let input = args.arg_input.as_deref().ok_or(Error::Arguments)?;
                let output = output.ok_or(Error::Arguments)?;
                let ciphertext = ciphertext(input)?;
                let identities =
                    identity::parse(kind, bytes, SshPrompt(Arc::new(tty.try_clone()?)))?;
                storage::decrypted_output(output, profile, backup_path)?;
                write_new_unnamed_file(output, |file| {
                    decrypt(ciphertext, file, Credentials::Identities(&identities))
                })
                .map_err(|_| Error::Decryption)
            })
        },
    )
}

fn identity_input(path: &Path) -> Result<File> {
    storage::private_input(path).map_err(|_| Error::IdentityPath)
}

fn ciphertext(path: &Path) -> Result<File> {
    if path == Path::new("-") || !std::fs::symlink_metadata(path)?.is_file() {
        return Err(Error::Arguments);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::Arguments);
    }
    Ok(file)
}

fn master(tty: &File) -> Result<Secret> {
    terminal::prompt(tty, "Vault master password: ")
}

fn confirmed_master(tty: &File) -> Result<Secret> {
    let first = master(tty)?;
    let confirmation = terminal::prompt(tty, "Confirm vault master password: ")?;
    if !bool::from(first.ct_eq(&confirmation)) {
        return Err(Error::Confirmation);
    }
    Ok(first)
}

fn parse_id(value: Option<&str>) -> Option<Id> {
    let value = value?.as_bytes();
    if value.len() != 32 || !value.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut id = [0; 16];
    for (output, pair) in id.iter_mut().zip(value.as_chunks::<2>().0) {
        let digit = |byte: u8| match byte.to_ascii_lowercase() {
            b'0'..=b'9' => byte - b'0',
            lower => lower - b'a' + 10,
        };
        *output = (digit(pair[0]) << 4) | digit(pair[1]);
    }
    Some(id)
}

fn display_id(id: Id) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(32);
    for byte in id {
        text.push(HEX[(byte >> 4) as usize] as char);
        text.push(HEX[(byte & 15) as usize] as char);
    }
    text
}

fn print_receipt(label: &str, id: Id) -> Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{label} {}", display_id(id))?;
    stdout.flush()?;
    Ok(())
}

fn backup_receipt(id: Id) -> Result<()> {
    print_receipt("backup-id", id)
}

#[derive(Clone)]
struct SshPrompt(Arc<File>);

impl Callbacks for SshPrompt {
    fn display_message(&self, _: &str) {}
    fn confirm(&self, _: &str, _: &str, _: Option<&str>) -> Option<bool> {
        None
    }
    fn request_public_string(&self, _: &str) -> Option<String> {
        None
    }
    fn request_passphrase(&self, _: &str) -> Option<SecretString> {
        let password = terminal::prompt(&self.0, "SSH identity passphrase: ").ok()?;
        let text = std::str::from_utf8(&password).ok()?;
        Some(SecretString::from(text))
    }
}
