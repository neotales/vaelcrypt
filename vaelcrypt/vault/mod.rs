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
    let backup = args.flag_backup.as_deref().ok_or(Error::Arguments)?;
    let fresh = args.flag_new_backup.as_deref();
    let paths = [Some(backup), fresh];
    let backups: Vec<_> = paths.into_iter().flatten().collect();
    let _guards = storage::lock_directories(profile, &backups)?;

    if args.cmd_init {
        let setup = ProfileSetup::new(profile)?;
        check_new(backup)?;
        let tty = terminal::foreground()?;
        return setup.init(backup, || confirmed_master(&tty), backup_receipt);
    }

    let backup_id = parse_id(args.flag_backup_id.as_deref())?;
    if args.cmd_restore {
        let setup = ProfileSetup::new(profile)?;
        let backup = Existing::backup(backup, backup_id)?;
        let tty = terminal::foreground()?;
        return setup.restore(backup, || master(&tty));
    }

    let live = Existing::profile(profile, args.cmd_add)?;
    let backup = Existing::backup(backup, backup_id)?;
    if let Some(path) = fresh {
        check_new(path)?;
    }
    let tty = terminal::foreground()?;
    live.with_matching_backup(
        backup,
        || master(&tty),
        |profile, password| {
            if args.cmd_verify {
                return Ok(());
            }
            if args.cmd_list {
                let mut stdout = io::stdout().lock();
                for id in profile.records() {
                    writeln!(stdout, "{}", display_id(id))?;
                }
                return Ok(());
            }
            if args.cmd_export {
                return backup_receipt(profile.export(fresh.ok_or(Error::Arguments)?, &password)?);
            }
            if args.cmd_add {
                if !args.flag_keep_original {
                    return Err(Error::Arguments);
                }
                let path = args.arg_identity_file.as_deref().ok_or(Error::Arguments)?;
                let input = storage::private_input(path)?;
                return print_receipt(
                    "record-id",
                    profile.import(
                        input,
                        fresh.ok_or(Error::Arguments)?,
                        &password,
                        backup_receipt,
                    )?,
                );
            }
            drop(password);
            let record = parse_id(args.arg_record_id.as_deref())?;
            profile.with_identity(record, |kind, bytes| {
                if args.cmd_public {
                    let mut stdout = io::stdout().lock();
                    for key in identity::public(kind, bytes)? {
                        writeln!(stdout, "{}", key.as_str())?;
                    }
                    return Ok(());
                }
                let input = args.arg_input.as_deref().ok_or(Error::Arguments)?;
                let output = args.flag_output.as_deref().ok_or(Error::Arguments)?;
                storage::parent(output)?;
                storage::absent(output)?;
                let ciphertext = ciphertext(input)?;
                let identities =
                    identity::parse(kind, bytes, SshPrompt(Arc::new(tty.try_clone()?)))?;
                write_new_unnamed_file(output, |file| {
                    decrypt(ciphertext, file, Credentials::Identities(&identities))
                })
                .map_err(|_| Error::Decryption)
            })
        },
    )
}

fn check_new(path: &Path) -> Result<()> {
    storage::absent(path)?;
    storage::no_sidecars(path)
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

fn parse_id(value: Option<&str>) -> Result<Id> {
    let value = value.ok_or(Error::Arguments)?.as_bytes();
    if value.len() != 32 || !value.iter().all(u8::is_ascii_hexdigit) {
        return Err(Error::Arguments);
    }
    let mut id = [0; 16];
    for (output, pair) in id.iter_mut().zip(value.as_chunks::<2>().0) {
        let digit = |byte: u8| match byte.to_ascii_lowercase() {
            b'0'..=b'9' => byte - b'0',
            lower => lower - b'a' + 10,
        };
        *output = (digit(pair[0]) << 4) | digit(pair[1]);
    }
    Ok(id)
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
