use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use age::secrecy::ExposeSecret;
use serde::Deserialize;
use vaelcrypt_core::{
    ARCHIVE_OUTPUT_AVAILABLE, Credentials, Encryption, Error, Identity, KeyKind, Keybook, Member,
    PinUpdate, Publication, Recipient, Result, SecretString, SenderSettings,
    create_archive_with_progress, decrypt_with_progress, encrypt_bundle_with_progress,
    encrypt_with_progress, extract_archive_with_progress, fetch_keys, generate_identity,
    identity_recipients, write_new_ciphertext_file, write_new_file,
};

mod document_command;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod secure_terminal;
mod terminal_progress;
mod terminal_theme;
#[cfg(target_os = "linux")]
mod vault;
mod zip_command;

const USAGE: &str = "
Vaelcrypt — local age encryption and pinned public keys.

Usage:
  vcrypt encrypt [--db=<db>] [--armor] [--no-self] [-o <output>] (--to=<recipient>... | --group=<group>...)... <input>
  vcrypt encrypt [--armor] [-o <output>] --passphrase <input>
  vcrypt bundle [--db=<db>] [--armor] [--no-self] -o <output> (--to=<recipient>... | --group=<group>...)... <file>...
  vcrypt bundle [--armor] -o <output> --passphrase <file>...
  vcrypt archive [--db=<db>] [--no-self] -o <output> (--to=<recipient>... | --group=<group>...)... <file>...
  vcrypt archive -o <output> --passphrase <file>...
  vcrypt zip create [--db=<db>] [--no-self] -o <output> (--to=<recipient>... | --group=<group>...)... <file>...
  vcrypt zip create --show-password -o <output> <file>...
  vcrypt zip (extract | decrypt) [-o <output>] [<input>]
  vcrypt extract -o <output> (--identity=<file>... | --passphrase) <input>
  vcrypt decrypt [-o <output>] (--identity=<file>... | --passphrase) <input>
  vcrypt document seal --public-metadata [--mime=<type>] [--db=<db>] [--no-self] -o <output> (--to=<recipient>... | --group=<group>...)... <input>
  vcrypt document seal --public-metadata [--mime=<type>] --passphrase -o <output> <input>
  vcrypt document inspect <input>
  vcrypt document recover -o <output> (--identity=<file>... | --passphrase) <input>
  vcrypt document export-age -o <output> (--identity=<file>... | --passphrase) [--db=<db>] (--to=<recipient>... | --group=<group>...)... <input>
  vcrypt document export-age -o <output> (--identity=<file>... | --passphrase) --export-passphrase <input>
  vcrypt key add [--db=<db>] (--name=<name> <public-key> | <account>)
  vcrypt key refresh [--db=<db>] <account>
  vcrypt key list [--db=<db>] [--search=<term>]
  vcrypt key generate (age | ssh-ed25519) -o <output>
  vcrypt key public <identity-file>
  vcrypt key self set <public-key>
  vcrypt key self (show | clear)
  vcrypt vault init --profile=<dir> --backup=<file>
  vcrypt vault add --profile=<dir> --backup=<file> --backup-id=<id> --new-backup=<file> --keep-original <identity-file>
  vcrypt vault (list | verify) --profile=<dir> --backup=<file> --backup-id=<id>
  vcrypt vault public --profile=<dir> --backup=<file> --backup-id=<id> <record-id>
  vcrypt vault decrypt --profile=<dir> --backup=<file> --backup-id=<id> <record-id> -o <output> <input>
  vcrypt vault export --profile=<dir> --backup=<file> --backup-id=<id> --new-backup=<file>
  vcrypt vault restore --profile=<dir> --backup=<file> --backup-id=<id>
  vcrypt group create [--db=<db>] <name>
  vcrypt group add [--db=<db>] <name> <member>...
  vcrypt group remove [--db=<db>] <name> <member>
  vcrypt group delete [--db=<db>] <name>
  vcrypt group show [--db=<db>] [--raw-members] <name>
  vcrypt group list [--db=<db>]
  vcrypt theme show
  vcrypt theme set (plain | light | dark)
  vcrypt theme set custom --text=<rgb> [--background=<rgb>]
  vcrypt (-h | --help | --version)

Options:
  -h --help                 Show usage.
  --version                 Show version.
  -o --output=<output>      New output path; never overwrite.
  -i --identity=<file>      Read an age or OpenSSH private key file; repeatable.
  --to=<recipient>          Public key or pinned contact; repeatable. Quote SSH keys.
  --group=<group>           Include a saved group; repeatable.
  --passphrase              Prompt on the controlling terminal or attached Windows console.
  --show-password           Display a generated ZIP password on the foreground controlling terminal.
  --no-self                 Do not auto-include your configured public key.
  --armor                   Produce ASCII-armored age output.
  --public-metadata         Acknowledge that .vcrypt permanently exposes MIME and encryption time.
  --mime=<type>             Declared lowercase type/subtype; defaults to application/octet-stream.
  --export-passphrase       Prompt separately for a new standard age output passphrase.
  --db=<db>                 Use this SQLite file instead of the user-data keybook.
  --name=<name>             Assign a local name to a manually supplied public key.
  --search=<term>           Filter by contact name, fingerprint, or key type.
  --raw-members             List group members as operands for 'group remove'.
  --text=<rgb>              Terminal label color as quoted '#RRGGBB'.
  --background=<rgb>        Optional background for terminal labels only.
  --profile=<dir>           Existing private vault profile directory (absolute path).
  --backup=<file>           Encrypted vault snapshot outside the profile (absolute path; init requires .sqlite).
  --backup-id=<id>          32 hex digits recorded independently of the snapshot.
  --new-backup=<file>       New verified encrypted snapshot (absolute path ending in .sqlite).
  --keep-original           Confirm you will retain a separately usable identity copy.

  Use '-' for stdin with an explicit output file. Output to stdout is not supported.
  'document inspect' also reads stdin and prints declared, unverified metadata;
  it does not check the encrypted body. 'encrypt' still produces standard age.
  'document recover' saves only the original bytes and requires private output.
  'document export-age' re-encrypts only the original into binary age for
  explicitly chosen output credentials. It does not auto-include your key.
  Default output adds '.age' on encryption or removes it on decryption.
  On Linux, encrypt, decrypt, bundle, archive, extract, zip create and document
  seal, recover and export-age can show best-effort progress on foreground
  controlling-terminal stderr with procfs. Redirecting stderr disables progress.
  Counts track payload, not percentages: source bytes read when sealing,
  plaintext bytes read when decrypting, or file bytes staged when extracting.
  'Complete.' appears only after publication succeeds.
  'bundle' seals regular files as a flat TAR+Zstandard archive; conventionally
  use an output name ending in '.tar.zst.age'. Decrypt recovers the TAR.ZST.
  'archive' seals files and folders together as binary .tar.zst.age. Save
  outside selected trees, including paths that alias them through mounts.
  'zip create' publishes a new directory with archive.zip and an
  age-encrypted password.age. ZIP metadata is visible and not authenticated
  by the ZIP; the envelope digest is not sender authentication. ZIP extraction
  is disabled. ZIP has a weak password KDF; Vaelcrypt uses a generated random
  password. Prefer 'archive' unless a ZIP reader is required. On Linux, use --show-password
  only on a private, unrecorded terminal: it omits password.age.
  'extract' authenticates and extracts into a new directory. Like 'zip create',
  it requires a new portable name under a private parent with stable, link-free
  ancestry on a supported local filesystem. On Linux use mode 0700; writable
  ancestors such as /tmp are refused. The umask must allow mode 0700.
  macOS and Windows require the experimental-archive-output feature (ZIP
  recipient delivery only). Windows does not confirm directory durability.
  Extraction writes named plaintext staging. An interruption or cleanup error
  can leave owner-only .vaelcrypt-stage-* directories on Linux (short names on
  macOS and Windows). Check the output's parent for leftovers once no extraction is running.
  Interrupted ZIP exports can also leave private staging with ZIP metadata.
  Published output with unconfirmed durability exits successfully even if
  stderr cannot show the warning. Verify the destination passed to -o and
  do not retry. Passphrase unlock can use about 512 MiB;
  the extraction deadline cannot interrupt it.
  Use trusted source and destination directories, and keep bundle inputs
  unchanged during sealing. Age detects ciphertext changes, not who sent it.
  Group members are pinned names, quoted keys, or @group for nested groups.
  'group remove' removes one direct membership. 'group delete' removes a group
  and its references from other groups. Neither command deletes pinned keys.
  For raw-key members, use 'group show --raw-members' and quote the entire
  public-key line as one removal operand. The default fingerprint is not an operand.
  Forge accounts: github:HANDLE, gitlab:HANDLE, codeberg:HANDLE, srht:HANDLE.
  Forge import and refresh require fingerprint review and interactive confirmation.
  Encryption never fetches keys. Recipient encryption adds your configured
  public key, if any, to explicitly selected recipients (128 keys total).
  Configure a public key you control with 'key self set'; passphrase mode
  never uses it. '--no-self' skips auto-inclusion and does not remove explicit keys.
  Prefer dedicated age keys; SSH RSA is intended for offline interoperability.
  Password prompts require a foreground controlling terminal on Linux or
  macOS, or an attached Windows console. Linux requires procfs and
  open-file-description locks on the controlling /dev/tty device.
  macOS requires the session owner and a private per-user temporary directory.
  On macOS and Windows, ordinary age commands can prompt, including to
  unlock an SSH identity. The .vcrypt commands require
  experimental-native-terminal-prompts for any password prompt on those OSes.
  Windows requires an identifiable attached console and the nonblocking
  ReadConsoleInputExW API. There is no fallback to blocking reads or stdin.
  Ordinary age decrypt/extract may skip a locked SSH identity if secure
  prompt preflight finds no usable terminal. Supply a usable identity as
  well. Cancellation, contention and in-progress prompt failures abort.
  Document commands do not skip locked identities on terminal failure.
  Native terminal behavior still needs platform acceptance testing.
  Guarded input accepts up to 65536 UTF-8 bytes; the input deadline is
  120 seconds where input reads do not block.
  For an older input above that limit, use a trusted compatible age or
  OpenSSH client to migrate a private copy; retain and verify the original.
  Backspace edits; Ctrl+C cancels. Other control input, including Ctrl+U
  and Ctrl+W, cancels rather than editing a password.
  'decrypt' and 'key generate' require a trusted destination with private staging:
  Linux O_TMPFILE and procfs; macOS local APFS with ownership enabled and an
  owner-controlled parent without extended ACLs; or Windows fixed local NTFS
  with persistent ACLs, hard links, and no reparse points in the path. Windows
  uses named owner-only staging. Metadata handles can defer its deletion, and
  a system or storage failure can leave private residue.
  macOS and Windows private output is experimental and disabled in default builds.
  OpenSSH identities with more than 64 bcrypt rounds are not supported.
  'key generate' writes a new unencrypted private key and prints only the
  shareable public key. 'key public' reprints it from an identity file.
  For an encrypted SSH identity, 'key public' prints the unverified public field
  without unlocking the private key; it is not proof of a matching private key.
  'vault' is a Linux foreground pilot requiring a verified encrypted backup.
  Passwords are prompted on a private controlling terminal only. Never use it
  as the sole copy of an identity. Lost master passwords cannot be recovered.
  No OS lock/suspend revocation or persistent unlock. Export is encrypted only.
  'vault decrypt' never reads stdin and needs an explicit absolute output
  outside the profile tree and the selected backup's containing directory.
  See 'vcrypt vault --help' for vault-specific usage.
  'theme' changes only interactive help headings and diagnostic labels; the
  default is plain. Choose light/dark to match your terminal background.
  Color requires a truecolor terminal and is disabled when NO_COLOR is set.
";

const VAULT_HELP_TITLE: &str = "Vaelcrypt — manual vault pilot (Linux only).";

/// Reuses the vault operation patterns from the main Docopt grammar.
fn vault_help() -> String {
    let patterns = USAGE
        .lines()
        .filter(|line| line.starts_with("  vcrypt vault "))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "{VAULT_HELP_TITLE}

Usage:
{patterns}
  vcrypt vault (--help | help)

Options:
  --help                    Show vault usage.
  --profile=<dir>           Absolute path to an existing private profile directory.
                            It must be empty for init and restore.
  --backup=<file>           Absolute path to an encrypted snapshot outside the profile.
                            For init, use a new filename ending in .sqlite.
  --backup-id=<id>          Independently recorded backup ID (32 hex digits).
  --new-backup=<file>       New encrypted snapshot outside the profile (absolute .sqlite path).
  --keep-original           Confirm you will retain a separately usable identity copy.
  -o --output=<output>      New absolute plaintext output path; never overwrite.

  Vault operations prompt on a private foreground controlling terminal only.
  Never use the vault as your sole copy of an identity. Lost master passwords cannot be recovered.
  'add' requires an absolute identity-file path. Record IDs are 32 hex digits.
  'decrypt' reads a ciphertext file, not stdin. Choose an output outside the profile
  tree and not directly in the selected backup's directory."
    )
}

#[derive(Deserialize)]
struct Args {
    cmd_encrypt: bool,
    cmd_bundle: bool,
    cmd_archive: bool,
    cmd_zip: bool,
    cmd_extract: bool,
    cmd_decrypt: bool,
    cmd_document: bool,
    cmd_seal: bool,
    cmd_inspect: bool,
    cmd_recover: bool,
    cmd_export_age: bool,
    cmd_key: bool,
    cmd_generate: bool,
    cmd_age: bool,
    cmd_public: bool,
    cmd_self: bool,
    cmd_set: bool,
    cmd_clear: bool,
    cmd_add: bool,
    cmd_refresh: bool,
    cmd_create: bool,
    cmd_remove: bool,
    cmd_delete: bool,
    cmd_show: bool,
    cmd_theme: bool,
    cmd_light: bool,
    cmd_dark: bool,
    cmd_custom: bool,
    cmd_vault: bool,
    #[cfg(target_os = "linux")]
    cmd_init: bool,
    #[cfg(target_os = "linux")]
    cmd_list: bool,
    #[cfg(target_os = "linux")]
    cmd_verify: bool,
    #[cfg(target_os = "linux")]
    cmd_export: bool,
    #[cfg(target_os = "linux")]
    cmd_restore: bool,
    flag_armor: bool,
    flag_mime: Option<String>,
    flag_export_passphrase: bool,
    flag_passphrase: bool,
    flag_show_password: bool,
    flag_no_self: bool,
    flag_output: Option<PathBuf>,
    flag_db: Option<PathBuf>,
    flag_name: Option<String>,
    flag_to: Vec<String>,
    flag_group: Vec<String>,
    flag_identity: Vec<PathBuf>,
    flag_search: Option<String>,
    flag_raw_members: bool,
    flag_text: Option<String>,
    flag_background: Option<String>,
    #[cfg(target_os = "linux")]
    flag_profile: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    flag_backup: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    flag_backup_id: Option<String>,
    #[cfg(target_os = "linux")]
    flag_new_backup: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    flag_keep_original: bool,
    arg_name: Option<String>,
    arg_public_key: Option<String>,
    arg_account: Option<String>,
    arg_member: Vec<String>,
    arg_input: Option<PathBuf>,
    arg_file: Vec<PathBuf>,
    arg_identity_file: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    arg_record_id: Option<String>,
}

fn main() {
    let style = terminal_theme::TerminalStyle::detect();
    let mut arguments = Vec::new();
    // docopt works with UTF-8. Non-UTF-8 paths are still supported by the Rust core.
    for arg in std::env::args_os() {
        let Ok(arg) = arg.into_string() else {
            style.report(format_args!("command-line arguments must be UTF-8"));
            std::process::exit(2);
        };
        arguments.push(arg);
    }
    if let [_, scope, action] = arguments.as_slice()
        && scope == "vault"
        && matches!(action.as_str(), "--help" | "help")
    {
        style.help(&vault_help());
        return;
    }
    let arguments: Args = docopt::Docopt::new(USAGE)
        .and_then(|docopt| {
            docopt
                .argv(arguments)
                .version(Some(
                    concat!("vcrypt ", env!("CARGO_PKG_VERSION")).to_owned(),
                ))
                .deserialize()
        })
        .unwrap_or_else(|error| {
            // Docopt parse errors can echo arguments. Do not log them.
            if error.fatal() {
                style.report(format_args!("invalid arguments; see 'vcrypt --help'"));
                std::process::exit(2);
            }
            if let docopt::Error::WithProgramUsage(ref cause, ref usage) = error
                && matches!(**cause, docopt::Error::Help)
            {
                style.help(usage);
                std::process::exit(0);
            }
            error.exit()
        });
    if arguments.cmd_vault {
        #[cfg(target_os = "linux")]
        {
            if let Err(error) = vault::run(&arguments) {
                style.report(format_args!("{error}"));
                std::process::exit(1);
            }
            return;
        }
        #[cfg(not(target_os = "linux"))]
        {
            style.report(format_args!("the foreground vault pilot is Linux-only"));
            std::process::exit(1);
        }
    }
    if arguments.cmd_theme {
        if let Err(error) = terminal_theme::configure(&arguments) {
            style.report(format_args!("{error}"));
            std::process::exit(1);
        }
        return;
    }
    let extracting = arguments.cmd_extract && !arguments.cmd_zip;
    let packing = arguments.cmd_archive;
    if let Err(error) = run(arguments, &style) {
        style.report(format_args!("{error}"));
        if matches!(error, Error::ArchiveCleanup { .. })
            && !(extracting && cfg!(target_os = "linux"))
        {
            style.report(format_args!(
                "private staging may remain; check the requested output's parent once no job is running."
            ));
        }
        let primary = match &error {
            Error::ArchiveCleanup { primary, .. } => primary.as_ref(),
            other => other,
        };
        if extracting && cfg!(target_os = "linux") {
            match primary {
                Error::ArchiveDestinationIo(err) => match err.kind() {
                    io::ErrorKind::NotFound => style.report(format_args!(
                        "choose a new output directory name under an existing private parent (mode 0700) with -o."
                    )),
                    io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => style.report(format_args!(
                        "free space or quota, or choose another private parent with -o."
                    )),
                    _ => style.report(format_args!(
                        "check parent permissions and free space, or choose another private parent with -o."
                    )),
                },
                Error::ArchiveDestination(_) => {
                    style.report(format_args!("choose a stable private parent with -o; see --help."))
                }
                Error::OutputExists => style.report(format_args!("choose an unused output path with -o.")),
                _ => {}
            }
            style.report(format_args!(
                "once no extraction is running, check the requested output's parent for owner-only .vaelcrypt-stage-* leftovers."
            ));
        } else if packing && matches!(primary, Error::OutputExists) {
            style.report(format_args!(
                "choose an unused archive output path with -o."
            ));
        }
        std::process::exit(1);
    }
}

fn report_publication(
    style: &terminal_theme::TerminalStyle,
    artifact: &'static str,
    publication: Publication,
) {
    if publication == Publication::DurabilityUnconfirmed {
        style.report(format_args!(
            "warning: {artifact} was published, but its durability is unconfirmed; verify the destination passed to -o and do not retry"
        ));
    }
}

fn run(args: Args, style: &terminal_theme::TerminalStyle) -> Result<()> {
    if args.cmd_document {
        return document_command::run(&args, style);
    }
    if args.cmd_zip {
        report_publication(style, "ZIP bundle", zip_command::run(&args)?);
        return Ok(());
    }
    if args.cmd_archive {
        let output = output_path(Path::new("-"), args.flag_output.as_deref(), true)?;
        return with_encryption(&args, |mode| {
            terminal_progress::track(|progress| {
                create_archive_with_progress(&args.arg_file, &output, mode, progress)
            })
        });
    }
    if args.cmd_extract {
        if !ARCHIVE_OUTPUT_AVAILABLE {
            return Err(Error::ArchiveUnsupported(
                "directory extraction is disabled in this build",
            ));
        }
        let input = args.arg_input.as_deref().ok_or_else(invalid_input)?;
        let dest = output_path(Path::new("-"), args.flag_output.as_deref(), false)?;
        let publication = with_credentials(&args, |mode| {
            terminal_progress::track(|progress| {
                extract_archive_with_progress(open_input(input)?, &dest, mode, progress)
            })
        })?;
        report_publication(style, "archive", publication);
        return Ok(());
    }
    if args.cmd_bundle {
        let output = output_path(Path::new("-"), args.flag_output.as_deref(), true)?;
        return terminal_progress::track(|progress| {
            write_new_ciphertext_file(&output, |output| {
                with_encryption(&args, |mode| {
                    encrypt_bundle_with_progress(
                        &args.arg_file,
                        output,
                        mode,
                        args.flag_armor,
                        progress,
                    )
                })
            })
        });
    }
    if args.cmd_encrypt || args.cmd_decrypt {
        let input_path = args.arg_input.as_deref().ok_or_else(invalid_input)?;
        let output_path = output_path(input_path, args.flag_output.as_deref(), args.cmd_encrypt)?;
        return terminal_progress::track(|progress| {
            let write = |output: &mut File| {
                let input = open_input(input_path)?;
                if args.cmd_encrypt {
                    with_encryption(&args, |mode| {
                        encrypt_with_progress(input, output, mode, args.flag_armor, progress)
                    })
                } else {
                    with_credentials(&args, |mode| {
                        decrypt_with_progress(input, output, mode, progress)
                    })
                }
            };
            if args.cmd_encrypt {
                write_new_ciphertext_file(&output_path, write)
            } else {
                write_new_file(&output_path, write)
            }
        });
    }
    if args.cmd_generate {
        let kind = if args.cmd_age {
            KeyKind::Age
        } else {
            KeyKind::SshEd25519
        };
        let path = output_path(Path::new("-"), args.flag_output.as_deref(), false)?;
        let public = generate_identity(&path, kind)?;
        writeln!(io::stdout().lock(), "{}", public.as_str())?;
        return Ok(());
    }
    if args.cmd_public {
        let path = args
            .arg_identity_file
            .as_deref()
            .ok_or_else(invalid_input)?;
        let mut stdout = io::stdout().lock();
        for public in identity_recipients(File::open(path)?)? {
            writeln!(stdout, "{}", public.as_str())?;
        }
        return Ok(());
    }
    if args.cmd_self {
        let settings = SenderSettings::for_user()?;
        if args.cmd_set {
            let key = args.arg_public_key.as_deref().ok_or_else(invalid_input)?;
            return settings.set(&key.parse()?);
        }
        if args.cmd_clear {
            return settings.clear();
        }
        let mut stdout = io::stdout().lock();
        return match settings.load()? {
            Some(key) => Ok(writeln!(stdout, "{}", key.as_str())?),
            None => Ok(writeln!(stdout, "No own public key configured.")?),
        };
    }
    if args.cmd_key && (args.cmd_refresh || (args.cmd_add && args.flag_name.is_none())) {
        require_confirmation_terminal()?;
    }
    let mut keybook = open_keybook(args.flag_db.as_deref())?;
    if args.cmd_key {
        if let (Some(name), Some(key)) = (&args.flag_name, &args.arg_public_key) {
            keybook.add_local(name, &key.parse()?)?;
        } else if args.cmd_add || args.cmd_refresh {
            let source = args
                .arg_account
                .as_deref()
                .ok_or_else(invalid_input)?
                .parse()?;
            let fetched = fetch_keys(source)?;
            let preview = if args.cmd_refresh {
                keybook.preview_refresh(fetched)?
            } else {
                keybook.preview_import(fetched)?
            };
            review_pins(&mut keybook, preview)?;
        } else {
            let mut stdout = io::stdout().lock();
            for contact in keybook.contacts(args.flag_search.as_deref())? {
                writeln!(
                    stdout,
                    "{} (pinned Unix time: {})",
                    contact.name, contact.pinned_at_unix
                )?;
                for key in contact.keys {
                    writeln!(stdout, "  {} {}", key.kind(), key.fingerprint())?;
                }
            }
        }
    } else if let Some(name) = &args.arg_name {
        if args.cmd_create {
            keybook.create_group(name)?;
        } else if args.cmd_delete {
            keybook.delete_group(name)?;
        } else if args.cmd_remove {
            let member = args.arg_member.first().ok_or_else(invalid_input)?;
            keybook.remove_member(name, &parse_member(member, true)?)?;
        } else if args.cmd_add {
            let members = args
                .arg_member
                .iter()
                .map(|value| parse_member(value, true))
                .collect::<Result<Vec<_>>>()?;
            keybook.add_members(name, &members)?;
        } else if args.cmd_show {
            let mut stdout = io::stdout().lock();
            for member in keybook.group_members(name)? {
                match member {
                    Member::Contact(value) => writeln!(stdout, "{value}")?,
                    Member::Group(value) => writeln!(stdout, "@{value}")?,
                    Member::Key(key) if args.flag_raw_members => {
                        writeln!(stdout, "{}", key.as_str())?
                    }
                    Member::Key(key) => writeln!(stdout, "{} {}", key.kind(), key.fingerprint())?,
                }
            }
        }
    } else {
        let mut stdout = io::stdout().lock();
        for group in keybook.groups()? {
            writeln!(stdout, "{group}")?;
        }
    }
    Ok(())
}

fn open_input(path: &Path) -> Result<Box<dyn Read>> {
    if path == Path::new("-") {
        Ok(Box::new(io::stdin().lock()))
    } else {
        Ok(Box::new(File::open(path)?))
    }
}

fn with_credentials<T>(args: &Args, open: impl FnOnce(Credentials<'_>) -> Result<T>) -> Result<T> {
    let purpose = PromptPurpose::for_command(args);
    if args.flag_passphrase {
        open(Credentials::Passphrase(prompt("Passphrase: ", purpose)?))
    } else {
        let mut keys = Vec::new();
        for path in &args.flag_identity {
            keys.extend(Identity::read_with_passphrase(
                File::open(path)?,
                move |description| ssh_passphrase(description, purpose),
            )?);
            if keys.len() > 128 {
                return Err(Error::Limit);
            }
        }
        open(Credentials::Identities(&keys))
    }
}

fn with_encryption(args: &Args, seal: impl FnOnce(Encryption<'_>) -> Result<()>) -> Result<()> {
    if args.flag_passphrase {
        let purpose = PromptPurpose::for_command(args);
        let password = prompt("Passphrase: ", purpose)?;
        if password.expose_secret() != prompt("Confirm passphrase: ", purpose)?.expose_secret() {
            return Err(Error::PassphraseMismatch);
        }
        seal(Encryption::Passphrase(password))
    } else {
        seal(Encryption::Recipients(&encryption_recipients(args)?))
    }
}

fn encryption_recipients(args: &Args) -> Result<Vec<Recipient>> {
    let mut recipients = resolve_recipients(args)?;
    if !args.flag_no_self && !SenderSettings::for_user()?.include(&mut recipients)? {
        writeln!(
            io::stderr().lock(),
            "vcrypt: no own public key configured; only explicitly selected recipients can decrypt. Use 'vcrypt key self set' to configure one."
        )?;
    }
    Ok(recipients)
}

fn output_path(input: &Path, output: Option<&Path>, encrypting: bool) -> Result<PathBuf> {
    if let Some(output) = output {
        if output == Path::new("-") {
            return Err(invalid_input());
        }
        return Ok(output.to_owned());
    }
    if input == Path::new("-") {
        return Err(invalid_input());
    }
    if encrypting {
        let mut value = input.as_os_str().to_owned();
        value.push(".age");
        Ok(value.into())
    } else if input.extension().is_some_and(|ext| ext == "age") {
        Ok(input.with_extension(""))
    } else {
        Err(invalid_input())
    }
}

fn open_keybook(selected: Option<&Path>) -> Result<Keybook> {
    if let Some(path) = selected {
        return Keybook::open(path);
    }
    Keybook::for_user()
}

fn parse_member(value: &str, allow_group: bool) -> Result<Member> {
    if allow_group && let Some(name) = value.strip_prefix('@') {
        return Ok(Member::Group(name.to_owned()));
    }
    let value = value.trim_ascii();
    if value
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("age1"))
        || value.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Ok(Member::Key(value.parse()?));
    }
    Ok(Member::Contact(value.to_owned()))
}

fn resolve_recipients(args: &Args) -> Result<Vec<Recipient>> {
    let mut members = args
        .flag_to
        .iter()
        .map(|value| parse_member(value, false))
        .collect::<Result<Vec<_>>>()?;
    members.extend(args.flag_group.iter().cloned().map(Member::Group));
    if members
        .iter()
        .all(|member| matches!(member, Member::Key(_)))
    {
        let mut keys: Vec<_> = members
            .into_iter()
            .filter_map(|member| match member {
                Member::Key(key) => Some(key),
                _ => None,
            })
            .collect();
        keys.sort_unstable_by(|left, right| left.as_str().cmp(right.as_str()));
        keys.dedup_by(|left, right| left.as_str() == right.as_str());
        Ok(keys)
    } else {
        open_keybook(args.flag_db.as_deref())?.resolve(&members)
    }
}

fn require_confirmation_terminal() -> Result<()> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(Error::ConfirmationTerminal);
    }
    Ok(())
}

fn review_pins(keybook: &mut Keybook, update: PinUpdate) -> Result<()> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "Account: {}", update.fetched().source())?;
    for key in update.fetched().keys() {
        let mark = if update
            .added()
            .iter()
            .any(|added| added.as_str() == key.as_str())
        {
            "+"
        } else {
            "="
        };
        writeln!(stderr, "{mark} {} {}", key.kind(), key.fingerprint())?;
    }
    for key in update.removed() {
        writeln!(stderr, "- {} {}", key.kind(), key.fingerprint())?;
    }
    for (kind, count) in update.fetched().skipped() {
        writeln!(stderr, "Skipped {count} unsupported {kind} key(s)")?;
    }
    if !update.changed() {
        writeln!(stderr, "No changes to trusted pins.")?;
        return Ok(());
    }
    writeln!(
        stderr,
        "Verify every proposed fingerprint independently. Each listed key can decrypt future files."
    )?;
    write!(stderr, "Type 'yes' to trust exactly this set: ")?;
    stderr.flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if answer.trim() == "yes" {
        keybook.apply_pins(update)?;
        writeln!(stderr, "Pins saved.")?;
    } else {
        writeln!(stderr, "No pins changed.")?;
    }
    Ok(())
}

fn invalid_input() -> Error {
    io::Error::from(io::ErrorKind::InvalidInput).into()
}

/// Prompt routing is based on the explicit command, never on a filename or a
/// failed attempt at a stricter mode.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PromptPurpose {
    StandardAge,
    Document,
}

impl PromptPurpose {
    fn for_command(args: &Args) -> Self {
        if args.cmd_document {
            Self::Document
        } else {
            Self::StandardAge
        }
    }
}

fn prompt(description: &str, purpose: PromptPurpose) -> Result<SecretString> {
    if purpose == PromptPurpose::Document
        && cfg!(any(target_os = "macos", windows))
        && !cfg!(feature = "experimental-native-terminal-prompts")
    {
        return Err(Error::PasswordPromptDisabled);
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        use secure_terminal::Error as PromptError;

        let bytes = secure_terminal::request(description).map_err(|error| match error {
            PromptError::Unavailable => Error::PasswordPromptUnavailable,
            PromptError::Terminal => Error::PasswordPromptFailed,
            PromptError::Busy => Error::PasswordPromptBusy,
            PromptError::Cancelled => Error::PasswordPromptCancelled,
            PromptError::PasswordLength => Error::InvalidPromptPassword,
        })?;
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::InvalidPromptPassword)?;
        Ok(SecretString::from(text))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = description;
        Err(if purpose == PromptPurpose::StandardAge {
            Error::PasswordPromptUnavailable
        } else {
            Error::PasswordPromptDisabled
        })
    }
}

/// Only a preflight refusal for ordinary age is equivalent to an absent
/// identity. Do not downgrade cancellation, contention, or failure after
/// entering secure prompt setup, even when another key could unlock the file.
fn ssh_passphrase(description: &str, purpose: PromptPurpose) -> Result<Option<SecretString>> {
    match prompt(description, purpose) {
        Err(Error::PasswordPromptUnavailable) if purpose == PromptPurpose::StandardAge => Ok(None),
        result => result.map(Some),
    }
}
