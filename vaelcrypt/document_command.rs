//! Explicit `.vcrypt` commands; the ordinary age dispatcher does not probe or unwrap these files.

use std::{
    io::{self, Write},
    path::Path,
};

use age::secrecy::ExposeSecret;
use vaelcrypt_core::{
    Encryption, Error, PRIVATE_FILE_OUTPUT_AVAILABLE, Result, export_standard_age_file,
    inspect_document_header, recover_document_file, seal_document_file,
};

use crate::{
    Args, PromptPurpose, invalid_input, open_input, output_path, prompt, resolve_recipients,
    terminal_progress, terminal_theme::TerminalStyle, with_credentials, with_encryption,
};

/// Runs one named document operation without inferring format from a filename.
pub(crate) fn run(args: &Args, style: &TerminalStyle) -> Result<()> {
    let input = args.arg_input.as_deref().ok_or_else(invalid_input)?;
    if args.cmd_inspect {
        let declared = inspect_document_header(open_input(input)?)?;
        let mut output = io::stdout().lock();
        writeln!(output, "Declared / unverified (encrypted body not checked)")?;
        writeln!(
            output,
            "Format version: {}; suite: {} (binary age v1 with header binding)",
            declared.format_version(),
            declared.suite_id()
        )?;
        writeln!(output, "MIME: {}", declared.media_type())?;
        writeln!(
            output,
            "Encryption time (UTC): {}",
            declared.encryption_datetime_utc()
        )?;
        return Ok(());
    }
    let output = output_path(Path::new("-"), args.flag_output.as_deref(), false)?;
    if args.cmd_seal {
        style.report(format_args!(
            "public metadata: anyone holding this .vcrypt file can read the declared MIME and encryption time, even after renaming it. Use 'encrypt' for ordinary age."
        ));
        return with_encryption(args, |mode| {
            terminal_progress::track(|progress| {
                let mime = args
                    .flag_mime
                    .as_deref()
                    .unwrap_or("application/octet-stream");
                seal_document_file(open_input(input)?, &output, mime, mode, progress)
            })
        });
    }
    if args.cmd_recover {
        if !PRIVATE_FILE_OUTPUT_AVAILABLE {
            return Err(Error::PrivateOutputUnsupported);
        }
        return with_credentials(args, |unlock| {
            terminal_progress::track(|progress| {
                recover_document_file(open_input(input)?, &output, unlock, progress)
            })
        });
    }
    debug_assert!(args.cmd_export_age);
    with_credentials(args, |unlock| {
        let encrypt = |seal: Encryption<'_>| {
            terminal_progress::track(|progress| {
                export_standard_age_file(open_input(input)?, &output, unlock, seal, progress)
            })
        };
        if args.flag_export_passphrase {
            let chosen = prompt("New export passphrase: ", PromptPurpose::Document)?;
            if chosen.expose_secret()
                != prompt("Confirm new export passphrase: ", PromptPurpose::Document)?
                    .expose_secret()
            {
                return Err(Error::PassphraseMismatch);
            }
            encrypt(Encryption::Passphrase(chosen))
        } else {
            encrypt(Encryption::Recipients(&resolve_recipients(args)?))
        }
    })
}
