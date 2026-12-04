use std::path::Path;
use vaelcrypt_core::{
    ARCHIVE_OUTPUT_AVAILABLE, Error, Publication, Result, ZipPasswordDelivery,
    create_encrypted_zip_report_with_progress,
};

use super::{Args, encryption_recipients, output_path, terminal_progress};

pub(super) fn run(args: &Args) -> Result<Publication> {
    if !args.cmd_create {
        return Err(Error::ZipExtractionDisabled);
    }
    if !ARCHIVE_OUTPUT_AVAILABLE || (args.flag_show_password && !cfg!(target_os = "linux")) {
        return Err(Error::ZipUnsupported);
    }
    let output = output_path(Path::new("-"), args.flag_output.as_deref(), false)?;
    if args.flag_show_password {
        return show_password(&args.arg_file, &output);
    }
    let recipients = encryption_recipients(args)?;
    terminal_progress::track(|progress| {
        create_encrypted_zip_report_with_progress(
            &args.arg_file,
            &output,
            ZipPasswordDelivery::Recipients(&recipients),
            progress,
        )
    })
}

#[cfg(target_os = "linux")]
fn show_password(inputs: &[std::path::PathBuf], output: &Path) -> Result<Publication> {
    use std::{
        fs::OpenOptions,
        io::{self, Write},
    };

    let foreground = |terminal: &std::fs::File| {
        rustix::termios::tcgetpgrp(terminal).is_ok_and(|group| group == rustix::process::getpgrp())
    };
    let mut tty = OpenOptions::new()
        .write(true)
        .open("/dev/tty")
        .map_err(|_| Error::ZipPasswordHandoff)?;
    if !foreground(&tty) {
        return Err(Error::ZipPasswordHandoff);
    }
    terminal_progress::track(|progress| {
        create_encrypted_zip_report_with_progress(
            inputs,
            output,
            ZipPasswordDelivery::PlaintextHandoff(&mut |password| {
                if !foreground(&tty) {
                    return Err(io::Error::other(
                        "controlling terminal is not in the foreground",
                    ));
                }
                writeln!(
                    tty,
                    "Anyone who can see or record this terminal can read the ZIP password."
                )?;
                writeln!(
                    tty,
                    "Generated ZIP password (publication pending): {password}"
                )?;
                tty.flush()
            }),
            progress,
        )
    })
}

#[cfg(not(target_os = "linux"))]
fn show_password(_: &[std::path::PathBuf], _: &Path) -> Result<Publication> {
    Err(Error::ZipUnsupported)
}
