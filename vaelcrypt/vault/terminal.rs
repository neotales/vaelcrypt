use std::fs::File;

use crate::secure_terminal;

use super::{Error, Result, store::Secret};

/// Opens the guarded controlling terminal without reading any input.
pub(super) fn foreground() -> Result<File> {
    secure_terminal::foreground().map_err(prompt_error)
}

/// Reads a password with the shared CLI terminal and restoration policy.
pub(super) fn prompt(tty: &File, label: &str) -> Result<Secret> {
    secure_terminal::prompt(tty, label).map_err(prompt_error)
}

fn prompt_error(error: secure_terminal::Error) -> Error {
    match error {
        secure_terminal::Error::Unavailable
        | secure_terminal::Error::Terminal
        | secure_terminal::Error::Busy => Error::Terminal,
        secure_terminal::Error::Cancelled => Error::Cancelled,
        secure_terminal::Error::PasswordLength => Error::PasswordLength,
    }
}
