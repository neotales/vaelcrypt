//! Key management stores only public key material and safe status text in the view state.

use crate::{
    adapter::{self, Failure},
    model::{SenderStatus, State},
};
use rune::{FileDialogOptions, Tx};
use std::path::PathBuf;
use vaelcrypt_core::KeyKind;

#[derive(Default)]
pub(crate) struct Keys {
    pub(crate) open: bool,
    pub(crate) busy: bool,
    pub(crate) public: Option<String>,
    pub(crate) message: Option<&'static str>,
    pub(crate) sender_status: SenderStatus,
}

impl State {
    pub(crate) fn toggle_keys(&mut self, _: &mut Tx) {
        if self.editable() {
            self.keys.open = !self.keys.open;
            if self.keys.open {
                self.refresh_sender();
            }
            self.primary.clear();
            self.confirmation.clear();
        }
    }

    pub(crate) fn generate_key(&mut self, kind: KeyKind, tx: &mut Tx) {
        if !self.editable() || !adapter::KEY_OUTPUT_AVAILABLE {
            return;
        }
        self.dialog = true;
        tx.save_file(
            FileDialogOptions {
                title: "Save unencrypted private identity".into(),
                file_name: Some(
                    match kind {
                        KeyKind::Age => "vaelcrypt-identity.txt",
                        KeyKind::SshEd25519 => "vaelcrypt-ed25519",
                    }
                    .into(),
                ),
                ..Default::default()
            },
            move |s: &mut Self, result, _| {
                s.dialog = false;
                match result {
                    Ok(Some(path)) => {
                        let review = crate::documents::LibraryReview::for_documents(&s.documents);
                        match crate::documents::OutputSelection::pin(path, false) {
                            Ok(selection) => s.key_task(
                                selection.path.clone(),
                                move |path| adapter::generate_checked_identity(path, kind, review, &selection),
                                "Private identity saved. Share only the public recipient below.",
                            ),
                            Err(_) => s.keys.message = Some("Choose an existing private output folder with no symbolic links."),
                        }
                    }
                    Ok(None) => {}
                    Err(_) => s.keys.message = Some("The save dialog is unavailable."),
                }
            },
        );
    }

    pub(crate) fn find_public(&mut self, tx: &mut Tx) {
        if !self.editable() {
            return;
        }
        self.dialog = true;
        tx.open_file(
            FileDialogOptions {
                title: "Open age or OpenSSH identity".into(),
                ..Default::default()
            },
            |s: &mut Self, result, _| {
                s.dialog = false;
                match result {
                    Ok(Some(path)) => s.key_task(
                        path,
                        adapter::public_recipients,
                        "Share only the public recipient below. For a locked SSH key, the embedded public key isn’t verified against the private key.",
                    ),
                    Ok(None) => {}
                    Err(_) => s.keys.message = Some("The file chooser is unavailable."),
                }
            },
        );
    }

    pub(crate) fn copy_public(&mut self, tx: &mut Tx) {
        if let Some(public) = &self.keys.public {
            tx.copy(public.trim_end());
            self.keys.message = Some("Public recipient copied.");
        }
    }

    /// Explicitly trust the displayed public key for future recipient encryption.
    pub(crate) fn set_sender(&mut self, _: &mut Tx) {
        if !self.editable() {
            return;
        }
        let Some(key) = self
            .keys
            .public
            .as_deref()
            .and_then(|text| text.parse().ok())
        else {
            return;
        };
        self.keys.message = Some(
            if self
                .sender_settings
                .as_ref()
                .is_ok_and(|settings| settings.set(&key).is_ok())
            {
                "Own public key saved for recipient encryption."
            } else {
                "Couldn’t save own public key settings."
            },
        );
        self.refresh_sender();
    }

    /// Remove the shared sender setting, not the private identity file.
    pub(crate) fn clear_sender(&mut self, _: &mut Tx) {
        if !self.editable() {
            return;
        }
        self.keys.message = Some(
            if self
                .sender_settings
                .as_ref()
                .is_ok_and(|settings| settings.clear().is_ok())
            {
                "Own public key cleared. Identity files were not changed."
            } else {
                "Couldn’t clear own public key settings."
            },
        );
        self.refresh_sender();
    }

    fn key_task(
        &mut self,
        path: PathBuf,
        operation: impl FnOnce(&std::path::Path) -> Result<String, Failure> + Send + 'static,
        success: &'static str,
    ) {
        let Some(handle) = self.handle.clone() else {
            return;
        };
        self.keys.public = None;
        self.keys.message = Some("Working…");
        self.keys.busy = true;
        if std::thread::Builder::new()
            .name("age-identity".into())
            .spawn(move || {
                let outcome = operation(&path);
                handle.update(move |s, tx| {
                    s.keys.busy = false;
                    s.keys.message = Some(match outcome {
                        Ok(public) => {
                            s.keys.public = Some(public);
                            success
                        }
                        Err(Failure::Exists) => {
                            "A file already exists there. Choose a new filename."
                        }
                        Err(error) => error.message(),
                    });
                    s.finish_closing(tx);
                });
            })
            .is_err()
        {
            self.keys.busy = false;
            self.keys.message = Some("Couldn’t start the key worker.");
        }
    }
}
