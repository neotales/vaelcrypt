//! Queue and worker dispatch. All feedback crosses to Rune as safe text or byte counts.

use crate::{
    adapter::{self, FileFormat, Job, Operation, Progress},
    documents::{DocumentSource, OutputSelection},
};
use rune::{AppHandle, CloseResponse, FileDialogOptions, TextEdit, Tx};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use vaelcrypt_core::{DeclaredDocumentHeader, Error, Recipient, SenderSettings};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Mode {
    #[default]
    Encrypt,
    Decrypt,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum DocumentAction {
    #[default]
    Standard,
    Seal,
    Inspect,
    Recover,
    ExportAge,
}

pub(crate) struct ExportReview {
    pub(crate) id: u64,
    entry: u64,
    pub(crate) path: PathBuf,
    pub(crate) destination: PathBuf,
    pub(crate) keys: Vec<Recipient>,
    source: DocumentSource,
    output: OutputSelection,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Page {
    #[default]
    Queue,
    Groups,
    Keys,
    Documents,
}

impl Page {
    /// Stable navigation button key used to preserve keyboard focus across areas.
    pub(crate) fn control(self) -> &'static str {
        match self {
            Self::Queue => "nav-queue",
            Self::Groups => "nav-groups",
            Self::Keys => "nav-keys",
            Self::Documents => "nav-documents",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Credential {
    #[default]
    Passphrase,
    Identity,
}

#[derive(Default)]
pub(crate) enum SenderStatus {
    Configured(Box<Recipient>),
    #[default]
    Missing,
    Invalid,
    Unreadable,
}

impl SenderStatus {
    fn same_as(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Configured(left), Self::Configured(right)) => left.as_str() == right.as_str(),
            _ => std::mem::discriminant(self) == std::mem::discriminant(other),
        }
    }

    pub(crate) fn usable(&self) -> bool {
        matches!(self, Self::Configured(_) | Self::Missing)
    }

    pub(crate) fn message(&self) -> &'static str {
        match self {
            Self::Configured(_) => "Your configured public key will be included.",
            Self::Missing => {
                "No own public key configured. Only explicitly chosen recipients can decrypt. Set your key on the Keys page."
            }
            Self::Invalid => {
                "Own public key settings are invalid. Set or clear your key on the Keys page, or turn off Include my key for this batch."
            }
            Self::Unreadable => {
                "Couldn’t read own public key settings. Check permissions or turn off Include my key for this batch."
            }
        }
    }
}

#[derive(Default)]
pub(crate) enum Phase {
    #[default]
    Idle,
    Working {
        index: usize,
        position: usize,
        total: usize,
        progress: Progress,
    },
    Done {
        saved: usize,
        failed: usize,
    },
    Error(&'static str),
}

/// A queue entry stays visible after processing so the user can inspect or remove it.
pub(crate) struct Entry {
    pub(crate) id: u64,
    pub(crate) source: PathBuf,
    pub(crate) result: Option<Result<adapter::Completion, adapter::Failure>>,
    destination_overrides: [Option<OutputSelection>; 6],
    pub(crate) saved_to: Option<PathBuf>,
    pub(crate) document_source: Option<crate::documents::DocumentSource>,
}

impl Entry {
    /// Keep display and default output based on the actual attested spelling.
    /// A hard-link alias does not carry prior exact-output selections forward.
    pub(crate) fn assign_document(&mut self, source: DocumentSource) {
        let path = source.requested_path();
        if path != self.source {
            self.source = path;
            self.destination_overrides = Default::default();
        }
        self.result = None;
        self.document_source = Some(source);
    }
}

pub(crate) struct State {
    pub(crate) handle: Option<AppHandle<Self>>,
    pub(crate) mode: Mode,
    pub(crate) archive: bool,
    pub(crate) zip_export: bool,
    pub(crate) document_action: DocumentAction,
    pub(crate) document_mime: TextEdit,
    pub(crate) document_preview: Option<(u64, Result<DeclaredDocumentHeader, &'static str>)>,
    pub(crate) export_recipients: TextEdit,
    pub(crate) export_review: Option<ExportReview>,
    pub(crate) next_export_review: u64,
    pub(crate) archive_outputs: [Option<crate::documents::OutputSelection>; 2],
    pub(crate) cleanup_parents: Vec<PathBuf>,
    pub(crate) credential: Credential,
    pub(crate) queue: Vec<Entry>,
    pub(crate) output_dirs: [Option<OutputSelection>; 3],
    pub(crate) other_format: (bool, bool),
    pub(crate) documents: crate::documents::Documents,
    pub(crate) identity: Option<PathBuf>,
    pub(crate) primary: TextEdit,
    pub(crate) confirmation: TextEdit,
    pub(crate) recipients: TextEdit,
    pub(crate) include_sender: bool,
    pub(crate) sender_status: SenderStatus,
    pub(crate) sender_change: Option<SenderStatus>,
    pub(crate) sender_settings: vaelcrypt_core::Result<SenderSettings>,
    pub(crate) queue_notice: Option<String>,
    pub(crate) phase: Phase,
    pub(crate) over: bool,
    pub(crate) dialog: bool,
    pub(crate) appearance: crate::appearance::Appearance,
    pub(crate) next_id: u64,
    pub(crate) keybook: crate::keybook::KeybookPage,
    pub(crate) keys: crate::keys::Keys,
    pub(crate) page: Page,
    pub(crate) list_tops: BTreeMap<&'static str, String>,
    pub(crate) filter_help: BTreeSet<&'static str>,
    pub(crate) close_requested: Arc<AtomicBool>,
    pub(crate) close_prompt: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            handle: None,
            mode: Mode::default(),
            archive: false,
            zip_export: false,
            document_action: DocumentAction::Standard,
            document_mime: TextEdit::new("application/octet-stream"),
            document_preview: None,
            export_recipients: TextEdit::new(""),
            export_review: None,
            next_export_review: 0,
            archive_outputs: Default::default(),
            cleanup_parents: Vec::new(),
            credential: Credential::default(),
            queue: Vec::new(),
            output_dirs: Default::default(),
            other_format: (false, false),
            documents: crate::documents::Documents::default(),
            identity: None,
            primary: TextEdit::new("").secure(),
            confirmation: TextEdit::new("").secure(),
            recipients: TextEdit::new(""),
            include_sender: true,
            sender_status: SenderStatus::Missing,
            sender_change: None,
            sender_settings: SenderSettings::for_user(),
            queue_notice: None,
            phase: Phase::Idle,
            over: false,
            dialog: false,
            appearance: crate::appearance::Appearance::default(),
            next_id: 0,
            keybook: crate::keybook::KeybookPage::default(),
            keys: crate::keys::Keys::default(),
            page: Page::Queue,
            list_tops: BTreeMap::new(),
            filter_help: BTreeSet::new(),
            close_requested: Arc::default(),
            close_prompt: false,
        }
    }
}

impl State {
    /// Whether the selected operation publishes only ciphertext.
    pub(crate) fn saves_ciphertext(&self) -> bool {
        self.mode == Mode::Encrypt || self.document_action == DocumentAction::ExportAge
    }

    /// Central capability and queue-size gate for the primary action.
    pub(crate) fn can_start(&self) -> bool {
        self.editable()
            && adapter::VERIFIED_OUTPUT_AVAILABLE
            && self.pending() > 0
            && match self.document_action {
                DocumentAction::Inspect => false,
                DocumentAction::ExportAge => self.pending() == 1,
                _ if self.mode == Mode::Encrypt => true,
                _ if self.archive => adapter::ARCHIVE_OUTPUT_AVAILABLE,
                _ => adapter::PRIVATE_OUTPUT_AVAILABLE,
            }
    }

    /// Select an explicit framing or document action without opening the worker.
    pub(crate) fn select_document_action(&mut self, action: DocumentAction) {
        if !self.editable() || self.document_action == action {
            return;
        }
        let allowed = match action {
            DocumentAction::Standard => true,
            DocumentAction::Seal => {
                self.mode == Mode::Encrypt && adapter::VERIFIED_OUTPUT_AVAILABLE
            }
            DocumentAction::Inspect => self.mode == Mode::Decrypt,
            DocumentAction::Recover => {
                self.mode == Mode::Decrypt && adapter::PRIVATE_OUTPUT_AVAILABLE
            }
            DocumentAction::ExportAge => {
                self.mode == Mode::Decrypt && adapter::VERIFIED_OUTPUT_AVAILABLE
            }
        };
        if allowed {
            self.document_action = action;
            self.archive = false;
            self.zip_export = false;
            let preview = self.document_preview.take();
            self.reset_operation();
            if matches!(
                action,
                DocumentAction::Inspect | DocumentAction::Recover | DocumentAction::ExportAge
            ) {
                self.document_preview = preview;
            }
        }
    }

    /// Read only the bounded public header from the selected regular file.
    pub(crate) fn inspect_queued_document(&mut self, id: u64) {
        if !self.editable()
            || !matches!(
                self.document_action,
                DocumentAction::Inspect | DocumentAction::Recover | DocumentAction::ExportAge
            )
        {
            return;
        }
        let Some(entry) = self.queue.iter().find(|entry| entry.id == id) else {
            return;
        };
        let result = entry.document_source.clone().map_or_else(|| DocumentSource::pin(&entry.source), Ok)
            .and_then(|source| source.open())
            .map_err(|_| "The selected document changed or could not be opened.")
            .and_then(|file| vaelcrypt_core::inspect_document_header(file)
                .map_err(|_| "No supported .vcrypt header could be read. No document bytes were recovered."));
        self.document_preview = Some((id, result));
    }

    /// Invalidate the pending proposal before Rune applies an edit.
    pub(crate) fn edit_export_recipients(&mut self) -> &mut TextEdit {
        self.export_review = None;
        &mut self.export_recipients
    }

    /// Discard unconsumed review state and fresh recipient input.
    pub(crate) fn clear_export_review(&mut self) {
        self.export_review = None;
        self.export_recipients.clear();
    }

    fn document_destination(&self, source: &Path, folder: Option<&Path>) -> PathBuf {
        let filename = source.file_name().unwrap_or_else(|| OsStr::new("document"));
        let mut name = filename.to_owned();
        match self.document_action {
            DocumentAction::Seal => name.push(".vcrypt"),
            DocumentAction::ExportAge => name.push(".age"),
            DocumentAction::Recover => {
                if source.extension() == Some(OsStr::new("vcrypt"))
                    && let Some(stem) = source
                        .file_stem()
                        .filter(|stem| *stem != "." && *stem != "..")
                {
                    name = stem.to_owned();
                } else {
                    name.push(".recovered");
                }
            }
            _ => unreachable!("a document output action is selected"),
        }
        if self.saves_ciphertext() && folder.is_none() {
            // UI placeholder only: dispatch refuses a missing library. Never
            // imply that a missing default sends ciphertext beside the input.
            return PathBuf::from(name);
        }
        folder
            .or_else(|| source.parent())
            .unwrap_or_else(|| Path::new("."))
            .join(name)
    }

    fn export_keys(&self) -> Result<Vec<Recipient>, &'static str> {
        let keys = self.export_recipients.text.lines().map(str::trim)
            .filter(|line| !line.is_empty()).take(129)
            .map(str::parse::<Recipient>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "Enter an age X25519, SSH Ed25519 or SSH RSA ≥ 2048-bit output public key on each line.")?;
        if !(1..=128).contains(&keys.len()) {
            return Err("Enter 1–128 fresh output public keys for this document.");
        }
        let mut unique = BTreeSet::new();
        Ok(keys
            .into_iter()
            .filter(|key| unique.insert(key.as_str().to_owned()))
            .collect())
    }

    fn export_entry(&self) -> Option<&Entry> {
        (self.document_action == DocumentAction::ExportAge && self.pending() == 1)
            .then(|| self.queue.iter().find(|entry| entry.saved_to.is_none()))
            .flatten()
    }

    fn review_export(&mut self) {
        if !self.can_start() {
            return;
        }
        self.export_review = None;
        let Some(entry) = self.export_entry() else {
            return;
        };
        let keys = match self.export_keys() {
            Ok(keys) => keys,
            Err(message) => {
                self.phase = Phase::Error(message);
                return;
            }
        };
        let path = entry.source.clone();
        let id = entry.id;
        let destination = self.destination(entry);
        let source = entry
            .document_source
            .clone()
            .map_or_else(|| DocumentSource::pin(&path), Ok)
            .and_then(DocumentSource::retain_for_export);
        let Ok(source) = source else {
            self.phase = Phase::Error(adapter::Failure::DocumentSource.message());
            return;
        };
        if source.requested_path() != path {
            self.phase = Phase::Error(adapter::Failure::DocumentSource.message());
            return;
        }
        let output = self
            .explicit_entry(entry)
            .or(self.explicit_folder())
            .cloned()
            .unwrap_or_else(|| OutputSelection::record(destination.clone(), false));
        if !output.is_pinned() {
            self.phase = Phase::Error(OUTPUT_PARENT_REQUIRED);
            return;
        }
        let Some(review_id) = self.next_export_review.checked_add(1) else {
            self.phase = Phase::Error("Can’t start another review. Restart Rune.");
            return;
        };
        self.next_export_review = review_id;
        self.export_review = Some(ExportReview {
            id: review_id,
            entry: id,
            path,
            destination,
            keys,
            source,
            output,
        });
        self.phase = Phase::Idle;
    }

    /// Consume one fresh approval; an obsolete callback cannot consume another review.
    pub(crate) fn confirm_export(&mut self, id: u64) {
        if !self.can_start()
            || self
                .export_review
                .as_ref()
                .is_none_or(|review| review.id != id)
        {
            return;
        }
        let review = self.export_review.take().expect("checked review");
        let same_keys = self.export_keys().is_ok_and(|keys| {
            keys.iter()
                .map(Recipient::as_str)
                .eq(review.keys.iter().map(Recipient::as_str))
        });
        self.clear_export_review();
        if !same_keys
            || !self.export_entry().is_some_and(|entry| {
                entry.id == review.entry
                    && entry.source == review.path
                    && self.destination(entry) == review.destination
            })
        {
            self.phase = Phase::Error("The export changed. Enter fresh keys and review it again.");
            return;
        }
        self.dispatch(Some(review));
    }

    /// Switch areas without changing queue membership, outputs or approval.
    pub(crate) fn navigate(&mut self, page: Page, tx: &mut Tx) {
        use crate::keybook::Tab;
        if !self.editable() {
            return;
        }
        if page != self.page {
            self.clear_export_review();
        }
        if self.page == Page::Groups {
            self.suspend_group_picker();
        }
        self.close_keybook();
        self.keys.open = false;
        self.over = false;
        self.page = page;
        tx.scroll_to_instant("vaelcrypt", 0.0, 0.0);
        tx.focus(page.control(), tx.focus_visible());
        if matches!(page, Page::Groups | Page::Keys) {
            self.keybook.open = true;
            self.keybook.tab = if page == Page::Groups {
                Tab::Groups
            } else {
                Tab::Saved
            };
            if page == Page::Groups && self.restore_group_picker() && !tx.focus_visible() {
                tx.focus_when_shown("book-search", true);
            }
            self.ensure_catalog();
        }
        if page == Page::Documents {
            self.open_documents(tx);
        }
    }

    pub(crate) fn working(&self) -> bool {
        self.keys.busy || self.keybook.busy || matches!(self.phase, Phase::Working { .. })
    }

    pub(crate) fn editable(&self) -> bool {
        !self.working() && !self.dialog
    }

    /// Defer close during work and present the choice to wait or force quit.
    pub(crate) fn request_close(&mut self, tx: &mut Tx) -> CloseResponse {
        if self.working() {
            self.show_exit_options(tx);
            CloseResponse::Defer
        } else {
            CloseResponse::Close
        }
    }

    /// Stop scheduling files, and present exit options without waiting on the worker.
    pub(crate) fn show_exit_options(&mut self, _: &mut Tx) {
        if self.working() {
            self.close_requested.store(true, Ordering::Relaxed);
            self.close_prompt = true;
        }
    }

    /// Abandon the worker only after explicit confirmation. This does not join
    /// workers or run their destructors; the OS reclaims their open handles.
    pub(crate) fn force_quit(&mut self, _: &mut Tx) {
        if self.close_prompt && self.closing() && self.working() {
            std::process::exit(1);
        }
    }

    pub(crate) fn closing(&self) -> bool {
        self.close_requested.load(Ordering::Relaxed)
    }

    /// Settle a deferred close once work ends, leaving warnings visible for review.
    pub(crate) fn finish_closing(&mut self, tx: &mut Tx) {
        let requested = self.close_requested.swap(false, Ordering::Relaxed);
        self.close_prompt = false;
        if !requested {
            return;
        }
        if self.cleanup_parents.is_empty() && !self.has_durability_warning() {
            tx.close_window();
        } else {
            tx.scroll_to_y("vaelcrypt", 0.0);
        }
    }

    /// Whether any saved tree has unconfirmed durability.
    pub(crate) fn has_durability_warning(&self) -> bool {
        self.queue.iter().any(|entry| {
            matches!(
                entry.result,
                Some(Ok(adapter::Completion::DurabilityUnconfirmed))
            )
        })
    }

    pub(crate) fn pending(&self) -> usize {
        self.queue
            .iter()
            .filter(|entry| entry.saved_to.is_none())
            .count()
    }

    pub(crate) fn set_mode(&mut self, mode: Mode) {
        if self.editable() && self.mode != mode {
            self.mode = mode;
            self.document_action = DocumentAction::Standard;
            (self.archive, self.zip_export) =
                std::mem::replace(&mut self.other_format, (self.archive, self.zip_export));
            if self.zip_export {
                self.credential = Credential::Identity;
            }
            self.reset_operation();
        }
    }

    /// Switch formats without starting work or silently dropping queue entries.
    pub(crate) fn toggle_archive(&mut self, _: &mut Tx) {
        if self.editable() {
            self.document_action = DocumentAction::Standard;
            self.archive = !self.archive;
            self.zip_export = false;
            self.reset_operation();
        }
    }

    /// Opt into recipient-only ZIP creation, never ZIP extraction.
    pub(crate) fn toggle_zip_export(&mut self, _: &mut Tx) {
        if adapter::ARCHIVE_OUTPUT_AVAILABLE && self.editable() && self.mode == Mode::Encrypt {
            self.document_action = DocumentAction::Standard;
            self.zip_export = !self.zip_export;
            self.archive = false;
            if self.zip_export {
                self.credential = Credential::Identity;
            }
            self.reset_operation();
        }
    }

    pub(crate) fn packing(&self) -> bool {
        self.zip_export || (self.archive && self.mode == Mode::Encrypt)
    }

    pub(crate) fn accepts_folders(&self) -> bool {
        self.archive && self.mode == Mode::Encrypt && adapter::VERIFIED_OUTPUT_AVAILABLE
    }

    fn reset_operation(&mut self) {
        self.queue_notice = None;
        self.document_preview = None;
        for entry in &mut self.queue {
            entry.result = None;
            entry.saved_to = None;
        }
        self.reset_credential();
    }

    pub(crate) fn set_credential(&mut self, credential: Credential) {
        if self.editable() && !self.zip_export && self.credential != credential {
            self.credential = credential;
            self.reset_credential();
        }
    }

    fn reset_credential(&mut self) {
        self.clear_export_review();
        self.primary.clear();
        self.confirmation.clear();
        self.keybook.selected.clear();
        self.keybook.selection_review = None;
        self.keybook.for_queue = None;
        self.recipients.clear();
        self.identity = None;
        self.include_sender = true;
        self.sender_change = None;
        if self.accepts_cached_recipients() {
            self.sender_status = self.read_sender();
        }
        self.phase = Phase::Idle;
    }

    /// Toggle automatic sender access for recipient batches in the current form.
    pub(crate) fn toggle_sender(&mut self, _: &mut Tx) {
        if self.editable() && self.accepts_cached_recipients() {
            self.include_sender = !self.include_sender;
            if self.include_sender {
                self.observe_sender();
            }
            if matches!(self.phase, Phase::Error(_)) {
                self.phase = Phase::Idle;
            }
        }
    }

    pub(crate) fn refresh_sender(&mut self) {
        self.keys.sender_status = self.read_sender();
    }

    fn observe_sender(&mut self) {
        let actual = self.read_sender();
        if self.sender_change.is_some() || !self.sender_status.same_as(&actual) {
            self.sender_change = Some(actual);
        }
    }

    /// Approve only the sender setting displayed in the pending review.
    pub(crate) fn approve_sender_change(&mut self, _: &mut Tx) {
        if !self.editable() || !self.accepts_cached_recipients() || !self.include_sender {
            return;
        }
        let actual = self.read_sender();
        if self
            .sender_change
            .as_ref()
            .is_some_and(|shown| shown.usable() && shown.same_as(&actual))
        {
            self.sender_status = actual;
            self.sender_change = None;
            self.phase = Phase::Idle;
        } else if self.sender_change.is_some() {
            self.sender_change = Some(actual);
        }
    }

    fn read_sender(&self) -> SenderStatus {
        match self
            .sender_settings
            .as_ref()
            .map_err(|_| Error::SenderSettingsRead)
            .and_then(SenderSettings::load)
        {
            Ok(Some(key)) => SenderStatus::Configured(Box::new(key)),
            Ok(None) => SenderStatus::Missing,
            Err(Error::SenderSettingsInvalid) => SenderStatus::Invalid,
            Err(_) => SenderStatus::Unreadable,
        }
    }

    pub(crate) fn drop_sources(&mut self, paths: &[PathBuf], _: &mut Tx) {
        self.over = false;
        if self.editable() && self.page == Page::Queue && !self.keybook.open && !self.keys.open {
            self.add_sources(paths);
        }
    }

    /// Add only new paths. No queue editing action calls the worker.
    pub(crate) fn add_sources(&mut self, paths: &[PathBuf]) {
        self.clear_export_review();
        let mut added = 0;
        let mut duplicate = 0;
        let mut invalid = 0;
        for source in paths {
            if self.queue.iter().any(|entry| entry.source == *source) {
                duplicate += 1;
                continue;
            }
            let suitable = if self.accepts_folders() {
                source
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file() || m.is_dir())
            } else if self.zip_export {
                source.symlink_metadata().is_ok_and(|m| m.is_file())
            } else {
                source.metadata().is_ok_and(|m| m.is_file())
            };
            if !suitable {
                invalid += 1;
                continue;
            }
            added += 1;
            let id = self.next_id;
            self.next_id += 1;
            self.queue.push(Entry {
                id,
                source: source.clone(),
                result: None,
                destination_overrides: Default::default(),
                saved_to: None,
                document_source: None,
            });
        }
        self.queue_notice = Some(if self.accepts_folders() {
            format!(
                "{added} added, {duplicate} duplicate, {invalid} unreadable or not a regular file or folder."
            )
        } else {
            format!(
                "{added} added, {duplicate} duplicate, {invalid} unreadable or not a regular file."
            )
        });
        self.summarize_queue();
    }

    pub(crate) fn remove(&mut self, id: u64) {
        if self.editable() {
            self.clear_export_review();
            if self
                .document_preview
                .as_ref()
                .is_some_and(|(entry, _)| *entry == id)
            {
                self.document_preview = None;
            }
            self.queue.retain(|entry| entry.id != id);
            self.queue_notice = None;
            self.summarize_queue();
        }
    }

    pub(crate) fn clear_queue(&mut self, _: &mut Tx) {
        if self.editable() {
            self.queue.clear();
            self.document_preview = None;
            self.queue_notice = None;
            self.archive_outputs = Default::default();
            self.reset_credential();
        }
    }

    pub(crate) fn pick_sources(&mut self, tx: &mut Tx) {
        if !self.editable() {
            return;
        }
        self.dialog = true;
        tx.open_files(dialog("Add source files"), |s: &mut Self, result, _| {
            s.dialog = false;
            match result {
                Ok(Some(paths)) => s.add_sources(&paths),
                Ok(None) => {}
                Err(_) => {
                    s.phase = Phase::Error("File chooser unavailable. Try dropping source files.")
                }
            }
        });
    }

    pub(crate) fn pick_source_folder(&mut self, tx: &mut Tx) {
        if !self.editable() || !self.accepts_folders() {
            return;
        }
        self.dialog = true;
        tx.open_folder(
            dialog("Add a folder to the archive queue"),
            |s: &mut Self, result, _| {
                s.dialog = false;
                match result {
                    Ok(Some(path)) => s.add_sources(&[path]),
                    Ok(None) => {}
                    Err(_) => {
                        s.phase = Phase::Error("Folder chooser unavailable. Try dropping a folder.")
                    }
                }
            },
        );
    }

    pub(crate) fn pick_identity(&mut self, tx: &mut Tx) {
        if !self.editable() {
            return;
        }
        self.clear_export_review();
        self.dialog = true;
        tx.open_file(
            dialog("Choose age or OpenSSH identity file"),
            |s: &mut Self, result, _| {
                s.dialog = false;
                match result {
                    Ok(Some(path)) => {
                        s.identity = Some(path);
                        s.primary.clear();
                        s.phase = Phase::Idle;
                    }
                    Ok(None) => {}
                    Err(_) => s.phase = Phase::Error("The identity file chooser is unavailable."),
                }
            },
        );
    }

    pub(crate) fn pick_output_dir(&mut self, tx: &mut Tx) {
        if !self.editable() || self.document_action == DocumentAction::Inspect {
            return;
        }
        self.clear_export_review();
        self.dialog = true;
        tx.open_folder(dialog("Choose output folder"), |s: &mut Self, result, _| {
            s.dialog = false;
            match result {
                Ok(Some(path)) => {
                    let selection = crate::documents::OutputSelection::record(path, true);
                    s.note_output_selection(&selection);
                    s.output_dirs[s.mode_slot()] = Some(selection);
                }
                Ok(None) => {}
                Err(_) => s.phase = Phase::Error("The output folder chooser is unavailable."),
            }
        });
    }

    pub(crate) fn reset_output_dir(&mut self, _: &mut Tx) {
        if self.editable() {
            self.clear_export_review();
            self.output_dirs[self.mode_slot()] = None;
            if self.packing() {
                self.archive_outputs[usize::from(self.zip_export)] = None;
            }
            self.phase = Phase::Idle;
        }
    }

    fn mode_slot(&self) -> usize {
        if self.document_action == DocumentAction::ExportAge {
            2
        } else {
            usize::from(self.mode == Mode::Decrypt)
        }
    }

    fn entry_slot(&self) -> usize {
        if self.document_action == DocumentAction::Seal {
            3
        } else if self.document_action == DocumentAction::Recover {
            4
        } else if self.document_action == DocumentAction::ExportAge {
            5
        } else if self.mode == Mode::Decrypt && self.archive {
            2
        } else {
            self.mode_slot()
        }
    }

    /// The chosen general folder for the current direction, if any.
    pub(crate) fn explicit_folder(&self) -> Option<&crate::documents::OutputSelection> {
        self.output_dirs[self.mode_slot()].as_ref()
    }

    /// An exact TAR/ZIP output is remembered separately for each format.
    pub(crate) fn explicit_archive(&self) -> Option<&crate::documents::OutputSelection> {
        self.archive_outputs[usize::from(self.zip_export)].as_ref()
    }

    /// Exact entry outputs are isolated by file encryption, decryption, or extraction.
    pub(crate) fn explicit_entry<'a>(
        &self,
        entry: &'a Entry,
    ) -> Option<&'a crate::documents::OutputSelection> {
        (!self.packing())
            .then(|| entry.destination_overrides[self.entry_slot()].as_ref())
            .flatten()
    }

    pub(crate) fn destination(&self, entry: &Entry) -> PathBuf {
        entry
            .saved_to
            .as_ref()
            .or_else(|| self.explicit_entry(entry).map(|selection| &selection.path))
            .cloned()
            .unwrap_or_else(|| {
                if self.packing() {
                    self.archive_destination()
                } else {
                    let folder = self.output_folder();
                    match self.document_action {
                        DocumentAction::Seal
                        | DocumentAction::Recover
                        | DocumentAction::ExportAge => {
                            self.document_destination(&entry.source, folder)
                        }
                        _ => output_path(&entry.source, folder, self.mode, self.archive),
                    }
                }
            })
    }

    /// Resolve the effective general output folder; file-level overrides win.
    pub(crate) fn output_folder(&self) -> Option<&Path> {
        self.explicit_folder()
            .map(|selection| selection.path.as_path())
            .or_else(|| {
                if self.saves_ciphertext() {
                    self.documents.root.as_deref()
                } else {
                    None
                }
            })
    }

    /// Pending ciphertext jobs needing an output selection use the active library.
    pub(crate) fn defaults_to_library(&self) -> bool {
        self.saves_ciphertext()
            && self.explicit_folder().is_none()
            && if self.packing() {
                self.explicit_archive().is_none()
            } else {
                self.queue.is_empty()
                    || self
                        .queue
                        .iter()
                        .any(|e| e.saved_to.is_none() && self.explicit_entry(e).is_none())
            }
    }

    pub(crate) fn archive_destination(&self) -> PathBuf {
        self.explicit_archive()
            .map(|selection| selection.path.clone())
            .unwrap_or_else(|| {
                self.output_folder()
                    .or_else(|| {
                        self.queue
                            .iter()
                            .find(|entry| entry.saved_to.is_none())
                            .and_then(|entry| entry.source.parent())
                    })
                    .unwrap_or_else(|| Path::new("."))
                    .join(if self.zip_export {
                        "zip-delivery"
                    } else {
                        "archive.tar.zst.age"
                    })
            })
    }

    /// Choose one exact output for the pending archive group.
    pub(crate) fn pick_archive_output(&mut self, tx: &mut Tx) {
        if !self.editable() || !self.packing() {
            return;
        }
        let proposed = self.archive_destination();
        self.dialog = true;
        tx.save_file(
            FileDialogOptions {
                file_name: picker_name(&proposed),
                directory: proposed
                    .parent()
                    .filter(|p| p.is_absolute())
                    .map(Path::to_path_buf),
                ..dialog(if self.zip_export {
                    "Name a new ZIP bundle directory"
                } else {
                    "Choose a new archive filename"
                })
            },
            |s: &mut Self, result, _| {
                s.dialog = false;
                match result {
                    Ok(Some(path)) => {
                        let selection = crate::documents::OutputSelection::record(path, false);
                        s.note_output_selection(&selection);
                        s.archive_outputs[usize::from(s.zip_export)] = Some(selection);
                    }
                    Ok(None) => {}
                    Err(_) => s.phase = Phase::Error("The archive save dialog is unavailable."),
                }
            },
        );
    }

    /// Choose an exact no-overwrite output path for one pending entry.
    pub(crate) fn pick_entry_output(&mut self, id: u64, tx: &mut Tx) {
        if !self.editable() || self.packing() || self.document_action == DocumentAction::Inspect {
            return;
        }
        let Some(entry) = self
            .queue
            .iter()
            .find(|e| e.id == id && e.saved_to.is_none())
        else {
            return;
        };
        let proposed = self.destination(entry);
        let name = picker_name(&proposed);
        self.clear_export_review();
        self.dialog = true;
        tx.save_file(FileDialogOptions {
            file_name: name,
            directory: proposed.parent().filter(|p| p.is_absolute()).map(Path::to_path_buf),
            ..dialog(if self.archive {
                "Name a new extraction directory"
            } else {
                "Choose a new output filename"
            })
        }, move |s: &mut Self, result, _| {
            s.dialog = false;
            match result {
                Ok(Some(path)) => {
                    let selection = crate::documents::OutputSelection::record(path, false);
                    s.note_output_selection(&selection);
                    let slot = s.entry_slot();
                    if let Some(entry) = s.queue.iter_mut().find(|e| e.id == id) {
                        entry.destination_overrides[slot] = Some(selection);
                    }
                }
                Ok(None) => {}
                Err(_) => s.phase = Phase::Error("The save dialog is unavailable. Choose a different output folder or remove the conflicting entry."),
            }
        });
    }

    fn note_output_selection(&mut self, selection: &crate::documents::OutputSelection) {
        self.phase = if selection.is_pinned() {
            Phase::Idle
        } else {
            Phase::Error(OUTPUT_PARENT_REQUIRED)
        };
    }

    pub(crate) fn start(&mut self, _: &mut Tx) {
        if self.document_action == DocumentAction::ExportAge {
            self.review_export();
        } else {
            self.dispatch(None);
        }
    }

    fn dispatch(&mut self, export: Option<ExportReview>) {
        if !self.can_start()
            || (self.document_action == DocumentAction::ExportAge) != export.is_some()
        {
            return;
        }
        if self.packing()
            && self
                .queue
                .iter()
                .any(|entry| entry.saved_to.is_none() && entry.document_source.is_some())
        {
            self.phase = Phase::Error(
                "Packing cannot use checked Documents handoffs. Remove those entries or select a single-file operation. No files were processed.",
            );
            return;
        }
        let has_unpinned_output = if self.packing() {
            self.explicit_archive()
                .or(self.explicit_folder())
                .is_some_and(|out| !out.is_pinned())
        } else {
            self.queue
                .iter()
                .filter(|entry| entry.saved_to.is_none())
                .any(|entry| {
                    self.explicit_entry(entry)
                        .or(self.explicit_folder())
                        .is_some_and(|out| !out.is_pinned())
                })
        };
        if has_unpinned_output {
            self.phase = Phase::Error(OUTPUT_PARENT_REQUIRED);
            return;
        }
        if self.documents.native_root.is_none() {
            self.phase = Phase::Error(
                "No native Documents path is available to verify the library boundary. No files were processed.",
            );
            return;
        }
        if self.defaults_to_library() && self.documents.root.is_none() {
            self.phase = Phase::Error(
                "Choose an active Documents location or an explicit output. No files were processed.",
            );
            return;
        }
        if self.defaults_to_library()
            && self.documents.root != self.documents.native_root
            && (self.documents.inventory.is_none() || self.documents.problem.is_some())
        {
            self.phase = Phase::Error(
                "Refresh or reselect the Documents location, or choose an explicit output. No files were processed.",
            );
            return;
        }
        if !self.saves_ciphertext()
            && self.queue.iter().any(|entry| {
                if entry.saved_to.is_some() {
                    return false;
                }
                let destination = self.destination(entry);
                entry
                    .document_source
                    .as_ref()
                    .is_some_and(|source| source.lexically_contains(&destination))
                    || self.targets_documents(&destination)
            })
        {
            self.phase = Phase::Error(
                "Choose an existing output folder outside Documents for plaintext. No files were processed.",
            );
            return;
        }
        if !adapter::VERIFIED_OUTPUT_AVAILABLE {
            self.phase = Phase::Error(
                "Verified desktop output is unavailable on this platform; no files were processed.",
            );
            return;
        }
        let Some(operation) = self.prepare_operation() else {
            return;
        };
        let Some(handle) = self.handle.clone() else {
            return;
        };
        let review = crate::documents::LibraryReview::for_documents(&self.documents);
        let implicit = self
            .defaults_to_library()
            .then(|| self.documents.root.clone())
            .flatten();
        self.primary.clear();
        self.confirmation.clear();
        self.over = false;
        let packing = self.packing();
        let zip_export = self.zip_export;
        let format = match self.document_action {
            DocumentAction::Seal => FileFormat::Seal(self.document_mime.text.to_string()),
            DocumentAction::Recover => FileFormat::Recover,
            DocumentAction::ExportAge => {
                FileFormat::ExportAge(export.as_ref().expect("reviewed export").keys.clone())
            }
            _ if self.archive && !packing => FileFormat::Archive,
            _ => FileFormat::Standard,
        };
        let pending = self
            .queue
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.saved_to.is_none());
        let jobs: Vec<_> = if packing {
            let (indices, sources) = pending.map(|(i, e)| (i, e.source.clone())).unzip();
            vec![(
                indices,
                sources,
                self.archive_destination(),
                None,
                self.explicit_archive().or(self.explicit_folder()).cloned(),
            )]
        } else {
            pending
                .map(|(i, e)| {
                    (
                        vec![i],
                        vec![e.source.clone()],
                        self.destination(e),
                        export
                            .as_ref()
                            .map(|review| review.source.clone())
                            .or_else(|| e.document_source.clone()),
                        export
                            .as_ref()
                            .map(|review| review.output.clone())
                            .or_else(|| self.explicit_entry(e).or(self.explicit_folder()).cloned()),
                    )
                })
                .collect()
        };
        let total = jobs.len();
        let close_requested = self.close_requested.clone();
        self.phase = Phase::Working {
            index: jobs[0].0[0],
            position: 1,
            total,
            progress: Progress::Preparing,
        };
        if std::thread::Builder::new()
            .name("age-files".into())
            .spawn(move || {
                let fence = review.inspect().map_err(|_| "The Documents boundary could not be verified. Refresh, reselect, or repair the library location even if you chose an explicit output. No files were processed.")
                    .and_then(|fence| {
                        if let Some(problem) = implicit.as_ref().and_then(|root| fence.default_problem(root)) {
                            Err(problem)
                        } else { Ok(fence) }
                    });
                let fence = match fence {
                    Ok(fence) => fence,
                    Err(message) => {
                        handle.update(move |s, tx| {
                            s.phase = Phase::Error(message);
                            s.finish_closing(tx);
                        });
                        return;
                    }
                };
                let mut saved = 0;
                let mut failed = 0;
                for (offset, (indices, mut sources, destination, document, selection)) in
                    jobs.into_iter().enumerate()
                {
                    if close_requested.load(Ordering::Relaxed) {
                        break;
                    }
                    let position = offset + 1;
                    let index = indices[0];
                    let mut last = None;
                    let notify = |progress| {
                        let now = Instant::now();
                        if (matches!(progress, Progress::Streaming { read, total } if read < total)
                            || matches!(progress, Progress::DocumentBytes(_)))
                            && last.is_some_and(|then| {
                                now.duration_since(then) < Duration::from_millis(80)
                            })
                        {
                            return;
                        }
                        last = Some(now);
                        handle.update(move |s, _| {
                            s.phase = Phase::Working {
                                index,
                                position,
                                total,
                                progress,
                            }
                        });
                    };
                    let policy = adapter::OutputPolicy {
                        fence: &fence,
                        selection: selection.as_ref(),
                    };
                    let result = if packing {
                        adapter::pack_checked(
                            &sources,
                            &destination,
                            operation.clone(),
                            policy,
                            zip_export,
                            notify,
                        )
                    } else {
                        let job = Job {
                            source: sources.pop().expect("single-source job"),
                            destination: destination.clone(),
                            operation: operation.clone(),
                        };
                        adapter::run_checked_format(
                            job,
                            document.as_ref(),
                            policy,
                            format.clone(),
                            notify,
                        )
                    };
                    let published = result.is_ok();
                    saved += usize::from(published);
                    failed += usize::from(!published);
                    handle.update(move |s, _| s.record_result(indices, destination, result));
                }
                handle.update(move |s, tx| s.finish_batch(saved, failed, tx));
            })
            .is_err()
        {
            self.phase = Phase::Error("Couldn’t start the file worker.");
        }
    }

    fn targets_documents(&self, path: &Path) -> bool {
        let docs = &self.documents;
        docs.root
            .as_ref()
            .is_some_and(|root| path.starts_with(root))
            || docs.native_root != docs.root
                && docs
                    .native_root
                    .as_ref()
                    .is_some_and(|root| path.starts_with(root))
    }

    /// Settle the batch after all results (including any cleanup failures) have been recorded.
    pub(crate) fn finish_batch(&mut self, saved: usize, failed: usize, tx: &mut Tx) {
        self.phase = Phase::Done { saved, failed };
        self.finish_closing(tx);
    }

    /// Record committed outputs so they cannot be resubmitted by a normal queue
    /// retry, and keep tree cleanup locations independent of queue edits.
    pub(crate) fn record_result(
        &mut self,
        indices: Vec<usize>,
        destination: PathBuf,
        result: Result<adapter::Completion, adapter::Failure>,
    ) {
        if matches!(result, Err(adapter::Failure::ArchiveCleanup(_))) {
            let parent = destination
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if !self.cleanup_parents.iter().any(|path| path == parent) {
                self.cleanup_parents.push(parent.to_owned());
            }
        }
        for index in indices {
            let entry = &mut self.queue[index];
            if result.is_ok() {
                entry.saved_to = Some(destination.clone());
            }
            entry.result = Some(result);
        }
    }

    /// Dismiss only the explicitly checked location.
    pub(crate) fn acknowledge_cleanup(&mut self, parent: &Path) {
        if self.editable() {
            self.cleanup_parents.retain(|path| path != parent);
        }
    }

    fn prepare_operation(&mut self) -> Option<Operation> {
        let op = match (self.mode, self.credential) {
            (_, Credential::Passphrase) if self.primary.text.is_empty() => {
                self.phase = Phase::Error("Enter a passphrase.");
                return None;
            }
            (Mode::Encrypt, Credential::Passphrase) => {
                if self.primary.text != self.confirmation.text {
                    self.phase = Phase::Error("Passphrases don’t match.");
                    self.confirmation.clear();
                    return None;
                }
                Operation::EncryptPassphrase(self.primary.text.as_str().into())
            }
            (Mode::Decrypt, Credential::Passphrase) => {
                Operation::DecryptPassphrase(self.primary.text.as_str().into())
            }
            (Mode::Encrypt, Credential::Identity) => {
                if self.cached_selection_needs_confirmation() {
                    self.phase = Phase::Error(
                        "Review the cached keys before using them for newly queued files. No files were processed.",
                    );
                    return None;
                }
                let recipients = self
                    .recipients
                    .text
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .take(129)
                    .map(str::parse::<vaelcrypt_core::Recipient>)
                    .collect::<Result<Vec<_>, _>>();
                let Ok(mut recipients) = recipients else {
                    self.phase = Phase::Error(
                        "Enter an age X25519, SSH Ed25519 or SSH RSA ≥ 2048-bit public key on each line.",
                    );
                    return None;
                };
                if recipients.len() > 128 {
                    self.phase = Phase::Error("Enter at most 128 public recipients.");
                    return None;
                }
                if let Some(selection) = &self.keybook.for_queue {
                    recipients.extend(selection.keys.iter().cloned());
                }
                recipients.sort_unstable_by(|left, right| left.as_str().cmp(right.as_str()));
                recipients.dedup_by(|left, right| left.as_str() == right.as_str());
                if !(1..=128).contains(&recipients.len()) {
                    self.phase = Phase::Error(
                        "Choose 1–128 distinct public recipients, including pasted and cached keys.",
                    );
                    return None;
                }
                if self.include_sender {
                    self.observe_sender();
                    if let Some(change) = &self.sender_change {
                        self.phase = Phase::Error(if change.usable() {
                            "Your sender setting changed. Choose whether to use it before encrypting. No files were processed."
                        } else {
                            change.message()
                        });
                        return None;
                    }
                    if !self.sender_status.usable() {
                        self.phase = Phase::Error(self.sender_status.message());
                        return None;
                    }
                    if let SenderStatus::Configured(key) = &self.sender_status
                        && !recipients.iter().any(|item| item.as_str() == key.as_str())
                    {
                        if recipients.len() == 128 {
                            self.phase = Phase::Error(
                                "Including your key would exceed 128 recipients. Remove a recipient or turn off Include my key.",
                            );
                            return None;
                        }
                        recipients.push(key.as_ref().clone());
                    }
                }
                Operation::EncryptRecipients(recipients)
            }
            (Mode::Decrypt, Credential::Identity) => match self.identity.clone() {
                Some(path) => Operation::DecryptIdentity {
                    path,
                    ssh_passphrase: (!self.primary.text.is_empty())
                        .then(|| self.primary.text.as_str().into()),
                },
                None => {
                    self.phase = Phase::Error("Choose an age or OpenSSH private identity file.");
                    return None;
                }
            },
        };
        Some(op)
    }

    fn summarize_queue(&mut self) {
        let saved = if self.packing() {
            self.queue
                .iter()
                .filter_map(|entry| entry.saved_to.as_ref())
                .collect::<std::collections::HashSet<_>>()
                .len()
        } else {
            self.queue
                .iter()
                .filter(|entry| entry.saved_to.is_some())
                .count()
        };
        let mut failed = self
            .queue
            .iter()
            .filter(|entry| entry.saved_to.is_none() && matches!(entry.result, Some(Err(_))))
            .count();
        if self.packing() {
            failed = usize::from(failed > 0);
        }
        self.phase = if saved + failed > 0 {
            Phase::Done { saved, failed }
        } else {
            Phase::Idle
        };
    }
}

fn dialog(title: &str) -> FileDialogOptions {
    FileDialogOptions {
        title: title.into(),
        ..FileDialogOptions::default()
    }
}

fn output_path(source: &Path, folder: Option<&Path>, mode: Mode, archive: bool) -> PathBuf {
    let name = source.file_name().unwrap_or_else(|| OsStr::new("output"));
    let name = match mode {
        Mode::Decrypt if archive => {
            let mut name = name
                .to_str()
                .and_then(|name| name.strip_suffix(".tar.zst.age"))
                .filter(|stem| !stem.is_empty())
                .map_or_else(|| name.to_owned(), Into::into);
            name.push("-extracted");
            name
        }
        Mode::Decrypt
            if source.extension() == Some(OsStr::new("age"))
                && source
                    .file_stem()
                    .is_some_and(|stem| stem != "." && stem != "..") =>
        {
            source.file_stem().expect("checked stem").to_owned()
        }
        mode => {
            let mut name = name.to_owned();
            name.push(if mode == Mode::Encrypt {
                ".age"
            } else {
                ".decrypted"
            });
            name
        }
    };
    folder
        .or_else(|| source.parent())
        .unwrap_or_else(|| Path::new("."))
        .join(name)
}

const OUTPUT_PARENT_REQUIRED: &str = if cfg!(windows) {
    "Couldn’t pin the output parent. Choose a new name under an existing private folder on fixed local NTFS with trusted ACLs and no reparse points."
} else {
    "Couldn’t pin the output parent. Choose a new name under an existing private parent (mode 0700) with no symbolic links."
};

fn picker_name(path: &Path) -> Option<String> {
    let name = path.file_name()?;
    let exact = name.to_str()?;
    (crate::documents::path_text(name) == exact).then(|| exact.to_owned())
}

/// Show just the basename, escaping characters that can spoof filename layout.
pub(crate) fn display_name(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| "Selected location".into(), crate::documents::path_text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime, Shell};

    // Exercise the shared close policy without manufacturing a filesystem rollback failure.
    #[test]
    fn any_unacknowledged_parent_blocks_deferred_close_even_after_other_work() {
        let first = PathBuf::from("first");
        let second = PathBuf::from("second");
        let state = State {
            cleanup_parents: vec![first.clone(), second.clone()],
            ..State::default()
        };
        let mut rt = Runtime::new(state, |_, _| rune::el(), (100.0, 100.0), Env::default());
        rt.update(|s, tx| {
            s.keys.busy = true;
            assert_eq!(s.request_close(tx), CloseResponse::Defer);
            s.acknowledge_cleanup(&first);
            assert_eq!(s.cleanup_parents.len(), 2);
            s.keys.busy = false;
            s.finish_closing(tx);
            assert!(!s.closing());
            assert!(!s.close_prompt);
            s.acknowledge_cleanup(&first);
        });
        assert_eq!(rt.shell_request, None);
        assert_eq!(rt.state.cleanup_parents, std::slice::from_ref(&second));

        rt.update(|s, tx| {
            s.keybook.busy = true;
            assert_eq!(s.request_close(tx), CloseResponse::Defer);
            s.keybook.busy = false;
            s.finish_closing(tx);
        });
        assert_eq!(rt.shell_request, None);
        assert!(!rt.state.closing());
        assert!(!rt.state.close_prompt);

        rt.update(|s, tx| {
            // A fresh, idle close is explicit, not a continuation of the old request.
            assert_eq!(s.request_close(tx), CloseResponse::Close);
            s.acknowledge_cleanup(&second);
            s.finish_closing(tx);
        });
        assert_eq!(rt.shell_request, None);

        rt.update(|s, tx| {
            s.keys.busy = true;
            assert_eq!(s.request_close(tx), CloseResponse::Defer);
            s.keys.busy = false;
            s.finish_closing(tx);
        });
        assert_eq!(rt.shell_request, Some(Shell::Close));
        assert!(!rt.state.closing());
        assert!(!rt.state.close_prompt);
    }
}
