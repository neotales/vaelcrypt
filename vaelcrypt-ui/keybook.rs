//! Local keybook browser, reviewed public-key imports, and frozen queue selections.

use crate::model::{Credential, Mode, Phase, State};
use rune::{TextEdit, Tx};
use std::collections::BTreeSet;
use vaelcrypt_core::{
    Error, FetchedKeys, GroupAddition, GroupInspection, Keybook, Member, PinUpdate, Recipient,
    ResolvedRecipient, fetch_keys,
};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Choice {
    Contact(String),
    Group(String),
}

impl Choice {
    fn member(&self) -> Member {
        match self {
            Self::Contact(name) => Member::Contact(name.clone()),
            Self::Group(name) => Member::Group(name.clone()),
        }
    }

    /// Labels the selection without conflating a contact and group with the same name.
    pub(crate) fn label(&self) -> String {
        match self {
            Self::Contact(name) => format!("Contact · {name}"),
            Self::Group(name) => format!("Group · {name}"),
        }
    }
}

pub(crate) struct ContactEntry {
    pub(crate) name: String,
    pub(crate) fingerprints: Vec<Fingerprint>,
}

pub(crate) struct Fingerprint {
    pub(crate) kind: String,
    pub(crate) digest: String,
}

impl From<&Recipient> for Fingerprint {
    fn from(key: &Recipient) -> Self {
        Self {
            kind: key.kind().to_string(),
            digest: key.fingerprint(),
        }
    }
}

#[derive(Default)]
pub(crate) struct Catalog {
    pub(crate) contacts: Vec<ContactEntry>,
    pub(crate) groups: Vec<String>,
}

impl Catalog {
    fn load() -> vaelcrypt_core::Result<Self> {
        let book = Keybook::for_user()?;
        Ok(Self {
            contacts: book
                .contacts(None)?
                .into_iter()
                .map(|contact| ContactEntry {
                    name: contact.name,
                    fingerprints: contact.keys.iter().map(Fingerprint::from).collect(),
                })
                .collect(),
            groups: book.groups()?,
        })
    }

    fn contains(&self, choice: &Choice) -> bool {
        match choice {
            Choice::Contact(name) => self.contacts.iter().any(|contact| &contact.name == name),
            Choice::Group(name) => self.groups.contains(name),
        }
    }
}

pub(crate) struct LocalReview {
    pub(crate) name: String,
    pub(crate) key: Recipient,
}

pub(crate) struct ForgeReview {
    // The core only applies a proposal on the connection that prepared it.
    book: Keybook,
    pub(crate) update: PinUpdate,
    pub(crate) verified: bool,
}

impl ForgeReview {
    /// Stage a first import or refresh without writing any pins.
    pub(crate) fn prepare(book: Keybook, fetched: FetchedKeys) -> vaelcrypt_core::Result<Self> {
        let source = fetched.source().to_string();
        let exists = book
            .contacts(Some(&source))?
            .iter()
            .any(|contact| contact.name == source);
        let update = if exists {
            book.preview_refresh(fetched)?
        } else {
            book.preview_import(fetched)?
        };
        Ok(Self {
            book,
            update,
            verified: false,
        })
    }

    /// Apply the exact reviewed response, without another network request.
    pub(crate) fn apply(mut self) -> Result<(), &'static str> {
        if !self.verified {
            return Err("Verify the proposed fingerprints before trusting these pins.");
        }
        self.book
            .apply_pins(self.update)
            .map_err(|error| book_error(&error))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Tab {
    #[default]
    Browse,
    Local,
    Import,
    Groups,
}

#[derive(Clone, Copy)]
pub(crate) enum GroupAction {
    Inspect,
    Create,
    ReviewSelected,
}

pub(crate) struct GroupRemoval {
    pub(crate) inspection: GroupInspection,
    pub(crate) index: usize,
}

/// Frozen inputs and the exact keys resolved from that same snapshot.
pub(crate) struct SelectionReview {
    pub(crate) choices: Vec<Choice>,
    pub(crate) keys: Vec<ResolvedRecipient>,
}

pub(crate) struct CachedSelection {
    pub(crate) keys: Vec<Recipient>,
    entries: BTreeSet<u64>,
}

pub(crate) struct KeybookPage {
    pub(crate) open: bool,
    pub(crate) busy: bool,
    pub(crate) tab: Tab,
    pub(crate) catalog: Catalog,
    pub(crate) search: TextEdit,
    pub(crate) source: TextEdit,
    pub(crate) local_name: TextEdit,
    pub(crate) local_key: TextEdit,
    pub(crate) local_review: Option<LocalReview>,
    pub(crate) group_name: TextEdit,
    pub(crate) group_detail: Option<GroupInspection>,
    pub(crate) group_review: Option<GroupAddition>,
    pub(crate) group_removal: Option<GroupRemoval>,
    pub(crate) group_delete: Option<GroupInspection>,
    pub(crate) selected: BTreeSet<Choice>,
    pub(crate) forge_review: Option<ForgeReview>,
    pub(crate) selection_review: Option<SelectionReview>,
    pub(crate) for_queue: Option<CachedSelection>,
    pub(crate) message: &'static str,
}

impl KeybookPage {
    /// Only expose inspected members when they match the current edit target.
    pub(crate) fn inspected_group(&self) -> Option<&GroupInspection> {
        self.group_detail
            .as_ref()
            .filter(|group| group.name() == self.group_name.text.trim_ascii())
    }
}

impl Default for KeybookPage {
    fn default() -> Self {
        Self {
            open: false,
            busy: false,
            tab: Tab::Browse,
            catalog: Catalog::default(),
            search: TextEdit::new(""),
            source: TextEdit::new(""),
            local_name: TextEdit::new(""),
            local_key: TextEdit::new(""),
            local_review: None,
            group_name: TextEdit::new(""),
            group_detail: None,
            group_review: None,
            group_removal: None,
            group_delete: None,
            selected: BTreeSet::new(),
            forge_review: None,
            selection_review: None,
            for_queue: None,
            message: "",
        }
    }
}

impl State {
    pub(crate) fn toggle_keybook(&mut self, _: &mut Tx) {
        if !self.editable() {
            return;
        }
        if self.keybook.open {
            self.close_keybook();
        } else {
            self.keybook.open = true;
            self.keybook.tab = Tab::Browse;
            self.primary.clear();
            self.confirmation.clear();
            self.reload_keybook();
        }
    }

    fn close_keybook(&mut self) {
        self.keybook.open = false;
        self.clear_keybook_reviews();
        self.keybook.source.clear();
        self.keybook.local_name.clear();
        self.keybook.local_key.clear();
        self.keybook.group_name.clear();
        self.keybook.group_detail = None;
        self.keybook.selected.clear();
        self.keybook.search.clear();
    }

    fn clear_keybook_reviews(&mut self) {
        self.keybook.local_review = None;
        self.keybook.forge_review = None;
        self.keybook.selection_review = None;
        self.keybook.group_review = None;
        self.keybook.group_removal = None;
        self.keybook.group_delete = None;
    }

    pub(crate) fn choose_keybook_tab(&mut self, tab: Tab) {
        if self.editable() && self.keybook.open {
            self.clear_keybook_reviews();
            self.keybook.message = "";
            self.keybook.tab = tab;
        }
    }

    pub(crate) fn reload_keybook(&mut self) {
        self.book_task("Reading cached keys and groups…", Catalog::load, |s, result| {
            match result {
                Ok(catalog) => {
                    s.keybook.selected.retain(|choice| catalog.contains(choice));
                    s.keybook.catalog = catalog;
                }
                Err(_) => {
                    s.keybook.catalog = Catalog::default();
                    s.keybook.selected.clear();
                    s.keybook.message = "Couldn’t read the local keybook. Check the data directory and try reloading.";
                }
            }
        });
    }

    pub(crate) fn toggle_choice(&mut self, choice: Choice) {
        if self.editable() && self.keybook.open && self.keybook.tab == Tab::Browse {
            if !self.keybook.selected.remove(&choice) {
                if self.keybook.selected.len() >= 128 {
                    self.keybook.message = "Select at most 128 contacts and groups.";
                    return;
                }
                self.keybook.selected.insert(choice);
            }
            self.keybook.message = "";
        }
    }

    pub(crate) fn accepts_cached_recipients(&self) -> bool {
        self.mode == Mode::Encrypt && self.credential == Credential::Identity
    }

    /// Resolve a single local snapshot so all concrete recipients can be reviewed
    /// before being copied into the queue. No forge access occurs here.
    pub(crate) fn review_selection(&mut self, _: &mut Tx) {
        if self.keybook.tab != Tab::Browse
            || !self.accepts_cached_recipients()
            || self.keybook.selected.is_empty()
        {
            return;
        }
        let choices: Vec<_> = self.keybook.selected.iter().cloned().collect();
        self.book_task(
            "Resolving selected recipients offline…",
            move || {
                let members: Vec<_> = choices.iter().map(Choice::member).collect();
                let keys = Keybook::for_user()?.resolve_with_sources(&members)?;
                Ok(SelectionReview { choices, keys })
            },
            |s, result| match result {
                Ok(review) => s.keybook.selection_review = Some(review),
                Err(error) => s.keybook.message = book_error(&error),
            },
        );
    }

    pub(crate) fn use_selection(&mut self, _: &mut Tx) {
        if self.editable()
            && self.keybook.open
            && self.keybook.tab == Tab::Browse
            && self.accepts_cached_recipients()
            && let Some(review) = self.keybook.selection_review.take()
        {
            self.keybook.for_queue = Some(CachedSelection {
                keys: review.keys.into_iter().map(|key| key.recipient).collect(),
                entries: self.pending_entry_ids().collect(),
            });
            self.keys.open = false;
            self.close_keybook();
            if matches!(self.phase, Phase::Error(_)) {
                self.phase = Phase::Idle;
            }
        }
    }

    pub(crate) fn clear_cached_recipients(&mut self, _: &mut Tx) {
        if self.editable() {
            self.keybook.for_queue = None;
            if matches!(self.phase, Phase::Error(_)) {
                self.phase = Phase::Idle;
            }
        }
    }

    fn pending_entry_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.queue
            .iter()
            .filter(|entry| entry.saved_to.is_none())
            .map(|entry| entry.id)
    }

    /// Retries retain approval; a newly queued file has an ID not covered by it.
    pub(crate) fn cached_selection_needs_confirmation(&self) -> bool {
        self.keybook.for_queue.as_ref().is_some_and(|selection| {
            self.pending_entry_ids()
                .any(|id| !selection.entries.contains(&id))
        })
    }

    /// Extend approval for the exact cached keys still displayed on the queue.
    pub(crate) fn reconfirm_cached_recipients(&mut self, _: &mut Tx) {
        if self.editable()
            && self.accepts_cached_recipients()
            && self.cached_selection_needs_confirmation()
        {
            let entries = self.pending_entry_ids().collect();
            if let Some(selection) = &mut self.keybook.for_queue {
                selection.entries = entries;
                if matches!(self.phase, Phase::Error(_)) {
                    self.phase = Phase::Idle;
                }
            }
        }
    }

    /// Freeze and display a single pasted public key without writing or fetching anything.
    pub(crate) fn review_local_key(&mut self, _: &mut Tx) {
        if !self.editable() || !self.keybook.open || self.keybook.tab != Tab::Local {
            return;
        }
        let name = self.keybook.local_name.text.trim_ascii();
        if Keybook::validate_local_name(name).is_err() {
            self.keybook.message = "Use 1–64 ASCII letters or digits, with dots, hyphens or underscores only inside the name. The name can’t start with age1.";
            return;
        }
        let Ok(key) = self.keybook.local_key.text.trim_ascii().parse() else {
            self.keybook.message =
                "Paste one age X25519, SSH Ed25519 or SSH RSA ≥ 2048-bit public key.";
            return;
        };
        self.keybook.message = "";
        self.keybook.local_review = Some(LocalReview {
            name: name.to_owned(),
            key,
        });
    }

    /// Save only the name and recipient shown in the manual import review.
    pub(crate) fn save_local_key(&mut self, _: &mut Tx) {
        if !self.editable() || !self.keybook.open || self.keybook.tab != Tab::Local {
            return;
        }
        let Some(review) = self.keybook.local_review.take() else {
            return;
        };
        self.book_task(
            "Saving the reviewed public key…",
            move || Keybook::for_user()?.add_local(&review.name, &review.key),
            |s, result| match result {
                Ok(()) => {
                    s.keybook.local_name.clear();
                    s.keybook.local_key.clear();
                    s.keybook.message = "Public key saved. Find it in Browse cache.";
                    if !s.closing() {
                        s.reload_keybook();
                    }
                }
                Err(Error::AlreadyExists) => {
                    s.keybook.message = "That local name already exists. No keys were changed.";
                }
                Err(error) => s.keybook.message = book_error(&error),
            },
        );
    }

    pub(crate) fn fetch_preview(&mut self, _: &mut Tx) {
        if !self.editable()
            || self.keybook.tab != Tab::Import
            || self.keybook.forge_review.is_some()
        {
            return;
        }
        let Ok(source) = self.keybook.source.text.trim_ascii().parse() else {
            self.keybook.message =
                "Enter a supported forge account such as github:alice, not a URL.";
            return;
        };
        self.book_task(
            "Fetching public keys for review…",
            move || {
                let fetched = fetch_keys(source)?;
                ForgeReview::prepare(Keybook::for_user()?, fetched)
            },
            |s, result| match result {
                Ok(review) => s.keybook.forge_review = Some(review),
                Err(error) => s.keybook.message = book_error(&error),
            },
        );
    }

    pub(crate) fn verify_forge_preview(&mut self, _: &mut Tx) {
        if self.editable()
            && let Some(review) = &mut self.keybook.forge_review
        {
            review.verified = !review.verified;
        }
    }

    pub(crate) fn discard_review(&mut self, _: &mut Tx) {
        if self.editable() {
            self.clear_keybook_reviews();
            self.keybook.message = "";
        }
    }

    pub(crate) fn trust_preview(&mut self, _: &mut Tx) {
        if !self.editable()
            || !self.keybook.open
            || self.handle.is_none()
            || !self
                .keybook
                .forge_review
                .as_ref()
                .is_some_and(|review| review.verified && review.update.changed())
        {
            return;
        }
        let review = self.keybook.forge_review.take().expect("verified preview");
        self.book_task(
            "Saving reviewed pins…",
            move || review.apply(),
            |s, result| {
                s.keybook.message = match &result {
                    Ok(()) => {
                        "Reviewed pins saved. Previously confirmed queue keys have not changed."
                    }
                    Err(error) => *error,
                };
                if result.is_ok() && !s.closing() {
                    s.reload_keybook();
                }
            },
        );
    }

    pub(crate) fn group_action(&mut self, action: GroupAction) {
        if !self.editable() || !self.keybook.open || self.keybook.tab != Tab::Groups {
            return;
        }
        let name = self.keybook.group_name.text.trim_ascii();
        let bytes = name.as_bytes();
        if bytes.len() > 64
            || !bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            || !bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            || !bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(byte))
        {
            self.keybook.message =
                "Enter a group name (1–64 ASCII letters, digits, dots, hyphens or underscores).";
            return;
        }
        let name = name.to_owned();
        if matches!(action, GroupAction::ReviewSelected) {
            if !self.keybook.selected.is_empty() {
                let members = self.keybook.selected.iter().map(Choice::member).collect();
                self.book_task(
                    "Checking the target and selected groups…",
                    move || Keybook::for_user()?.review_add_members(&name, members),
                    |s, result| match result {
                        Ok(review) => {
                            s.keybook.group_review = Some(review);
                            s.keybook.message = "";
                        }
                        Err(error) => s.keybook.message = book_error(&error),
                    },
                );
            }
            return;
        }
        let created = matches!(action, GroupAction::Create);
        self.keybook.group_detail = None;
        self.book_task(
            "Working on the local group…",
            move || {
                let mut book = Keybook::for_user()?;
                if created {
                    book.create_group(&name)?;
                }
                book.inspect_group(&name)
            },
            move |s, result| match result {
                Ok(detail) => {
                    s.keybook.message = if created {
                        "Group created. Add checked contacts or other groups from Browse."
                    } else {
                        ""
                    };
                    s.keybook.group_detail = Some(detail);
                    if created && !s.closing() {
                        s.reload_keybook();
                    }
                }
                Err(error) => s.keybook.message = book_error(&error),
            },
        );
    }

    /// Open a listed group for inspection and subsequent membership changes.
    pub(crate) fn inspect_listed_group(&mut self, name: &str) {
        if self.editable() && self.keybook.open && self.keybook.tab == Tab::Groups {
            self.keybook.group_name = TextEdit::new(name);
            self.group_action(GroupAction::Inspect);
        }
    }

    /// Uncheck one reviewed choice, including one hidden by the browse search.
    pub(crate) fn uncheck_group_choice(&mut self, index: usize) {
        if self.editable()
            && self.keybook.open
            && self.keybook.tab == Tab::Groups
            && let Some(review) = &mut self.keybook.group_review
            && let Some(member) = review.uncheck(index)
        {
            let choice = match member {
                Member::Contact(name) => Choice::Contact(name),
                Member::Group(name) => Choice::Group(name),
                Member::Key(_) => return, // Browse does not stage raw keys.
            };
            self.keybook.selected.remove(&choice);
        }
    }

    /// Apply only the reviewed membership proposal, rejecting stale groups.
    pub(crate) fn apply_group_review(&mut self, _: &mut Tx) {
        if !self.editable() || !self.keybook.open || self.keybook.tab != Tab::Groups {
            return;
        }
        let Some(review) = self
            .keybook
            .group_review
            .take()
            .filter(|review| !review.members().is_empty())
        else {
            return;
        };
        self.keybook.group_detail = None;
        self.book_task(
            "Adding reviewed group members…",
            move || Keybook::for_user()?.apply_group_addition(review),
            |s, result| {
                s.keybook.message = match result {
                    Ok(()) => {
                        "Reviewed members added. Previously confirmed queue keys have not changed."
                    }
                    Err(Error::StaleGroup) => {
                        "The target or a checked group changed since review. Nothing was added. Review the checked members again."
                    }
                    Err(error) => book_error(&error),
                };
            },
        );
    }

    /// Stage the exact direct group member shown in the current inspection.
    pub(crate) fn review_group_removal(&mut self, index: usize) {
        if self.editable()
            && self.keybook.open
            && self.keybook.tab == Tab::Groups
            && let Some(inspection) = self.keybook.inspected_group()
            && index < inspection.members().len()
        {
            self.keybook.group_removal = Some(GroupRemoval {
                inspection: inspection.clone(),
                index,
            });
            self.keybook.message = "";
        }
    }

    /// Remove only the staged member. Already confirmed queue keys are unaffected.
    pub(crate) fn apply_group_removal(&mut self, _: &mut Tx) {
        if !self.editable() || !self.keybook.open || self.keybook.tab != Tab::Groups {
            return;
        }
        let Some(removal) = self.keybook.group_removal.take() else {
            return;
        };
        self.book_task(
            "Removing reviewed group member…",
            move || Keybook::for_user()?.remove_inspected_member(&removal.inspection, removal.index),
            |s, result| {
                s.keybook.group_detail = None;
                s.keybook.message = match result {
                    Ok(()) => "Reviewed member removed. Previously confirmed queue keys have not changed. Inspect members to see the updated group.",
                    Err(Error::NotFound) => "This direct membership no longer exists. Inspect members again.",
                    Err(error) => book_error(&error),
                };
            },
        );
    }

    /// Review deletion of the inspected group, not whatever is in the name field.
    pub(crate) fn review_group_delete(&mut self, _: &mut Tx) {
        if self.editable()
            && self.keybook.open
            && self.keybook.tab == Tab::Groups
            && let Some(inspection) = self.keybook.inspected_group()
        {
            self.keybook.group_delete = Some(inspection.clone());
            self.keybook.message = "";
        }
    }

    /// Delete the reviewed group and refresh choices without changing approved queue keys.
    pub(crate) fn apply_group_delete(&mut self, _: &mut Tx) {
        if !self.editable() || !self.keybook.open || self.keybook.tab != Tab::Groups {
            return;
        }
        let Some(inspection) = self.keybook.group_delete.take() else {
            return;
        };
        let choice = Choice::Group(inspection.name().to_owned());
        self.keybook.group_detail = None;
        self.book_task(
            "Deleting the reviewed group…",
            move || Keybook::for_user()?.delete_inspected_group(&inspection),
            move |s, result| match result {
                Ok(()) => {
                    s.keybook.selected.remove(&choice);
                    s.keybook.message = "Group deleted. Saved public keys and confirmed queue keys have not changed.";
                    if !s.closing() {
                        s.reload_keybook();
                    }
                }
                Err(error) => s.keybook.message = book_error(&error),
            },
        );
    }

    fn book_task<T: Send + 'static, E: Send + 'static>(
        &mut self,
        pending: &'static str,
        work: impl FnOnce() -> Result<T, E> + Send + 'static,
        finish: impl FnOnce(&mut Self, Result<T, E>) + Send + 'static,
    ) {
        if !self.editable() || !self.keybook.open {
            return;
        }
        let Some(handle) = self.handle.clone() else {
            return;
        };
        self.keybook.busy = true;
        let previous = std::mem::replace(&mut self.keybook.message, pending);
        if std::thread::Builder::new()
            .name("public-keybook".into())
            .spawn(move || {
                let result = work();
                handle.update(move |s, tx| {
                    s.keybook.busy = false;
                    s.keybook.message = previous;
                    finish(s, result);
                    s.finish_closing(tx);
                });
            })
            .is_err()
        {
            self.keybook.busy = false;
            self.keybook.message = "Couldn’t start the keybook worker. Try again.";
        }
    }
}

fn book_error(error: &Error) -> &'static str {
    match error {
        Error::Name => {
            "Invalid name. Use ASCII letters and digits, with dots, hyphens or underscores inside the name."
        }
        Error::AlreadyExists => "That name already exists. For a forge preview, fetch again.",
        Error::NotFound => {
            "A contact or group could not be found. Reload the keybook and try again."
        }
        Error::EmptyGroup => {
            "A selected group is empty. Add members or remove it from your selection."
        }
        Error::GroupCycle => "Groups can’t contain themselves, including through other groups.",
        Error::StaleGroup => {
            "The group changed since inspection. Nothing was removed. Inspect the group and review again."
        }
        Error::Limit => {
            "Too many keys or nested groups. A batch can use at most 128 distinct recipients."
        }
        Error::StaleUpdate | Error::WrongKeybook => {
            "The pins changed since preview. Fetch and review again; no pins were saved by this attempt."
        }
        Error::Remote(_) => "Couldn’t reach the forge. Try again when you’re online.",
        Error::RemoteResponse => {
            "The forge returned an unexpected status or oversized response. Check the account and try again."
        }
        Error::RemoteKeys | Error::RemoteUnsupported(_) => {
            "The account returned no usable public keys or a malformed response. No pins changed."
        }
        _ => "Couldn’t complete the keybook operation. Check the local database and try again.",
    }
}
