use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use std::{io, path::Path};

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::crypto::MAX_RECIPIENTS;
use crate::remote::valid_slug;
use crate::{Error, FetchedKeys, Recipient, RemoteSource, Result};

const APPLICATION_ID: i64 = 0x5643_5259;
const KEYBOOK_VERSION: i64 = 2;
const MAX_GROUP_DEPTH: usize = 32;
const MAX_RESOLUTION_STEPS: usize = 8192;

/// A snapshot of one contact's pinned keys.
pub struct Contact {
    /// Local name or canonical `provider:handle`.
    pub name: String,
    /// Unix timestamp in seconds of the last applied pin set.
    pub pinned_at_unix: i64,
    /// Current keys, ordered by canonical public key.
    pub keys: Vec<Recipient>,
}

/// An explicit contact, individual public key, or nested group.
#[derive(Clone, Debug)]
pub enum Member {
    /// Pinned local or forge contact by name.
    Contact(String),
    /// An individual public recipient.
    Key(Recipient),
    /// A nested group by name.
    Group(String),
}

/// One distinct key and the top-level selections through which it was found.
pub struct ResolvedRecipient {
    /// The canonical recipient to review and use for encryption.
    pub recipient: Recipient,
    /// Zero-based indices into the input to [`Keybook::resolve_with_sources`],
    /// in input order. A selection is listed once even if several nested paths
    /// lead from it to the same key.
    pub source_indices: Vec<usize>,
}

/// An inspected group's direct members and a revision used for checked writes.
#[derive(Clone)]
pub struct GroupInspection {
    name: String,
    revision: [u8; 16],
    members: Vec<Member>,
    parents: Vec<String>,
}

impl GroupInspection {
    /// The exact group name that was inspected.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Direct members, in the order used by checked membership removal.
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// Groups with a direct reference to this group, in name order.
    pub fn parents(&self) -> &[String] {
        &self.parents
    }
}

/// Exact pins and references for a proposed saved-contact removal.
pub struct ContactRemoval {
    origin: Arc<()>,
    token: Arc<()>,
    change: i64,
    name: String,
    keys: Vec<Recipient>,
    groups: Vec<String>,
}

impl ContactRemoval {
    /// The exact stored contact name (local name or canonical forge account).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Every pin that would be removed from this contact.
    pub fn keys(&self) -> &[Recipient] {
        &self.keys
    }

    /// Groups that would lose their direct reference to this contact, in name order.
    pub fn groups(&self) -> &[String] {
        &self.groups
    }
}

/// A snapshot of a target group and the exact members proposed for addition.
pub struct GroupAddition {
    target: String,
    target_revision: [u8; 16],
    members: Vec<Member>,
    group_revisions: BTreeMap<String, [u8; 16]>,
    contact_revisions: BTreeMap<String, i64>,
}

impl GroupAddition {
    /// The group that will receive the reviewed members.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The proposed members in input order, excluding any unchecked members.
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// Drops one proposed member and returns it, or `None` for an invalid index.
    /// This changes only the proposal and does not read or write the keybook.
    pub fn uncheck(&mut self, index: usize) -> Option<Member> {
        (index < self.members.len()).then(|| self.members.remove(index))
    }
}

/// A frozen, untrusted proposal for a first import or pin refresh.
/// Inspect both key sets before choosing whether to apply it to the originating
/// [`Keybook`] instance.
pub struct PinUpdate {
    origin: Arc<()>,
    fetched: FetchedKeys,
    revision: Option<i64>,
    change: i64,
    previous: Vec<Recipient>,
    added: Vec<Recipient>,
    removed: Vec<Recipient>,
}

impl PinUpdate {
    /// Returns the exact response being proposed, including skipped types.
    pub fn fetched(&self) -> &FetchedKeys {
        &self.fetched
    }

    /// Returns newly observed keys, sorted by canonical key.
    pub fn added(&self) -> &[Recipient] {
        &self.added
    }

    /// Returns previously pinned keys missing from this observation.
    pub fn removed(&self) -> &[Recipient] {
        &self.removed
    }

    /// Whether this proposal changes the trusted set.
    pub fn changed(&self) -> bool {
        !self.added.is_empty() || !self.removed.is_empty()
    }
}

/// A local SQLite keybook. Stores public keys only; opening or resolving it
/// never contacts a forge. Use a user-controlled database directory.
pub struct Keybook {
    database: Connection,
    origin: Arc<()>,
    removal_review: Option<Arc<()>>,
}

impl Keybook {
    /// Opens the shared CLI/desktop keybook in the native per-user data
    /// directory. Creates a missing directory and database, but performs
    /// no network access. On Unix, the app directory and database (including
    /// SQLite sidecars) must be owned by the current user and have no group
    /// or other permissions. The directory chain must protect SQLite's
    /// pathname and sidecar lookups against replacement by other users.
    /// Existing permissions are not silently changed.
    /// On other platforms the data directory and ACLs must be under the
    /// user's control. The database includes recipient relationship metadata,
    /// not just public keys. Deletion does not securely erase storage.
    /// See [`Self::open`] for migration and mixed-version requirements.
    pub fn for_user() -> Result<Self> {
        let dirs = directories::ProjectDirs::from("", "", "vaelcrypt")
            .ok_or_else(|| Error::Io(io::ErrorKind::NotFound.into()))?;
        let dir = dirs.data_local_dir();
        let path = dir.join("keybook.sqlite3");
        #[cfg(unix)]
        prepare_private_keybook(dir, &path)?;
        #[cfg(not(unix))]
        std::fs::create_dir_all(dir)?;
        Self::open(&path)
    }

    /// Opens or initializes a keybook at `path` (parent directory must exist).
    /// Opening takes an immediate transaction, even for an intended read.
    /// It upgrades recognized v1 databases in place and refuses unknown
    /// schemas. SQLite waits at most five seconds for a busy database.
    /// Close older clients before opening with a newer version: already-open
    /// clients may keep issuing old SQL. There is no automatic downgrade;
    /// back up the keybook before opening if rollback is needed.
    pub fn open(path: &Path) -> Result<Self> {
        let flags =
            (OpenFlags::default() - OpenFlags::SQLITE_OPEN_URI) | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut database = Connection::open_with_flags(path, flags)?;
        database.busy_timeout(Duration::from_secs(5))?;
        database.execute_batch("PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF;")?;
        let transaction = database.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let app_id: i64 = transaction.pragma_query_value(None, "application_id", |v| v.get(0))?;
        let version: i64 = transaction.pragma_query_value(None, "user_version", |v| v.get(0))?;
        match (app_id, version) {
            (APPLICATION_ID, 1 | KEYBOOK_VERSION) => {}
            (0, 0) => {
                let objects: i64 =
                    transaction
                        .query_row("SELECT count(*) FROM sqlite_schema", [], |v| v.get(0))?;
                if objects != 0 {
                    return Err(Error::Schema);
                }
                transaction.execute_batch(
                    "CREATE TABLE contacts (
                         name TEXT PRIMARY KEY, revision INTEGER NOT NULL, pinned_at INTEGER NOT NULL
                     ) STRICT;
                     CREATE TABLE pins (
                         contact TEXT NOT NULL REFERENCES contacts(name), key TEXT NOT NULL,
                         kind TEXT NOT NULL, fingerprint TEXT NOT NULL,
                         PRIMARY KEY (contact, key)
                     ) STRICT;
                     CREATE TABLE groups (name TEXT PRIMARY KEY) STRICT;
                     CREATE TABLE members (
                         parent TEXT NOT NULL REFERENCES groups(name),
                         kind TEXT NOT NULL CHECK (kind IN ('contact','group','key')),
                         value TEXT NOT NULL,
                         PRIMARY KEY (parent, kind, value)
                     ) STRICT;",
                )?;
                transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
            }
            _ => return Err(Error::Schema),
        }
        if version < KEYBOOK_VERSION {
            // Renew both ends of a nested group edge so deletion reviews also
            // refuse changes to incoming references, not just direct members.
            transaction.execute_batch(
                "ALTER TABLE groups ADD COLUMN revision BLOB NOT NULL DEFAULT X''
                    CHECK(length(revision) IN (0, 16));
                 UPDATE groups SET revision = randomblob(16);
                 CREATE TRIGGER members_insert_revision AFTER INSERT ON members BEGIN
                     UPDATE groups SET revision = randomblob(16)
                         WHERE name = NEW.parent OR (NEW.kind = 'group' AND name = NEW.value);
                 END;
                 CREATE TRIGGER members_delete_revision AFTER DELETE ON members BEGIN
                     UPDATE groups SET revision = randomblob(16)
                         WHERE name = OLD.parent OR (OLD.kind = 'group' AND name = OLD.value);
                 END;",
            )?;
            transaction.pragma_update(None, "user_version", KEYBOOK_VERSION)?;
        }
        transaction.commit()?;
        Ok(Self {
            database,
            origin: Arc::new(()),
            removal_review: None,
        })
    }

    /// Inspect a saved contact and its direct references without changing them.
    /// Use a dedicated connection: any write, or another removal review on
    /// this connection, invalidates the proposal. The short transaction
    /// serializes the snapshot against writers without holding a review lock.
    pub fn review_remove_contact(&mut self, name: &str) -> Result<ContactRemoval> {
        let name = normalize_contact(name)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if contact_revision(&transaction, &name)?.is_none() {
            return Err(Error::NotFound);
        }
        let change = data_version(&transaction)?;
        let keys = pinned_keys(&transaction, &name)?;
        let groups = inbound_groups(&transaction, "contact", &name)?;
        transaction.commit()?;
        // One outstanding proposal per connection. Rotate the capability
        // separately from forge pin proposals.
        let token = Arc::new(());
        self.removal_review = Some(token.clone());
        Ok(ContactRemoval {
            origin: self.origin.clone(),
            token,
            change,
            name,
            keys,
            groups,
        })
    }

    /// Remove one reviewed contact, all its pins and its incoming group
    /// references atomically. Never changes equivalent pins at other contacts.
    /// Refuses a proposal from another connection or after a concurrent commit,
    /// including a delete/recreate with identical pins. Prepare a fresh review.
    pub fn remove_reviewed_contact(&mut self, review: ContactRemoval) -> Result<()> {
        if !Arc::ptr_eq(&self.origin, &review.origin) {
            return Err(Error::WrongKeybook);
        }
        let old = self.removal_review.take();
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !old.is_some_and(|token| Arc::ptr_eq(&token, &review.token))
            || data_version(&transaction)? != review.change
        {
            return Err(Error::StaleContact);
        }
        transaction.execute(
            "DELETE FROM members WHERE kind = 'contact' AND value = ?1",
            [&review.name],
        )?;
        transaction.execute("DELETE FROM pins WHERE contact = ?1", [&review.name])?;
        transaction.execute("DELETE FROM contacts WHERE name = ?1", [&review.name])?;
        transaction.commit()?;
        Ok(())
    }

    /// Pins one manually supplied recipient under a new local name.
    /// Repeating the call fails with [`Error::AlreadyExists`]; nothing is overwritten.
    pub fn add_local(&mut self, name: &str, key: &Recipient) -> Result<()> {
        self.removal_review = None;
        Self::validate_local_name(name)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        create_contact(&transaction, name)?;
        insert_pin(&transaction, name, key)?;
        transaction.commit()?;
        Ok(())
    }

    /// Checks the name syntax accepted by [`Self::add_local`], including the
    /// case-insensitive reserved `age1` prefix. Does not check for duplicates.
    pub fn validate_local_name(name: &str) -> Result<()> {
        check_contact_name(name)
    }

    /// Lists contacts by name. `search` is an optional literal substring of a name,
    /// key kind, or fingerprint (case-insensitive ASCII except for fingerprints).
    /// A matched contact is returned with all its current pins.
    pub fn contacts(&self, search: Option<&str>) -> Result<Vec<Contact>> {
        let transaction = self.database.unchecked_transaction()?;
        let result = {
            let mut statement = transaction.prepare(
                "SELECT name, pinned_at FROM contacts WHERE ?1 IS NULL
                 OR instr(lower(name), lower(?1)) > 0 OR EXISTS (
                     SELECT 1 FROM pins WHERE contact = name
                     AND (instr(fingerprint, ?1) > 0 OR instr(kind, lower(?1)) > 0)
                 ) ORDER BY name",
            )?;
            statement
                .query_map([search], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })?
                .map(|row| {
                    let (name, pinned_at_unix) = row?;
                    if normalize_contact(&name)? != name {
                        return Err(Error::Schema);
                    }
                    let keys = pinned_keys(&transaction, &name)?;
                    Ok(Contact {
                        name,
                        keys,
                        pinned_at_unix,
                    })
                })
                .collect::<Result<Vec<_>>>()?
        };
        transaction.commit()?;
        Ok(result)
    }

    /// Previews a first import. An existing contact requires
    /// [`Keybook::preview_refresh`] instead. This does not change trusted pins.
    pub fn preview_import(&self, fetched: FetchedKeys) -> Result<PinUpdate> {
        self.preview(fetched, false)
    }

    /// Previews a refresh against a consistent local snapshot. Returns
    /// [`Error::NotFound`] if the account has never been pinned.
    /// This does not change trusted pins.
    pub fn preview_refresh(&self, fetched: FetchedKeys) -> Result<PinUpdate> {
        self.preview(fetched, true)
    }

    fn preview(&self, fetched: FetchedKeys, refresh: bool) -> Result<PinUpdate> {
        let name = fetched.source().to_string();
        let transaction =
            rusqlite::Transaction::new_unchecked(&self.database, TransactionBehavior::Immediate)?;
        let change = data_version(&transaction)?;
        let revision = contact_revision(&transaction, &name)?;
        match (refresh, revision.is_some()) {
            (false, true) => return Err(Error::AlreadyExists),
            (true, false) => return Err(Error::NotFound),
            _ => {}
        }
        let previous = pinned_keys(&transaction, &name)?;
        transaction.commit()?;
        let added = key_difference(fetched.keys(), &previous);
        let removed = key_difference(&previous, fetched.keys());
        Ok(PinUpdate {
            origin: Arc::clone(&self.origin),
            fetched,
            revision,
            change,
            previous,
            added,
            removed,
        })
    }

    /// Trusts exactly the displayed proposal, without another fetch. The caller
    /// must obtain explicit user approval first. Only the same open instance
    /// that produced the preview can apply it, even if another instance opens
    /// the same path. A mismatch returns [`Error::WrongKeybook`]. Fails
    /// atomically if the old revision or keys no longer match or another
    /// connection committed a write since preview. An unchanged
    /// proposal is a no-op.
    pub fn apply_pins(&mut self, approved: PinUpdate) -> Result<()> {
        self.removal_review = None;
        if !Arc::ptr_eq(&self.origin, &approved.origin) {
            return Err(Error::WrongKeybook);
        }
        let name = approved.fetched.source().to_string();
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let revision = contact_revision(&transaction, &name)?;
        let keys = pinned_keys(&transaction, &name)?;
        if data_version(&transaction)? != approved.change
            || revision != approved.revision
            || !keys
                .iter()
                .map(Recipient::as_str)
                .eq(approved.previous.iter().map(Recipient::as_str))
        {
            return Err(Error::StaleUpdate);
        }
        if approved.changed() {
            if revision.is_some() {
                transaction.execute(
                    "UPDATE contacts SET revision = revision + 1, pinned_at = unixepoch()
                     WHERE name = ?1",
                    [&name],
                )?;
                transaction.execute("DELETE FROM pins WHERE contact = ?1", [&name])?;
            } else {
                create_contact(&transaction, &name)?;
            }
            for key in approved.fetched.keys() {
                insert_pin(&transaction, &name, key)?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Creates an empty group. Repeating the call fails without modifying it.
    pub fn create_group(&mut self, name: &str) -> Result<()> {
        self.removal_review = None;
        check_name(name)?;
        let inserted = self.database.execute(
            "INSERT OR IGNORE INTO groups (name, revision) VALUES (?1, randomblob(16))",
            [name],
        )?;
        if inserted == 0 {
            Err(Error::AlreadyExists)
        } else {
            Ok(())
        }
    }

    /// Deletes a group and all direct references to it, atomically. Leaves all
    /// pinned contacts and other groups intact. Returns [`Error::NotFound`]
    /// if the group does not exist. Parent groups may become empty.
    pub fn delete_group(&mut self, name: &str) -> Result<()> {
        self.removal_review = None;
        check_name(name)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_group(&transaction, name)?;
        delete_group_rows(&transaction, name)?;
        transaction.commit()?;
        Ok(())
    }

    /// Deletes the inspected group and its direct references from other groups
    /// only if its revision still matches. Otherwise, including on repeat
    /// after success, returns [`Error::StaleGroup`] without writing.
    pub fn delete_inspected_group(&mut self, inspection: &GroupInspection) -> Result<()> {
        self.removal_review = None;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_inspection(&transaction, inspection)?;
        delete_group_rows(&transaction, inspection.name())?;
        transaction.commit()?;
        Ok(())
    }

    /// Lists group names in lexical order.
    pub fn groups(&self) -> Result<Vec<String>> {
        let mut statement = self
            .database
            .prepare("SELECT name FROM groups ORDER BY name")?;
        let groups = statement.query_map([], |row| row.get::<_, String>(0))?;
        groups
            .map(|group| {
                let name = group?;
                check_name(&name)?;
                Ok(name)
            })
            .collect()
    }

    /// Returns direct members only, ordered by member kind and value.
    pub fn group_members(&self, name: &str) -> Result<Vec<Member>> {
        check_name(name)?;
        let transaction = self.database.unchecked_transaction()?;
        let members = group_members(&transaction, name)?;
        transaction.commit()?;
        Ok(members)
    }

    /// Reads the direct members and a revision for a later checked write.
    /// The revision changes on replacement or edits to the group's direct
    /// members or inbound references, not on descendant edits or pin changes.
    /// This offline snapshot is not a lock. Use it on the same keybook, which
    /// can be opened on another connection; copies may have identical revisions.
    pub fn inspect_group(&self, name: &str) -> Result<GroupInspection> {
        check_name(name)?;
        let transaction = self.database.unchecked_transaction()?;
        let revision = group_revision(&transaction, name)?.ok_or(Error::NotFound)?;
        let members = group_members(&transaction, name)?;
        let parents = inbound_groups(&transaction, "group", name)?;
        transaction.commit()?;
        Ok(GroupInspection {
            name: name.to_owned(),
            revision,
            members,
            parents,
        })
    }

    /// Adds existing contacts/groups and/or public keys in one transaction.
    /// Duplicate membership is a no-op. Missing references or cycles reject the
    /// entire batch. Newly created empty groups may be referenced.
    pub fn add_members(&mut self, group: &str, members: &[Member]) -> Result<()> {
        self.removal_review = None;
        check_name(group)?;
        if members.len() > MAX_RECIPIENTS {
            return Err(Error::Limit);
        }
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        add_member_rows(&transaction, group, members)?;
        transaction.commit()?;
        Ok(())
    }

    /// Takes a single offline snapshot of the target and each proposed group
    /// member for review. Missing groups fail; no rows are changed or locked
    /// for subsequent writes. Direct contact revisions are checked, but
    /// deeper descendants are not frozen (see [`Self::inspect_group`]).
    pub fn review_add_members(&self, target: &str, members: Vec<Member>) -> Result<GroupAddition> {
        self.review_addition(target, None, members)
    }

    /// Prepare an addition only if the target still matches the displayed inspection.
    pub fn review_inspected_addition(
        &self,
        target: &GroupInspection,
        members: Vec<Member>,
    ) -> Result<GroupAddition> {
        self.review_addition(target.name(), Some(target.revision), members)
    }

    fn review_addition(
        &self,
        target: &str,
        expected: Option<[u8; 16]>,
        members: Vec<Member>,
    ) -> Result<GroupAddition> {
        check_name(target)?;
        if members.len() > MAX_RECIPIENTS {
            return Err(Error::Limit);
        }
        let transaction = self.database.unchecked_transaction()?;
        if let Some(expected) = expected {
            require_revision(&transaction, target, expected)?;
        }
        let target_revision = group_revision(&transaction, target)?.ok_or(Error::NotFound)?;
        let mut group_revisions = BTreeMap::new();
        let mut contact_revisions = BTreeMap::new();
        for member in &members {
            match member {
                Member::Group(name) => {
                    check_name(name)?;
                    group_revisions
                        .entry(name.clone())
                        .or_insert(group_revision(&transaction, name)?.ok_or(Error::NotFound)?);
                }
                Member::Contact(name) => {
                    let canonical = normalize_contact(name)?;
                    contact_revisions.insert(
                        name.clone(),
                        contact_revision(&transaction, &canonical)?.ok_or(Error::NotFound)?,
                    );
                }
                Member::Key(_) => {}
            }
        }
        transaction.commit()?;
        Ok(GroupAddition {
            target: target.to_owned(),
            target_revision,
            members,
            group_revisions,
            contact_revisions,
        })
    }

    /// Applies the remaining proposed members on the same logical keybook.
    /// The target and every still-checked group or contact must match their reviewed
    /// revisions in the write transaction. If any changed or vanished,
    /// returns [`Error::StaleGroup`] without adding anything; prepare and
    /// review a new proposal instead of retrying this one. Missing contacts
    /// or cycles also reject the whole batch, as in [`Self::add_members`].
    pub fn apply_group_addition(&mut self, addition: GroupAddition) -> Result<()> {
        self.removal_review = None;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_revision(&transaction, &addition.target, addition.target_revision)?;
        for member in &addition.members {
            match member {
                Member::Group(name) => {
                    require_revision(&transaction, name, addition.group_revisions[name])?
                }
                Member::Contact(name)
                    if contact_revision(&transaction, &normalize_contact(name)?)?
                        != Some(addition.contact_revisions[name]) =>
                {
                    return Err(Error::StaleContact);
                }
                _ => {}
            }
        }
        add_member_rows(&transaction, &addition.target, &addition.members)?;
        transaction.commit()?;
        Ok(())
    }

    /// Removes exactly one direct membership from `group`, without deleting the
    /// contact, key pins, or nested group it refers to. A member reached only
    /// through a nested group is not a direct member. Returns [`Error::NotFound`]
    /// if no matching direct membership exists, including on repeat calls.
    pub fn remove_member(&mut self, group: &str, member: &Member) -> Result<()> {
        self.removal_review = None;
        check_name(group)?;
        remove_member_row(&self.database, group, member)
    }

    /// Removes the direct member at `index` in the inspection. An invalid
    /// index returns [`Error::NotFound`]; a changed or replaced group returns
    /// [`Error::StaleGroup`]. Neither error writes to the keybook.
    pub fn remove_inspected_member(
        &mut self,
        inspection: &GroupInspection,
        index: usize,
    ) -> Result<()> {
        self.removal_review = None;
        let member = inspection.members().get(index).ok_or(Error::NotFound)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_inspection(&transaction, inspection)?;
        remove_member_row(&transaction, inspection.name(), member)?;
        transaction.commit()?;
        Ok(())
    }

    /// Resolves groups and contacts offline against one database snapshot.
    /// Returns distinct recipients sorted by canonical key. Missing contacts,
    /// empty groups (even nested ones), or overlarge graphs fail closed.
    pub fn resolve(&self, members: &[Member]) -> Result<Vec<Recipient>> {
        Ok(self
            .resolve_members(members)?
            .keys
            .into_values()
            .map(|key| key.recipient)
            .collect())
    }

    /// Like [`Self::resolve`], but also reports every top-level selection
    /// that contributes each key. Keys and attribution come from the same
    /// offline database snapshot; this does not enumerate internal paths.
    pub fn resolve_with_sources(&self, members: &[Member]) -> Result<Vec<ResolvedRecipient>> {
        let resolution = self.resolve_members(members)?;
        Ok(resolution
            .keys
            .into_values()
            .map(|key| ResolvedRecipient {
                recipient: key.recipient,
                source_indices: resolution
                    .selections
                    .iter()
                    .enumerate()
                    .filter_map(|(index, keys)| (keys & key.bit != 0).then_some(index))
                    .collect(),
            })
            .collect())
    }

    fn resolve_members(&self, members: &[Member]) -> Result<Resolution> {
        if members.is_empty() {
            return Err(Error::NoKeys);
        }
        if members.len() > MAX_RESOLUTION_STEPS {
            return Err(Error::Limit);
        }
        let transaction = self.database.unchecked_transaction()?;
        let mut resolver = Resolver {
            database: &transaction,
            keys: BTreeMap::new(),
            active_groups: BTreeSet::new(),
            resolved_groups: BTreeMap::new(),
            resolved_contacts: BTreeMap::new(),
            steps: 0,
        };
        let mut selections = Vec::with_capacity(members.len());
        for member in members {
            selections.push(resolver.visit(member, 0)?);
        }
        let keys = resolver.keys;
        transaction.commit()?;
        Ok(Resolution { keys, selections })
    }
}

#[cfg(unix)]
fn prepare_private_keybook(dir: &Path, path: &Path) -> Result<()> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, mkdirat, open, openat};
    use rustix::{io::Errno, process::geteuid};
    use std::path::Component;

    let user = geteuid().as_raw();
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let private = |file: &std::os::fd::OwnedFd, directory| {
        let meta = fstat(file).map_err(io::Error::from)?;
        let kind = FileType::from_raw_mode(meta.st_mode);
        if meta.st_uid != user
            || meta.st_mode & 0o077 != 0
            || if directory {
                kind != FileType::Directory
            } else {
                kind != FileType::RegularFile || meta.st_nlink != 1
            }
        {
            return Err(Error::KeybookNotPrivate);
        }
        #[cfg(target_os = "macos")]
        crate::private_output_macos::require_acl(file, true)
            .map_err(|_| Error::KeybookNotPrivate)?;
        Ok(())
    };
    let ancestor = |file: &std::os::fd::OwnedFd| {
        let meta = fstat(file).map_err(io::Error::from)?;
        let sticky_root = meta.st_uid == 0 && meta.st_mode & 0o1000 != 0;
        if (meta.st_uid != 0 && meta.st_uid != user) || (meta.st_mode & 0o022 != 0 && !sticky_root)
        {
            return Err(Error::KeybookNotPrivate);
        }
        #[cfg(target_os = "macos")]
        crate::private_output_macos::require_acl(file, false)
            .map_err(|_| Error::KeybookNotPrivate)?;
        Ok(())
    };
    let mut parts = dir.components().peekable();
    if parts.next() != Some(Component::RootDir) || parts.peek().is_none() {
        return Err(Error::KeybookNotPrivate);
    }
    let mut parent = open("/", dir_flags, Mode::empty()).map_err(io::Error::from)?;
    ancestor(&parent)?;
    // Once every edge has a trusted owner and cannot be replaced by unrelated
    // users, SQLite can safely do its own pathname and sidecar lookups.
    while let Some(part) = parts.next() {
        let Component::Normal(part) = part else {
            return Err(Error::KeybookNotPrivate);
        };
        let file = match openat(&parent, part, dir_flags, Mode::empty()) {
            Err(Errno::NOENT) => {
                match mkdirat(&parent, part, Mode::RWXU) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(error) => return Err(io::Error::from(error).into()),
                }
                openat(&parent, part, dir_flags, Mode::empty())
            }
            result => result,
        }
        .map_err(|error| match error {
            Errno::LOOP | Errno::NOTDIR => Error::KeybookNotPrivate,
            other => io::Error::from(other).into(),
        })?;
        if parts.peek().is_some() {
            ancestor(&file)?;
        } else {
            private(&file, true)?;
        }
        parent = file;
    }
    for name in [
        "keybook.sqlite3-journal",
        "keybook.sqlite3-wal",
        "keybook.sqlite3-shm",
    ] {
        match openat(&parent, name, file_flags, Mode::empty()) {
            Ok(file) => private(&file, false)?,
            Err(Errno::NOENT) => {}
            Err(Errno::LOOP) => return Err(Error::KeybookNotPrivate),
            Err(error) => return Err(io::Error::from(error).into()),
        }
    }
    let name = path.file_name().ok_or(Error::KeybookNotPrivate)?;
    let file = match openat(
        &parent,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    ) {
        Err(Errno::EXIST) => openat(&parent, name, file_flags, Mode::empty()),
        result => result,
    }
    .map_err(|error| match error {
        Errno::LOOP => Error::KeybookNotPrivate,
        other => io::Error::from(other).into(),
    })?;
    private(&file, false)
}

fn check_name(name: &str) -> Result<()> {
    if valid_slug(name) {
        Ok(())
    } else {
        Err(Error::Name)
    }
}

fn normalize_contact(name: &str) -> Result<String> {
    if name.contains(':') {
        Ok(name.parse::<RemoteSource>()?.to_string())
    } else {
        check_contact_name(name)?;
        Ok(name.to_owned())
    }
}

fn check_contact_name(name: &str) -> Result<()> {
    check_name(name)?;
    if name
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("age1"))
    {
        return Err(Error::Name);
    }
    Ok(())
}

fn create_contact(database: &Connection, name: &str) -> Result<()> {
    if database.execute(
        "INSERT OR IGNORE INTO contacts VALUES (?1, (random() & 4611686018427387903) + 1, unixepoch())",
        [name],
    )? == 0
    {
        return Err(Error::AlreadyExists);
    }
    Ok(())
}

fn contact_revision(database: &Connection, name: &str) -> Result<Option<i64>> {
    Ok(database
        .query_row(
            "SELECT revision FROM contacts WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .optional()?)
}

fn data_version(database: &Connection) -> Result<i64> {
    Ok(database.pragma_query_value(None, "data_version", |row| row.get(0))?)
}

fn inbound_groups(database: &Connection, kind: &str, name: &str) -> Result<Vec<String>> {
    let mut statement = database
        .prepare("SELECT parent FROM members WHERE kind = ?1 AND value = ?2 ORDER BY parent")?;
    Ok(statement
        .query_map(params![kind, name], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

fn insert_pin(database: &Connection, name: &str, key: &Recipient) -> Result<()> {
    database.execute(
        "INSERT INTO pins VALUES (?1, ?2, ?3, ?4)",
        params![
            name,
            key.as_str(),
            key.kind().to_string(),
            key.fingerprint()
        ],
    )?;
    Ok(())
}

fn pinned_keys(database: &Connection, name: &str) -> Result<Vec<Recipient>> {
    let mut statement =
        database.prepare("SELECT key FROM pins WHERE contact = ?1 ORDER BY key LIMIT ?2")?;
    let keys = statement
        .query_map(params![name, MAX_RECIPIENTS as i64 + 1], |row| {
            row.get::<_, String>(0)
        })?
        .map(|row| row?.parse())
        .collect::<Result<Vec<_>>>()?;
    if keys.len() > MAX_RECIPIENTS {
        return Err(Error::Limit);
    }
    Ok(keys)
}

fn key_difference(left: &[Recipient], right: &[Recipient]) -> Vec<Recipient> {
    let right: BTreeSet<_> = right.iter().map(Recipient::as_str).collect();
    left.iter()
        .filter(|key| !right.contains(key.as_str()))
        .cloned()
        .collect()
}

fn require_group(database: &Connection, name: &str) -> Result<()> {
    if database.query_row(
        "SELECT EXISTS(SELECT 1 FROM groups WHERE name = ?1)",
        [name],
        |row| row.get(0),
    )? {
        Ok(())
    } else {
        Err(Error::NotFound)
    }
}

fn group_revision(database: &Connection, name: &str) -> Result<Option<[u8; 16]>> {
    Ok(database
        .query_row(
            "SELECT revision FROM groups WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .optional()?)
}

fn require_inspection(database: &Connection, inspection: &GroupInspection) -> Result<()> {
    require_revision(database, inspection.name(), inspection.revision)
}

fn require_revision(database: &Connection, name: &str, revision: [u8; 16]) -> Result<()> {
    if group_revision(database, name)? != Some(revision) {
        return Err(Error::StaleGroup);
    }
    Ok(())
}

fn add_member_rows(database: &Connection, group: &str, members: &[Member]) -> Result<()> {
    require_group(database, group)?;
    for member in members {
        let (kind, value) = match member {
            Member::Contact(value) => {
                let value = normalize_contact(value)?;
                if contact_revision(database, &value)?.is_none() {
                    return Err(Error::NotFound);
                }
                ("contact", value)
            }
            Member::Group(value) => {
                check_name(value)?;
                require_group(database, value)?;
                let would_cycle: bool = database.query_row(
                    "WITH RECURSIVE nested(name) AS (
                         SELECT ?1 UNION SELECT members.value FROM members
                         JOIN nested ON members.parent = nested.name WHERE kind = 'group'
                     ) SELECT EXISTS(SELECT 1 FROM nested WHERE name = ?2)",
                    params![value, group],
                    |row| row.get(0),
                )?;
                if would_cycle {
                    return Err(Error::GroupCycle);
                }
                ("group", value.clone())
            }
            Member::Key(key) => ("key", key.as_str().to_owned()),
        };
        database.execute(
            "INSERT OR IGNORE INTO members VALUES (?1, ?2, ?3)",
            params![group, kind, value],
        )?;
    }
    Ok(())
}

fn delete_group_rows(database: &Connection, name: &str) -> Result<()> {
    database.execute(
        "DELETE FROM members WHERE parent = ?1 OR (kind = 'group' AND value = ?1)",
        [name],
    )?;
    database.execute("DELETE FROM groups WHERE name = ?1", [name])?;
    Ok(())
}

fn remove_member_row(database: &Connection, group: &str, member: &Member) -> Result<()> {
    let (kind, value) = match member {
        Member::Contact(name) => ("contact", normalize_contact(name)?),
        Member::Group(name) => {
            check_name(name)?;
            ("group", name.clone())
        }
        Member::Key(key) => ("key", key.as_str().to_owned()),
    };
    let removed = database.execute(
        "DELETE FROM members WHERE parent = ?1 AND kind = ?2 AND value = ?3",
        params![group, kind, value],
    )?;
    if removed == 0 {
        return Err(Error::NotFound);
    }
    Ok(())
}

fn group_members(database: &Connection, name: &str) -> Result<Vec<Member>> {
    require_group(database, name)?;
    let mut statement = database.prepare(
        "SELECT kind, value FROM members WHERE parent = ?1 ORDER BY kind, value LIMIT ?2",
    )?;
    let members = statement
        .query_map(params![name, MAX_RESOLUTION_STEPS as i64 + 1], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .map(|row| {
            let (kind, value) = row?;
            match kind.as_str() {
                "contact" if normalize_contact(&value)? == value => Ok(Member::Contact(value)),
                "group" => {
                    check_name(&value)?;
                    Ok(Member::Group(value))
                }
                "key" => Ok(Member::Key(value.parse()?)),
                _ => Err(Error::Schema),
            }
        })
        .collect::<Result<Vec<_>>>()?;
    if members.len() > MAX_RESOLUTION_STEPS {
        return Err(Error::Limit);
    }
    Ok(members)
}

// There is at most one bit per distinct key. Caching sets, rather than paths,
// bounds traversal and storage even when many groups share the same subgroups.
type RecipientSet = u128;
const _: () = assert!(MAX_RECIPIENTS <= RecipientSet::BITS as usize);

struct IndexedRecipient {
    recipient: Recipient,
    bit: RecipientSet,
}

struct Resolution {
    keys: BTreeMap<String, IndexedRecipient>,
    selections: Vec<RecipientSet>,
}

struct Resolver<'a> {
    database: &'a Connection,
    keys: BTreeMap<String, IndexedRecipient>,
    active_groups: BTreeSet<String>,
    resolved_groups: BTreeMap<String, RecipientSet>,
    resolved_contacts: BTreeMap<String, RecipientSet>,
    steps: usize,
}

impl Resolver<'_> {
    fn insert(&mut self, key: &Recipient) -> Result<RecipientSet> {
        if let Some(indexed) = self.keys.get(key.as_str()) {
            return Ok(indexed.bit);
        }
        if self.keys.len() == MAX_RECIPIENTS {
            return Err(Error::Limit);
        }
        let bit = 1 << self.keys.len();
        self.keys.insert(
            key.as_str().to_owned(),
            IndexedRecipient {
                recipient: key.clone(),
                bit,
            },
        );
        Ok(bit)
    }

    fn visit(&mut self, member: &Member, depth: usize) -> Result<RecipientSet> {
        self.steps += 1;
        if self.steps > MAX_RESOLUTION_STEPS || depth > MAX_GROUP_DEPTH {
            return Err(Error::Limit);
        }
        match member {
            Member::Key(key) => self.insert(key),
            Member::Contact(name) => {
                let name = normalize_contact(name)?;
                if let Some(&keys) = self.resolved_contacts.get(&name) {
                    return Ok(keys);
                }
                let keys = pinned_keys(self.database, &name)?;
                if keys.is_empty() {
                    return Err(Error::NotFound);
                }
                let mut set = 0;
                for key in &keys {
                    set |= self.insert(key)?;
                }
                self.resolved_contacts.insert(name, set);
                Ok(set)
            }
            Member::Group(name) => {
                check_name(name)?;
                if let Some(&keys) = self.resolved_groups.get(name) {
                    return Ok(keys);
                }
                if !self.active_groups.insert(name.clone()) {
                    return Err(Error::GroupCycle);
                }
                let members = group_members(self.database, name)?;
                if members.is_empty() {
                    return Err(Error::EmptyGroup);
                }
                let mut set = 0;
                for nested in &members {
                    set |= self.visit(nested, depth + 1)?;
                }
                self.active_groups.remove(name);
                self.resolved_groups.insert(name.clone(), set);
                Ok(set)
            }
        }
    }
}
