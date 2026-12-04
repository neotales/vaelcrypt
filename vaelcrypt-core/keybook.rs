use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use std::{fs, io, path::Path};

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::crypto::MAX_RECIPIENTS;
use crate::remote::valid_slug;
use crate::{Error, FetchedKeys, Recipient, RemoteSource, Result};

const APPLICATION_ID: i64 = 0x5643_5259;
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

/// A frozen, untrusted proposal for a first import or pin refresh.
/// Inspect both key sets before choosing whether to apply it to the originating
/// [`Keybook`] instance.
pub struct PinUpdate {
    origin: Arc<()>,
    fetched: FetchedKeys,
    revision: Option<i64>,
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
}

impl Keybook {
    /// Opens the shared CLI/desktop keybook in the native per-user data
    /// directory. Creates a missing directory and database, but performs
    /// no network access. The data directory must be under the user's control.
    pub fn for_user() -> Result<Self> {
        let dirs = directories::ProjectDirs::from("", "", "vaelcrypt")
            .ok_or_else(|| Error::Io(io::ErrorKind::NotFound.into()))?;
        fs::create_dir_all(dirs.data_local_dir())?;
        Self::open(&dirs.data_local_dir().join("keybook.sqlite3"))
    }

    /// Opens or initializes a keybook at `path` (parent directory must exist).
    /// Refuses an existing unrecognized schema without rewriting it.
    /// SQLite waits at most five seconds for a busy database.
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
            (APPLICATION_ID, 1) => {}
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
                transaction.pragma_update(None, "user_version", 1)?;
            }
            _ => return Err(Error::Schema),
        }
        transaction.commit()?;
        Ok(Self {
            database,
            origin: Arc::new(()),
        })
    }

    /// Pins one manually supplied recipient under a new local name.
    /// Repeating the call fails with [`Error::AlreadyExists`]; nothing is overwritten.
    pub fn add_local(&mut self, name: &str, key: &Recipient) -> Result<()> {
        check_contact_name(name)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        create_contact(&transaction, name)?;
        insert_pin(&transaction, name, key)?;
        transaction.commit()?;
        Ok(())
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
        let transaction = self.database.unchecked_transaction()?;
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
            previous,
            added,
            removed,
        })
    }

    /// Trusts exactly the displayed proposal, without another fetch. The caller
    /// must obtain explicit user approval first. Only the same open instance
    /// that produced the preview can apply it, even if another instance opens
    /// the same path. A mismatch returns [`Error::WrongKeybook`]. Fails
    /// atomically if the old revision or keys no longer match. An unchanged
    /// proposal is a no-op.
    pub fn apply_pins(&mut self, approved: PinUpdate) -> Result<()> {
        if !Arc::ptr_eq(&self.origin, &approved.origin) {
            return Err(Error::WrongKeybook);
        }
        let name = approved.fetched.source().to_string();
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let revision = contact_revision(&transaction, &name)?;
        let keys = pinned_keys(&transaction, &name)?;
        if revision != approved.revision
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
        check_name(name)?;
        let inserted = self
            .database
            .execute("INSERT OR IGNORE INTO groups VALUES (?1)", [name])?;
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
        check_name(name)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_group(&transaction, name)?;
        transaction.execute(
            "DELETE FROM members WHERE parent = ?1 OR (kind = 'group' AND value = ?1)",
            [name],
        )?;
        transaction.execute("DELETE FROM groups WHERE name = ?1", [name])?;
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

    /// Adds existing contacts/groups and/or public keys in one transaction.
    /// Duplicate membership is a no-op. Missing references or cycles reject the
    /// entire batch. Newly created empty groups may be referenced.
    pub fn add_members(&mut self, group: &str, members: &[Member]) -> Result<()> {
        check_name(group)?;
        if members.len() > MAX_RECIPIENTS {
            return Err(Error::Limit);
        }
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_group(&transaction, group)?;
        for member in members {
            let (kind, value) = match member {
                Member::Contact(value) => {
                    let value = normalize_contact(value)?;
                    if contact_revision(&transaction, &value)?.is_none() {
                        return Err(Error::NotFound);
                    }
                    ("contact", value)
                }
                Member::Group(value) => {
                    check_name(value)?;
                    require_group(&transaction, value)?;
                    let would_cycle: bool = transaction.query_row(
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
            transaction.execute(
                "INSERT OR IGNORE INTO members VALUES (?1, ?2, ?3)",
                params![group, kind, value],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Removes exactly one direct membership from `group`, without deleting the
    /// contact, key pins, or nested group it refers to. A member reached only
    /// through a nested group is not a direct member. Returns [`Error::NotFound`]
    /// if no matching direct membership exists, including on repeat calls.
    pub fn remove_member(&mut self, group: &str, member: &Member) -> Result<()> {
        check_name(group)?;
        let (kind, value) = match member {
            Member::Contact(name) => ("contact", normalize_contact(name)?),
            Member::Group(name) => {
                check_name(name)?;
                ("group", name.clone())
            }
            Member::Key(key) => ("key", key.as_str().to_owned()),
        };
        let removed = self.database.execute(
            "DELETE FROM members WHERE parent = ?1 AND kind = ?2 AND value = ?3",
            params![group, kind, value],
        )?;
        if removed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    /// Resolves groups and contacts offline against one database snapshot.
    /// Returns distinct recipients sorted by canonical key. Missing contacts,
    /// empty groups (even nested ones), or overlarge graphs fail closed.
    pub fn resolve(&self, members: &[Member]) -> Result<Vec<Recipient>> {
        if members.is_empty() {
            return Err(Error::NoKeys);
        }
        let transaction = self.database.unchecked_transaction()?;
        let mut resolver = Resolver {
            database: &transaction,
            keys: BTreeMap::new(),
            active_groups: BTreeSet::new(),
            resolved_groups: BTreeSet::new(),
            resolved_contacts: BTreeSet::new(),
            steps: 0,
        };
        for member in members {
            resolver.visit(member, 0)?;
        }
        let keys = resolver.keys.into_values().collect();
        transaction.commit()?;
        Ok(keys)
    }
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
        "INSERT OR IGNORE INTO contacts VALUES (?1, 1, unixepoch())",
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

struct Resolver<'a> {
    database: &'a Connection,
    keys: BTreeMap<String, Recipient>,
    active_groups: BTreeSet<String>,
    resolved_groups: BTreeSet<String>,
    resolved_contacts: BTreeSet<String>,
    steps: usize,
}

impl Resolver<'_> {
    fn insert(&mut self, key: &Recipient) -> Result<()> {
        self.keys
            .entry(key.as_str().to_owned())
            .or_insert_with(|| key.clone());
        if self.keys.len() > MAX_RECIPIENTS {
            return Err(Error::Limit);
        }
        Ok(())
    }

    fn visit(&mut self, member: &Member, depth: usize) -> Result<()> {
        self.steps += 1;
        if self.steps > MAX_RESOLUTION_STEPS || depth > MAX_GROUP_DEPTH {
            return Err(Error::Limit);
        }
        match member {
            Member::Key(key) => self.insert(key)?,
            Member::Contact(name) => {
                let name = normalize_contact(name)?;
                if !self.resolved_contacts.contains(&name) {
                    let keys = pinned_keys(self.database, &name)?;
                    if keys.is_empty() {
                        return Err(Error::NotFound);
                    }
                    for key in &keys {
                        self.insert(key)?;
                    }
                    self.resolved_contacts.insert(name);
                }
            }
            Member::Group(name) => {
                check_name(name)?;
                if self.resolved_groups.contains(name) {
                    return Ok(());
                }
                if !self.active_groups.insert(name.clone()) {
                    return Err(Error::GroupCycle);
                }
                let members = group_members(self.database, name)?;
                if members.is_empty() {
                    return Err(Error::EmptyGroup);
                }
                for nested in &members {
                    self.visit(nested, depth + 1)?;
                }
                self.active_groups.remove(name);
                self.resolved_groups.insert(name.clone());
            }
        }
        Ok(())
    }
}
