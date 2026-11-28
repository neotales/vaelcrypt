use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

use rusqlite::{Connection, params};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{Error, Id, Result, crypto, identity, storage};

/// Owned only within one foreground invocation; the backing allocation wipes on drop.
pub(super) type Secret = Zeroizing<Vec<u8>>;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Kind {
    OpenSsh = 1,
    Age = 5,
}

impl Kind {
    fn from_db(value: i64) -> Result<Self> {
        match value {
            1 => Ok(Self::OpenSsh),
            5 => Ok(Self::Age),
            _ => Err(Error::Format),
        }
    }

    fn aad(self, header: &crypto::Header, record: Id, revision: Id) -> Vec<u8> {
        let mut aad = header.aad(b"field\0");
        aad.extend_from_slice(&record);
        aad.push(self as u8);
        aad.extend_from_slice(match self {
            Self::OpenSsh => b"ssh-key\0",
            Self::Age => b"age-x25519-key\0",
        });
        aad.extend_from_slice(&revision);
        aad
    }
}

struct Row {
    record: Id,
    kind: Kind,
    revision: Id,
    sealed: Vec<u8>,
}

impl Row {
    fn encrypt(
        vault: &Unlocked,
        record: Id,
        kind: Kind,
        revision: Id,
        bytes: &[u8],
    ) -> Result<Self> {
        let sealed = crypto::seal(
            &vault.key,
            &kind.aad(&vault.header, record, revision),
            bytes,
        )?;
        Ok(Self {
            record,
            kind,
            revision,
            sealed,
        })
    }

    fn decrypt(&self, vault: &Unlocked) -> Result<Secret> {
        let bytes = crypto::unseal(
            &vault.key,
            &self.kind.aad(&vault.header, self.record, self.revision),
            &self.sealed,
        )?;
        if identity::kind(&bytes)? != self.kind {
            return Err(Error::Identity);
        }
        Ok(bytes)
    }

    fn insert(&self, db: &Connection) -> Result<()> {
        db.execute(
            "INSERT INTO secret_fields VALUES (?1, ?2, ?3, ?4)",
            params![self.record, self.kind as u8, self.revision, self.sealed],
        )?;
        Ok(())
    }
}

struct Image {
    header: crypto::Header,
    inventory: [u8; crypto::OVERHEAD],
    rows: Vec<Row>,
}

fn inventory_aad(header: &crypto::Header, rows: &[Row]) -> Vec<u8> {
    // The header and each tuple are fixed-width. Sorting by record ID gives one
    // encoding per inventory, and the AAD length binds the count, including zero.
    let mut aad = b"snapshot-inventory\0".to_vec();
    aad.extend_from_slice(header.bytes());
    for row in rows {
        aad.extend_from_slice(&row.record);
        aad.push(row.kind as u8);
        aad.extend_from_slice(&row.revision);
    }
    aad
}

impl Image {
    fn read(db: &mut Connection, expected: Id) -> Result<Self> {
        let tx = db.transaction()?;
        let (header, inventory) = storage::header(&tx)?;
        if header.uuid() != expected {
            return Err(Error::VaultMismatch);
        }
        let mut statement = tx.prepare(
            "SELECT record, kind, revision, sealed FROM secret_fields ORDER BY record LIMIT ?1",
        )?;
        let mut rows = statement.query([storage::MAX_ROWS + 1])?;
        let mut fields = Vec::new();
        while let Some(row) = rows.next()? {
            if fields.len() == storage::MAX_ROWS as usize {
                return Err(Error::Limit);
            }
            let sealed: Vec<u8> = row.get(3)?;
            if !(crypto::OVERHEAD..=storage::MAX_FIELD + crypto::OVERHEAD).contains(&sealed.len()) {
                return Err(Error::Format);
            }
            fields.push(Row {
                record: row.get(0)?,
                kind: Kind::from_db(row.get(1)?)?,
                revision: row.get(2)?,
                sealed,
            });
        }
        Ok(Self {
            header,
            inventory,
            rows: fields,
        })
    }

    fn unlock(self, password: &[u8]) -> Result<Unlocked> {
        let key = self.header.unlock(password, || Ok(()))?;
        crypto::unseal(
            &key,
            &inventory_aad(&self.header, &self.rows),
            &self.inventory,
        )
        .map_err(|_| Error::Inventory)?;
        Ok(Unlocked {
            header: self.header,
            key,
            rows: self.rows,
        })
    }
}

/// Validate paths and pins before prompting. The caller holds the directory locks for
/// the enclosing operation; this type cannot outlive that private CLI call site.
pub(super) struct Existing {
    db: Connection,
    image: Image,
}

impl Existing {
    pub(super) fn profile(dir: &Path, writable: bool) -> Result<Self> {
        let expected = storage::read_pin(dir).map_err(|error| match error {
            Error::Io(io::ErrorKind::NotFound) => Error::MissingPin,
            other => other,
        })?;
        let path = dir.join(storage::PROFILE_DB);
        Self::open(&path, expected, writable).map_err(|error| match error {
            Error::Io(io::ErrorKind::NotFound) => Error::PinnedDatabaseMissing,
            other => other,
        })
    }

    pub(super) fn backup(path: &Path, expected: Id) -> Result<Self> {
        Self::open(path, expected, false)
    }

    fn open(path: &Path, expected: Id, writable: bool) -> Result<Self> {
        let mut db = storage::connect(path, writable, false)?;
        let image = Image::read(&mut db, expected)?;
        Ok(Self { db, image })
    }

    /// Gather the password after checking both pinned inputs. All cleartext copies
    /// and DEKs live only through this call. There is no resumable unlock state.
    pub(super) fn with_matching_backup(
        self,
        backup: Self,
        ask: impl FnOnce() -> Result<Secret>,
        use_profile: impl FnOnce(Profile, Secret) -> Result<()>,
    ) -> Result<()> {
        let password = ask()?;
        let live = self.image.unlock(&password)?;
        live.verify_matches(&backup.image.unlock(&password)?)?;
        use_profile(Profile { db: self.db, live }, password)
    }
}

struct Unlocked {
    header: crypto::Header,
    key: crypto::Key,
    rows: Vec<Row>,
}

impl Unlocked {
    fn empty(password: &[u8]) -> Result<Self> {
        let key = crypto::random_key()?;
        let header = crypto::Header::create(crypto::random()?, &key, password, || Ok(()))?;
        Ok(Self {
            header,
            key,
            rows: Vec::new(),
        })
    }

    fn verify_matches(&self, backup: &Self) -> Result<()> {
        if self.rows.len() != backup.rows.len() {
            return Err(Error::BackupMismatch);
        }
        for (current, copy) in self.rows.iter().zip(&backup.rows) {
            if (current.record, current.kind, current.revision)
                != (copy.record, copy.kind, copy.revision)
                || !bool::from(current.decrypt(self)?.ct_eq(&copy.decrypt(backup)?))
            {
                return Err(Error::BackupMismatch);
            }
        }
        Ok(())
    }

    fn seal_inventory(&self) -> Result<Vec<u8>> {
        crypto::seal(&self.key, &inventory_aad(&self.header, &self.rows), &[])
    }

    fn reseal(&self, password: &[u8]) -> Result<Self> {
        let mut fresh = Self::empty(password)?;
        for row in &self.rows {
            fresh.rows.push(Row::encrypt(
                &fresh,
                row.record,
                row.kind,
                row.revision,
                &row.decrypt(self)?,
            )?);
        }
        Ok(fresh)
    }

    fn stage(&self, path: &Path) -> Result<tempfile::NamedTempFile> {
        let parent = storage::parent(path)?;
        storage::absent(path)?;
        storage::no_sidecars(path)?;
        let stage = tempfile::NamedTempFile::new_in(parent)?;
        {
            let mut db = storage::connect(stage.path(), true, true)?;
            let tx = db.transaction()?;
            storage::initialise(&tx, &self.header, &self.seal_inventory()?)?;
            for row in &self.rows {
                row.insert(&tx)?;
            }
            tx.commit()?;
        }
        Ok(stage)
    }

    /// Publish a fresh, durable encrypted snapshot without overwrite, then reopen and
    /// authenticate every field, comparing it with the intended snapshot.
    fn backup(&self, path: &Path, password: &[u8]) -> Result<Id> {
        let fresh = self.reseal(password)?;
        let expected = fresh.header.uuid();
        let stage = fresh.stage(path)?;
        drop(fresh);
        storage::backup_destination(path)?;
        storage::publish(stage, path)?;
        let copy = Existing::backup(path, expected)?.image.unlock(password)?;
        self.verify_matches(&copy)?;
        Ok(expected)
    }
}

/// Explicit setup target. Paths are validated before the password prompt;
/// the independently pinned ID is synced before the DB is ever published.
pub(super) struct ProfileSetup<'a> {
    dir: &'a Path,
}

impl<'a> ProfileSetup<'a> {
    pub(super) fn new(dir: &'a Path) -> Result<Self> {
        storage::profile_destination(dir)?;
        Ok(Self { dir })
    }

    pub(super) fn init(
        self,
        backup: &Path,
        ask: impl FnOnce() -> Result<Secret>,
        receipt: impl FnOnce(Id) -> Result<()>,
    ) -> Result<()> {
        let password = ask()?;
        let live = Unlocked::empty(&password)?;
        receipt(live.backup(backup, &password)?)?;
        self.publish(&live)
    }

    pub(super) fn restore(
        self,
        backup: Existing,
        ask: impl FnOnce() -> Result<Secret>,
    ) -> Result<()> {
        let password = ask()?;
        self.publish(&backup.image.unlock(&password)?.reseal(&password)?)
    }

    fn publish(self, live: &Unlocked) -> Result<()> {
        let path = storage::profile_destination(self.dir)?;
        let stage = live.stage(&path)?;
        storage::write_pin(self.dir, live.header.uuid())?;
        storage::publish(stage, &path)
    }
}

/// A scoped, authenticated profile whose backup matched at invocation admission.
pub(super) struct Profile {
    db: Connection,
    live: Unlocked,
}

impl Profile {
    /// Iterate authenticated opaque IDs in byte order; no plaintext is returned.
    pub(super) fn records(&self) -> impl Iterator<Item = Id> + '_ {
        self.live.rows.iter().map(|row| row.record)
    }

    /// Borrow authenticated plaintext only during this synchronous call.
    pub(super) fn with_identity(
        &self,
        record: Id,
        use_key: impl FnOnce(Kind, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let row = self
            .live
            .rows
            .binary_search_by_key(&record, |row| row.record)
            .ok()
            .map(|index| &self.live.rows[index])
            .ok_or(Error::MissingRecord)?;
        use_key(row.kind, &row.decrypt(&self.live)?)
    }

    pub(super) fn export(&self, path: &Path, password: &[u8]) -> Result<Id> {
        self.live.backup(path, password)
    }

    /// Publish and read back a complete prospective encrypted backup before opening
    /// the live write transaction. A failed receipt also leaves the live DB unchanged.
    pub(super) fn import(
        mut self,
        file: File,
        backup: &Path,
        password: &[u8],
        receipt: impl FnOnce(Id) -> Result<()>,
    ) -> Result<Id> {
        if self.live.rows.len() == storage::MAX_ROWS as usize {
            return Err(Error::Limit);
        }
        let bytes = read_identity(file)?;
        let (kind, bytes) = identity::normalize(bytes)?;
        let id = crypto::random()?;
        let revision = crypto::random()?;
        let row = Row::encrypt(&self.live, id, kind, revision, &bytes)?;
        drop(bytes);
        let index = self
            .live
            .rows
            .binary_search_by_key(&id, |row| row.record)
            .err()
            .ok_or(Error::Entropy)?;
        self.live.rows.insert(index, row);
        receipt(self.export(backup, password)?)?;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if storage::header(&tx)?.0 != self.live.header {
            return Err(Error::VaultMismatch);
        }
        self.live.rows[index].insert(&tx)?;
        tx.execute(
            "UPDATE vault_header SET inventory = ?1 WHERE singleton = 1",
            [self.live.seal_inventory()?],
        )?;
        tx.commit()?;
        Ok(id)
    }
}

fn read_identity(mut file: File) -> Result<Secret> {
    let mut bytes = Zeroizing::new(vec![0; storage::MAX_FIELD + 1]);
    let mut remainder = bytes.as_mut_slice();
    let mut size = 0;
    while !remainder.is_empty() {
        match file.read(remainder) {
            Ok(0) => break,
            Ok(read) => {
                size += read;
                remainder = &mut remainder[read..];
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    if size > storage::MAX_FIELD {
        return Err(Error::Limit);
    }
    bytes.truncate(size);
    Ok(bytes)
}
