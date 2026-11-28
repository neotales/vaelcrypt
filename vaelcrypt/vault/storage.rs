use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::fd::AsRawFd,
    os::unix::ffi::OsStrExt,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, config::DbConfig, limits::Limit};

use super::{
    Error, Result,
    crypto::{Header, OVERHEAD},
};

pub(crate) const PROFILE_DB: &str = "vault.sqlite";
const PROFILE_PIN: &str = "vault.id";
const PIN_MAGIC: &[u8; 8] = b"VCPIN\x01\0\0";

pub(crate) const MAX_FIELD: usize = 256 * 1024;
pub(crate) const MAX_ROWS: i64 = 256;
const PAGE_SIZE: u32 = 4096;
const MAX_PAGES: u32 = 20_480;
const MAX_FILE: u64 = PAGE_SIZE as u64 * MAX_PAGES as u64;
// One DELETE-mode rollback journal; no WAL, attached DBs or disk temp tables.
const MAX_JOURNAL: u64 = 2 * MAX_FILE;
const META: &str = "CREATE TABLE vault_header (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), envelope BLOB NOT NULL, inventory BLOB NOT NULL) STRICT";
const FIELDS: &str = "CREATE TABLE secret_fields (record BLOB PRIMARY KEY NOT NULL CHECK (length(record) = 16), kind INTEGER NOT NULL CHECK (kind IN (1, 5)), revision BLOB NOT NULL CHECK (length(revision) = 16), sealed BLOB NOT NULL) STRICT, WITHOUT ROWID";

/// Validate an existing profile/output parent without canonicalizing unsafe components away.
pub(crate) fn private_dir(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(Error::PrivatePath);
    }
    let uid = rustix::process::geteuid().as_raw();
    let mut dir = PathBuf::new();
    for component in path.components() {
        dir.push(component.as_os_str());
        // Reconstruct each prefix so a trailing slash or "/." cannot turn
        // symlink_metadata into a dereference of a symlink to a directory.
        let info = fs::symlink_metadata(&dir)?;
        if !info.is_dir()
            || !matches!(info.uid(), 0) && info.uid() != uid
            || info.mode() & 0o022 != 0
        {
            return Err(Error::PrivatePath);
        }
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&dir)?;
        let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: the output points to writable storage and is read only on success.
        if unsafe { libc::fstatfs(handle.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: fstatfs succeeded.
        let kind = unsafe { filesystem.assume_init() }.f_type as u32;
        if !matches!(kind, 0xef53 | 0x58465342 | 0x9123683e | 0x794c7630) {
            // Deliberately refuse tmpfs, network filesystems and unknown types.
            return Err(Error::Filesystem);
        }
    }
    let metadata = fs::symlink_metadata(dir)?;
    if metadata.uid() != uid || metadata.mode() & 0o777 != 0o700 {
        return Err(Error::PrivatePath);
    }
    Ok(())
}

pub(crate) fn parent(path: &Path) -> Result<&Path> {
    let name = path
        .as_os_str()
        .as_bytes()
        .rsplit(|byte| *byte == b'/')
        .next();
    if matches!(name, None | Some(b"" | b"." | b"..")) {
        return Err(Error::PrivatePath);
    }
    let parent = path.parent().ok_or(Error::PrivatePath)?;
    private_dir(parent)?;
    Ok(parent)
}

/// Open an owned, single-link 0600 identity without following the final path component.
pub(crate) fn private_input(path: &Path) -> Result<File> {
    parent(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    check_metadata(&file.metadata()?)?;
    Ok(file)
}

fn check_metadata(info: &fs::Metadata) -> Result<()> {
    if !info.is_file()
        || info.uid() != rustix::process::geteuid().as_raw()
        || info.permissions().mode() & 0o777 != 0o600
        || info.nlink() != 1
    {
        return Err(Error::PrivatePath);
    }
    Ok(())
}

pub(crate) fn sidecars(path: &Path) -> Result<()> {
    let [wal, shm, journal] = sidecar_paths(path);
    for forbidden in [wal, shm] {
        if !matches!(absent(&forbidden), Ok(())) {
            return Err(Error::Format);
        }
    }
    match fs::symlink_metadata(journal) {
        Ok(info) => {
            check_metadata(&info)?;
            if info.len() > MAX_JOURNAL {
                return Err(Error::Limit);
            }
            Err(Error::JournalPresent)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn no_sidecars(path: &Path) -> Result<()> {
    for sidecar in sidecar_paths(path) {
        absent(&sidecar)?;
    }
    Ok(())
}

fn sidecar_paths(path: &Path) -> [std::path::PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        name.into()
    })
}

pub(crate) fn absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(Error::AlreadyExists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Reserve SQLite's sidecar namespace for all new backups, not only for the
/// currently selected copy. Existing backups need not have this suffix.
pub(super) fn backup_destination(path: &Path) -> Result<()> {
    parent(path)?;
    // None of -wal, -shm or -journal can alias a name ending in .sqlite,
    // including on case-folded directories. No source path comparison is needed.
    if !path
        .file_name()
        .is_some_and(|name| name.as_bytes().ends_with(b".sqlite"))
    {
        return Err(Error::BackupName);
    }
    absent(path)?;
    no_sidecars(path)
}

/// Hold one cooperating invocation's exclusive locks for its whole lifetime, including
/// prompts and callbacks. Backups may share a parent but may not live inside the profile.
pub(super) fn lock_directories(profile: &Path, backups: &[&Path]) -> Result<Vec<File>> {
    private_dir(profile)?;
    let mut locked = HashSet::new();
    let mut guards = Vec::with_capacity(1 + backups.len());
    let profile_id = metadata_id(&fs::symlink_metadata(profile)?);
    let mut directories = vec![profile];
    for backup in backups {
        let dir = parent(backup)?;
        if within_directory(dir, profile_id)? {
            return Err(Error::BackupLocation);
        }
        directories.push(dir);
    }
    for dir in directories {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)?;
        if locked.insert(metadata_id(&file.metadata()?)) {
            file.try_lock().map_err(|error| match error {
                std::fs::TryLockError::WouldBlock => Error::Busy,
                std::fs::TryLockError::Error(error) => error.into(),
            })?;
            guards.push(file);
        }
    }
    Ok(guards)
}

fn metadata_id(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

fn within_directory(dir: &Path, id: (u64, u64)) -> Result<bool> {
    for ancestor in dir.ancestors() {
        if metadata_id(&fs::symlink_metadata(ancestor)?) == id {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Exclude the live profile tree and the selected backup's containing directory.
/// Reserving the entire immediate backup directory also covers filesystem name
/// aliases for SQLite sidecars without guessing a filesystem's case-fold rules.
pub(super) fn decrypted_output(path: &Path, profile: &Path, backup: &Path) -> Result<()> {
    let dir = parent(path)?;
    let backup_dir = backup.parent().ok_or(Error::PrivatePath)?;
    if within_directory(dir, metadata_id(&fs::symlink_metadata(profile)?))?
        || metadata_id(&fs::symlink_metadata(dir)?)
            == metadata_id(&fs::symlink_metadata(backup_dir)?)
    {
        return Err(Error::OutputLocation);
    }
    absent(path)
}

/// Open an existing snapshot read-only, or an existing writable live DB or stage.
/// `stage` is allowed to be empty; a missing file is never created by SQLite.
pub(crate) fn connect(path: &Path, writable: bool, stage: bool) -> Result<Connection> {
    check_database(path, stage)?;
    let conn = Connection::open_with_flags(
        path,
        (if writable {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        }) | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    if !conn.query_row(
        "SELECT sqlite_compileoption_used('OMIT_LOAD_EXTENSION')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(Error::Format);
    }
    conn.busy_timeout(Duration::from_millis(250))?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, (MAX_FIELD + 4096) as i32)?;
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    for (config, value) in [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
    ] {
        conn.set_db_config(config, value)?;
    }
    conn.execute_batch(
        "PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL; PRAGMA cache_size=-4096; PRAGMA cache_spill=OFF;",
    )?;
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    let page_size: u32 = conn.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    if mode != "delete" || page_size != PAGE_SIZE {
        return Err(Error::Format);
    }
    set_page_budget(&conn, MAX_PAGES)?;
    Ok(conn)
}

fn set_page_budget(conn: &Connection, max_pages: u32) -> Result<()> {
    let limit: u32 = conn.query_row(&format!("PRAGMA max_page_count={max_pages}"), [], |row| {
        row.get(0)
    })?;
    if limit != max_pages {
        return Err(Error::Limit);
    }
    Ok(())
}

pub(crate) fn check_database(path: &Path, allow_empty: bool) -> Result<()> {
    parent(path)?;
    sidecars(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    check_metadata(&info)?;
    if info.len() > MAX_FILE {
        return Err(Error::Limit);
    }
    if allow_empty && info.len() == 0 {
        return Ok(());
    }
    let mut prefix = [0; 20];
    file.read_exact(&mut prefix)
        .map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => Error::Format,
            _ => error.into(),
        })?;
    if &prefix[..16] != b"SQLite format 3\0" || prefix[16..20] != [0x10, 0, 1, 1] {
        return Err(Error::Format);
    }
    Ok(())
}

pub(super) fn initialise(conn: &Connection, envelope: &Header, inventory: &[u8]) -> Result<()> {
    conn.execute_batch(&format!("{META}; {FIELDS};"))?;
    conn.execute(
        "INSERT INTO vault_header(singleton, envelope, inventory) VALUES (1, ?1, ?2)",
        [envelope.bytes(), inventory],
    )?;
    Ok(())
}

pub(super) fn header(conn: &Connection) -> Result<(Header, [u8; OVERHEAD])> {
    let mut statement = conn.prepare("SELECT sql FROM main.sqlite_schema ORDER BY name LIMIT 3")?;
    let mut rows = statement.query([])?;
    for sql in [FIELDS, META] {
        if rows.next()?.ok_or(Error::Format)?.get_ref(0)?.as_str().ok() != Some(sql) {
            return Err(Error::Format);
        }
    }
    if rows.next()?.is_some() {
        return Err(Error::Format);
    }
    let mut statement =
        conn.prepare("SELECT singleton, envelope, inventory FROM vault_header LIMIT 2")?;
    let mut rows = statement.query([])?;
    let row = rows.next()?.ok_or(Error::Format)?;
    if row.get::<_, i64>(0)? != 1 {
        return Err(Error::Format);
    }
    let header = Header::parse(row.get_ref(1)?.as_blob().map_err(|_| Error::Format)?)?;
    let inventory = row.get(2).map_err(|_| Error::Format)?;
    if rows.next()?.is_some() {
        return Err(Error::Format);
    }
    Ok((header, inventory))
}

pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub(crate) fn publish(file: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    file.as_file().sync_all()?;
    file.persist_noclobber(path).map_err(|error| error.error)?;
    sync_dir(parent(path)?).map_err(|_| Error::DurabilityUnknown)
}

pub(crate) fn profile_destination(dir: &Path) -> Result<std::path::PathBuf> {
    private_dir(dir)?;
    absent(&dir.join(PROFILE_PIN))?;
    let path = dir.join(PROFILE_DB);
    absent(&path)?;
    no_sidecars(&path)?;
    if fs::read_dir(dir)?.next().transpose()?.is_some() {
        return Err(Error::ProfileNotEmpty);
    }
    Ok(path)
}

pub(crate) fn write_pin(dir: &Path, id: [u8; 16]) -> Result<()> {
    let mut stage = tempfile::NamedTempFile::new_in(dir)?;
    stage.write_all(PIN_MAGIC)?;
    stage.write_all(&id)?;
    publish(stage, &dir.join(PROFILE_PIN))
}

pub(crate) fn read_pin(dir: &Path) -> Result<[u8; 16]> {
    private_dir(dir)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(PROFILE_PIN))?;
    let info = file.metadata()?;
    check_metadata(&info)?;
    if info.len() != 24 {
        return Err(Error::Format);
    }
    let mut pin = [0; 24];
    file.read_exact(&mut pin)?;
    if &pin[..8] != PIN_MAGIC {
        return Err(Error::Format);
    }
    Ok(pin[8..].try_into().expect("fixed profile pin"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exact engine quota behavior with a small page count, without a large fixture.
    #[test]
    fn sqlite_page_budget_rejects_growth_before_commit() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE test (value BLOB);")
            .unwrap();
        set_page_budget(&conn, 4).unwrap();
        let error = conn
            .execute("INSERT INTO test VALUES (zeroblob(32768))", [])
            .unwrap_err();
        assert!(matches!(Error::from(error), Error::Limit));
        let count: i64 = conn
            .query_row("SELECT count(*) FROM test", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }
}
