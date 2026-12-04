//! Flat, local ciphertext inventory. Reads bounded format markers, never payloads.

use crate::{
    filter::Filter,
    model::{Mode, Page, State},
};
use cap_fs_ext::{DirExt, FollowSymlinks, MetadataExt, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, DirBuilder, File, Metadata, OpenOptions},
    time::SystemTime,
};
use rune::{FileDialogOptions, TextEdit, Tx};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const ARCHIVE: &str = "archive.zip";
const PASSWORD: &str = "password.age";
const SCAN_LIMIT: usize = 16_384;
#[derive(Debug)]
struct InsideLibrary;

impl std::fmt::Display for InsideLibrary {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("destination is inside Documents")
    }
}

impl std::error::Error for InsideLibrary {}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Age,
    ArchiveHint,
    Zip,
    Delivery,
}

impl Kind {
    /// Describes what the bounded probe found, not a guarantee of decryptability.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Age => "age marker · contents unknown",
            Self::ArchiveHint => "age marker · TAR filename hint",
            Self::Zip => "ZIP · encrypted first entry",
            Self::Delivery => "ZIP delivery · ZIP and age markers",
        }
    }

    /// Only age ciphertext can be handed to Rune's decrypt/extract queue.
    pub(crate) fn is_age(self) -> bool {
        matches!(self, Self::Age | Self::ArchiveHint)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Object(u64, u64);

impl Object {
    fn of(meta: &Metadata) -> Self {
        Self(meta.dev(), meta.ino())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    object: Object,
    length: u64,
    modified: SystemTime,
}

impl Stamp {
    fn of(meta: &Metadata) -> io::Result<Self> {
        Ok(Self {
            object: Object::of(meta),
            length: meta.len(),
            modified: meta.modified()?,
        })
    }
}

/// Identifies an age document and its original root by native filesystem identity.
#[derive(Clone)]
pub(crate) struct DocumentSource {
    root: PathBuf,
    root_object: Object,
    name: OsString,
    stamp: Stamp,
}

impl DocumentSource {
    /// Open the same regular document for the worker or refuse a stale or linked source.
    pub(crate) fn open(&self) -> io::Result<std::fs::File> {
        let directory = open_root(&self.root, false)?;
        if Object::of(&directory.dir_metadata()?) != self.root_object {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let file = regular(&directory, &self.name)?;
        if Stamp::of(&file.metadata()?)? != self.stamp {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(file.into_std())
    }

    /// Permit plaintext output only to an existing, separate directory.
    pub(crate) fn permits_destination(&self, destination: &Path) -> bool {
        destination
            .parent()
            .is_some_and(|parent| open_path(parent, false, Some(self.root_object)).is_ok())
    }

    fn matches_queued_source(&self, path: &Path) -> bool {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return false;
        };
        open_root(parent, false)
            .and_then(|dir| dir.symlink_metadata(name))
            .is_ok_and(|meta| {
                !linked(&meta) && meta.is_file() && Object::of(&meta) == self.stamp.object
            })
    }
}

pub(crate) struct Document {
    pub(crate) name: OsString,
    pub(crate) label: String,
    pub(crate) kind: Kind,
    stamp: Stamp,
}

pub(crate) struct Inventory {
    pub(crate) rows: Vec<Document>,
    pub(crate) skipped: usize,
    pub(crate) incomplete: usize,
    pub(crate) unreadable: usize,
    pub(crate) limited: bool,
    root_object: Object,
}

pub(crate) struct Documents {
    pub(crate) native_root: Option<PathBuf>,
    pub(crate) root: Option<PathBuf>,
    pub(crate) inventory: Option<Inventory>,
    pub(crate) revision: u64,
    pub(crate) loading: bool,
    scan_cancel: Option<Arc<AtomicBool>>,
    pub(crate) problem: Option<io::ErrorKind>,
    pub(crate) notice: Option<&'static str>,
    pub(crate) search: TextEdit,
    pub(crate) filter: Filter,
    pub(crate) detail: Option<usize>,
}

impl Default for Documents {
    fn default() -> Self {
        let native_root = default_root();
        Self {
            root: native_root.clone(),
            native_root,
            inventory: None,
            revision: 0,
            loading: false,
            scan_cancel: None,
            problem: None,
            notice: None,
            search: TextEdit::new(""),
            filter: Filter::default(),
            detail: None,
        }
    }
}

fn default_root() -> Option<PathBuf> {
    let dirs = directories::ProjectDirs::from("", "", "vaelcrypt")?;
    let root = dirs.data_local_dir().join("docs");
    root.is_absolute().then_some(root)
}

fn open_root(path: &Path, create: bool) -> io::Result<Dir> {
    open_path(path, create, None)
}

fn open_path(path: &Path, create: bool, excluded: Option<Object>) -> io::Result<Dir> {
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut anchor = PathBuf::new();
    let mut parts = path.components().peekable();
    #[cfg(windows)]
    if let Some(Component::Prefix(prefix)) = parts.peek().copied() {
        // Reject UNC, device namespaces and relative drive paths. This is
        // namespace syntax, not a claim that each drive-letter volume is local.
        if !matches!(
            prefix.kind(),
            std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)
        ) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        anchor.push(prefix.as_os_str());
        parts.next();
    }
    let Some(Component::RootDir) = parts.next() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    anchor.push(Path::new(std::path::MAIN_SEPARATOR_STR));
    if parts
        .clone()
        .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut dir = Dir::open_ambient_dir(anchor, ambient_authority())?;
    for part in parts.map(Some).chain([None]) {
        if let Some(excluded) = excluded
            && Object::of(&dir.dir_metadata()?) == excluded
        {
            return Err(io::Error::other(InsideLibrary));
        }
        let Some(part) = part else { break };
        let name = part.as_os_str();
        dir = match child_dir(&dir, name) {
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                #[cfg(unix)]
                let options = {
                    use cap_std::fs::DirBuilderExt;
                    let mut options = DirBuilder::new();
                    options.mode(0o700);
                    options
                };
                #[cfg(not(unix))]
                let options = DirBuilder::new();
                match dir.create_dir_with(name, &options) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
                child_dir(&dir, name)?
            }
            result => result?,
        };
    }
    Ok(dir)
}

/// Identify plaintext output aimed into the active library even for ordinary Queue entries.
pub(crate) fn targets_library(root: &Path, destination: &Path) -> bool {
    if destination.starts_with(root) {
        return true;
    }
    let Some(parent) = destination.parent() else {
        return false;
    };
    open_root(root, false)
        .and_then(|dir| dir.dir_metadata())
        .is_ok_and(|meta| {
            open_path(parent, false, Some(Object::of(&meta))).is_err_and(|error| {
                error
                    .get_ref()
                    .is_some_and(|reason| reason.is::<InsideLibrary>())
            })
        })
}

fn linked(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt as _;
        // Reject all reparse points, including junctions and offline placeholders.
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.is_symlink()
    }
}

fn child_dir(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    let before = parent.symlink_metadata(name)?;
    if linked(&before) || !before.is_dir() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let dir = parent.open_dir_nofollow(name)?;
    let after = dir.dir_metadata()?;
    if linked(&after) || Object::of(&before) != Object::of(&after) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(dir)
}

fn regular(dir: &Dir, name: &OsStr) -> io::Result<File> {
    let before = dir.symlink_metadata(name)?;
    if linked(&before) || !before.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = dir.open_with(name, &options)?;
    let after = file.metadata()?;
    if linked(&after) || !after.is_file() || Object::of(&before) != Object::of(&after) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

fn age_header(file: &mut File) -> io::Result<bool> {
    let mut marker = [0; 34];
    let mut n = 0;
    while n < marker.len() {
        match file.read(&mut marker[n..]) {
            Ok(0) => break,
            Ok(read) => n += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(marker[..n].starts_with(b"age-encryption.org/v1\n")
        || marker[..n].starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"))
}

fn zip_header(file: &mut File) -> io::Result<bool> {
    let mut marker = [0; 30];
    if let Err(error) = file.read_exact(&mut marker) {
        return if error.kind() == io::ErrorKind::UnexpectedEof {
            Ok(false)
        } else {
            Err(error)
        };
    }
    // Flags of the first local ZIP entry. Does not assert that other entries
    // are encrypted, that the directory is valid, or that archive and key match.
    Ok(marker.starts_with(b"PK\x03\x04") && marker[6] & 1 != 0)
}

fn delivery(parent: &Dir, name: &OsStr) -> io::Result<Option<Stamp>> {
    let dir = child_dir(parent, name)?;
    let (zip, password) = (
        dir.symlink_metadata(ARCHIVE),
        dir.symlink_metadata(PASSWORD),
    );
    if matches!(&zip, Err(error) if error.kind() == io::ErrorKind::NotFound)
        && matches!(&password, Err(error) if error.kind() == io::ErrorKind::NotFound)
    {
        return Ok(None);
    }
    if zip.is_err() || password.is_err() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Never iterate subdirectories or follow links; inspect only the two
    // expected names. Do not accept lookalike pairs with missing/wrong headers.
    if !delivery_headers(&dir)? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(Stamp::of(&dir.dir_metadata()?)?))
}

fn delivery_headers(dir: &Dir) -> io::Result<bool> {
    Ok(zip_header(&mut regular(dir, OsStr::new(ARCHIVE))?)?
        && age_header(&mut regular(dir, OsStr::new(PASSWORD))?)?)
}

fn classify(dir: &Dir, name: &OsStr) -> io::Result<Option<(Kind, Stamp)>> {
    let name_lower = name.to_string_lossy().to_ascii_lowercase();
    let mut file =
        if name_lower.ends_with(".age") || name_lower.ends_with(".zip") || is_tar(&name_lower) {
            regular(dir, name)?
        } else {
            return Ok(None);
        };
    let kind = if age_header(&mut file)? {
        if is_tar(name_lower.strip_suffix(".age").unwrap_or(&name_lower)) {
            Kind::ArchiveHint
        } else {
            Kind::Age
        }
    } else if name_lower.ends_with(".zip") {
        file.seek(SeekFrom::Start(0))?;
        if !zip_header(&mut file)? {
            return Ok(None);
        }
        Kind::Zip
    } else {
        // Neither a plain TAR nor a compressed TAR is necessarily encrypted.
        return Ok(None);
    };
    Ok(Some((kind, Stamp::of(&file.metadata()?)?)))
}

fn is_tar(name: &str) -> bool {
    [
        ".tar", ".tar.zst", ".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tbz", ".tbz2", ".txz",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
}

fn scan_inventory(
    path: &Path,
    create: bool,
    stop: &AtomicBool,
    limit: usize,
) -> io::Result<Inventory> {
    if stop.load(Ordering::Relaxed) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let root = open_root(path, create)?;
    let root_meta = root.dir_metadata()?;
    let mut result = Inventory {
        rows: Vec::new(),
        skipped: 0,
        incomplete: 0,
        unreadable: 0,
        limited: false,
        root_object: Object::of(&root_meta),
    };
    for (index, entry) in root.entries()?.enumerate() {
        if stop.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if index == limit {
            result.limited = true;
            break;
        }
        let Ok(entry) = entry else {
            result.unreadable += 1;
            continue;
        };
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(".vaelcrypt-stage-") {
            result.skipped += 1;
            continue;
        }
        let Ok(metadata) = root.symlink_metadata(&name) else {
            result.unreadable += 1;
            continue;
        };
        let found = if linked(&metadata) {
            Ok(None)
        } else if metadata.is_dir() {
            match delivery(&root, &name) {
                Ok(value) => Ok(value.map(|stamp| (Kind::Delivery, stamp))),
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    result.incomplete += 1;
                    continue;
                }
                Err(error) => Err(error),
            }
        } else if metadata.is_file() {
            classify(&root, &name)
        } else {
            Ok(None)
        };
        match found {
            Ok(Some((kind, stamp))) => result.rows.push(Document {
                label: path_text(&name),
                name,
                kind,
                stamp,
            }),
            Ok(None) => result.skipped += 1,
            Err(_) => result.unreadable += 1,
        }
    }
    result.rows.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(result)
}

#[cfg(test)]
fn inventory(path: &Path, create: bool) -> io::Result<Inventory> {
    scan_inventory(path, create, &AtomicBool::new(false), SCAN_LIMIT)
}

/// Display a native path without conflating control characters or undecodable names.
pub(crate) fn path_text(path: &OsStr) -> String {
    let Some(text) = path.to_str() else {
        return format!("{path:?}");
    };
    let mut escaped = String::new();
    for ch in text.chars() {
        if ch == '\\'
            || ch == '"'
            || ch.is_control()
            || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            escaped.extend(ch.escape_default());
        } else {
            escaped.push(ch);
        }
    }
    escaped
}

impl State {
    /// Load once on entry. Later disk changes require an explicit refresh.
    pub(crate) fn open_documents(&mut self, tx: &mut Tx) {
        if self.documents.inventory.is_none() && self.documents.problem.is_none() {
            self.refresh_documents(tx);
        }
    }

    /// Refresh the flat list without touching the queue or writing to disk.
    pub(crate) fn refresh_documents(&mut self, _: &mut Tx) {
        self.scan_documents(false);
    }

    /// Create just the selected missing directory chain, with no link traversal.
    pub(crate) fn create_documents(&mut self, _: &mut Tx) {
        if self.documents.problem == Some(io::ErrorKind::NotFound) {
            self.scan_documents(true);
        }
    }

    fn scan_documents(&mut self, create: bool) {
        let docs = &mut self.documents;
        if docs.loading || self.page != Page::Documents {
            return;
        }
        let (Some(path), Some(handle)) = (docs.root.clone(), self.handle.clone()) else {
            return;
        };
        let revision = docs.revision.wrapping_add(1);
        docs.revision = revision;
        docs.loading = true;
        let stop = Arc::new(AtomicBool::new(false));
        docs.scan_cancel = Some(stop.clone());
        docs.notice = None;
        docs.detail = None;
        if std::thread::Builder::new()
            .name("ciphertext-inventory".into())
            .spawn(move || {
                let result = scan_inventory(&path, create, &stop, SCAN_LIMIT);
                handle.update(move |s, _| {
                    let docs = &mut s.documents;
                    docs.loading = false;
                    docs.scan_cancel = None;
                    if docs.revision != revision {
                        s.scan_documents(false);
                        return;
                    }
                    // A refresh may preserve the query, but never a stale row ID.
                    docs.revision = revision.wrapping_add(1);
                    match result {
                        Ok(inventory) => {
                            docs.inventory = Some(inventory);
                            docs.problem = None;
                        }
                        Err(error) => docs.problem = Some(error.kind()),
                    }
                });
            })
            .is_err()
        {
            docs.loading = false;
            docs.scan_cancel = None;
            docs.notice = Some("Couldn’t start the Documents worker. Refresh to try again.");
        }
    }

    /// Pick an existing folder for this session. Does not move or merge any files.
    pub(crate) fn choose_documents(&mut self, tx: &mut Tx) {
        if !self.editable() || self.page != Page::Documents {
            return;
        }
        self.dialog = true;
        tx.open_folder(
            FileDialogOptions {
                title: "Choose encrypted Documents location".into(),
                ..FileDialogOptions::default()
            },
            |s: &mut Self, result, _| {
                s.dialog = false;
                match result {
                    Ok(Some(path)) => {
                        let docs = &mut s.documents;
                        if let Some(stop) = &docs.scan_cancel {
                            stop.store(true, Ordering::Relaxed);
                        }
                        docs.revision = docs.revision.wrapping_add(1);
                        docs.root = Some(path);
                        docs.inventory = None;
                        docs.detail = None;
                        docs.problem = None;
                        s.scan_documents(false);
                    }
                    Err(_) => s.documents.notice = Some("Couldn’t open the folder chooser."),
                    Ok(None) => {}
                }
            },
        );
    }

    /// Hand the inspected path to the native file manager. The external
    /// manager receives a path, not the handle used for the local inspection.
    pub(crate) fn reveal_documents(&mut self, _: &mut Tx) {
        let docs = &mut self.documents;
        let (Some(path), Some(inventory)) = (&docs.root, &docs.inventory) else {
            return;
        };
        if docs.loading || docs.problem.is_some() || self.page != Page::Documents {
            return;
        }
        let same = open_root(path, false)
            .and_then(|dir| dir.dir_metadata())
            .is_ok_and(|meta| Object::of(&meta) == inventory.root_object);
        docs.notice = if !same {
            Some("The folder changed. Refresh before opening it.")
        } else if open::that_detached(path).is_err() {
            Some("Couldn’t ask the system to open the folder.")
        } else {
            None
        };
    }

    /// Place one inspected age file into the existing queue without starting work.
    pub(crate) fn queue_document(&mut self, archive: bool, tx: &mut Tx) {
        let docs = &self.documents;
        let (Some(root), Some(inventory), Some(i)) = (&docs.root, &docs.inventory, docs.detail)
        else {
            return;
        };
        if docs.loading
            || docs.problem.is_some()
            || self.page != Page::Documents
            || crate::filter::Pattern::parse(&docs.search.text).is_err()
            || !self.editable()
        {
            return;
        }
        let Some(row) = inventory.rows.get(i).filter(|row| row.kind.is_age()) else {
            return;
        };
        if !self.queue.is_empty() && (self.mode != Mode::Decrypt || self.archive != archive) {
            self.documents.notice = Some(
                "Queue uses a different operation. Keep it unchanged, or switch its mode yourself before adding this document.",
            );
            return;
        }
        let source = DocumentSource {
            root: root.clone(),
            root_object: inventory.root_object,
            name: row.name.clone(),
            stamp: row.stamp,
        };
        let path = root.join(&row.name);
        if source.open().is_err() {
            self.documents.notice =
                Some("The document changed or is unreadable. Refresh and select it again.");
            return;
        }
        self.set_mode(Mode::Decrypt);
        if self.archive != archive {
            self.toggle_archive(tx);
        }
        if self.archive != archive {
            return;
        }
        let mut matches = self.queue.iter().enumerate().filter(|(_, entry)| {
            entry.source == path || source.matches_queued_source(&entry.source)
        });
        let existing = matches.next().map(|(index, _)| index);
        if matches.next().is_some() {
            self.documents.notice = Some(
                "More than one Queue entry refers to this document. Remove duplicate entries there before adding it.",
            );
            return;
        }
        if existing.is_none() {
            self.add_sources(std::slice::from_ref(&path));
        }
        let Some(index) =
            existing.or_else(|| self.queue.iter().position(|entry| entry.source == path))
        else {
            self.documents.notice =
                Some("Couldn’t add the checked document. Refresh and select it again.");
            return;
        };
        let entry = &mut self.queue[index];
        if entry.saved_to.is_some() {
            self.documents.notice = Some(
                "This entry already saved output in Queue. Remove it there before adding it again.",
            );
            return;
        }
        entry.document_source = Some(source);
        self.navigate(Page::Queue, tx);
        self.queue_notice = Some("Documents handoff is pending only. Choose a plaintext output outside Documents before starting.".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Phase;
    use std::fs;

    fn fixture_root() -> tempfile::TempDir {
        tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
    }

    const AGE: &[u8] = b"age-encryption.org/v1\nsynthetic marker-only fixture";
    const ZIP: &[u8] = b"PK\x03\x04\x33\x00\x01\x00\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

    #[test]
    fn inventory_checks_markers_and_only_the_two_expected_package_members() {
        let temp = fixture_root();
        let path = temp.path().join("docs");
        assert_eq!(
            inventory(&path, false).err().unwrap().kind(),
            io::ErrorKind::NotFound
        );
        assert!(!path.exists(), "refresh must not create directories");
        assert!(inventory(&path, true).unwrap().rows.is_empty());
        for name in ["bundle", "incomplete", "unrelated", ".vaelcrypt-stage-test"] {
            fs::create_dir(path.join(name)).unwrap();
        }
        for (file, contents) in [
            ("Report.age", AGE),
            ("native.tar.zst.age", AGE),
            ("native.tgz", AGE),
            ("sealed.zip", ZIP),
            ("bundle/archive.zip", ZIP),
            ("bundle/password.age", AGE),
            ("incomplete/archive.zip", ZIP),
            (".vaelcrypt-stage-test/archive.zip", ZIP),
            (".vaelcrypt-stage-test/password.age", AGE),
            ("unrelated/not-visible.age", AGE),
            ("plain.tar", &b"not encrypted"[..]),
            ("lookalike.age", &b"not encrypted"[..]),
            ("not-supported.7z", &b"7z\xbc\xaf\x27\x1c"[..]),
        ] {
            fs::write(path.join(file), contents).unwrap();
        }
        let found = inventory(&path, false).unwrap();
        let files: Vec<_> = found
            .rows
            .iter()
            .map(|row| (row.label.as_str(), row.kind.label()))
            .collect();
        assert_eq!(
            files,
            [
                ("Report.age", Kind::Age.label()),
                ("bundle", Kind::Delivery.label()),
                ("native.tar.zst.age", Kind::ArchiveHint.label()),
                ("native.tgz", Kind::ArchiveHint.label()),
                ("sealed.zip", Kind::Zip.label()),
            ]
        );
        assert_eq!(
            (found.incomplete, found.skipped, found.unreadable),
            (1, 5, 0)
        );
        fs::write(path.join("Archive.ZIP"), ZIP).unwrap();
        fs::write(path.join("Password.AGE"), AGE).unwrap();
        fs::write(path.join("Mixed-case.AGE"), AGE).unwrap();
        let found = inventory(&path, false).unwrap();
        assert_eq!(found.rows.len(), 8);
        assert!(
            found
                .rows
                .iter()
                .any(|row| row.name == "Password.AGE" && row.kind.is_age())
        );
        assert!(
            found
                .rows
                .iter()
                .any(|row| row.name == "Archive.ZIP" && row.kind == Kind::Zip)
        );
        assert!(
            found
                .rows
                .iter()
                .any(|row| row.name == "Mixed-case.AGE" && row.kind.is_age())
        );
    }

    #[test]
    fn large_scans_report_partial_results_and_cancel_before_creating() {
        let temp = fixture_root();
        for n in 0..5 {
            fs::write(temp.path().join(format!("{n}.age")), AGE).unwrap();
        }
        let stop = AtomicBool::new(false);
        let result = scan_inventory(temp.path(), false, &stop, 4).unwrap();
        assert!(result.limited);
        assert_eq!(result.rows.len(), 4);
        assert!(
            !scan_inventory(temp.path(), false, &stop, 5)
                .unwrap()
                .limited
        );
        stop.store(true, Ordering::Relaxed);
        let path = temp.path().join("not-created");
        assert_eq!(
            scan_inventory(&path, true, &stop, SCAN_LIMIT)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(!path.exists());
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 5);
    }

    #[test]
    fn library_inventory_and_filter_reach_the_last_of_ten_thousand_documents() {
        use rune::{Env, Key, KeyEvent, Mods, Runtime, accesskit::Action};
        let temp = fixture_root();
        for n in 0..10_000 {
            fs::write(temp.path().join(format!("report-{n:04}.age")), AGE).unwrap();
        }
        let state = State {
            page: Page::Documents,
            documents: Documents {
                root: Some(temp.path().into()),
                inventory: Some(inventory(temp.path(), false).unwrap()),
                ..Documents::default()
            },
            ..State::default()
        };
        let mut rt = Runtime::new(state, crate::view::render, (700.0, 900.0), Env::default());
        rt.frame(0.0);
        assert!(rt.find("document-0").is_some());
        assert!(rt.find("document-9999").is_none());
        assert!(rt.accessibility_action("document-0", Action::Focus, None));
        rt.key(KeyEvent {
            key: Key::End,
            mods: Mods::default(),
        });
        for _ in 0..30 {
            rt.frame(0.02);
        }
        assert!(rt.find("document-9999").is_some());
        rt.key(KeyEvent {
            key: Key::Command('f'),
            mods: Mods {
                cmd: true,
                ..Mods::default()
            },
        });
        rt.paste("REPORT-999?.age");
        rt.frame(0.02);
        let tree = format!("{:?}", rt.accessibility_tree());
        assert!(tree.contains("10 of 10000"));
        assert!(rt.state.queue.is_empty());
    }

    #[test]
    fn queue_handoff_refuses_replacements_and_plaintext_below_the_root() {
        use rune::{Env, Runtime};
        let temp = fixture_root();
        let docs = temp.path().join("docs");
        let outside = temp.path().join("outside");
        fs::create_dir(&docs).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::create_dir(docs.join("sub")).unwrap();
        let filename = docs.join("one.age");
        fs::write(&filename, AGE).unwrap();
        let state = State {
            page: Page::Documents,
            documents: Documents {
                root: Some(docs.clone()),
                detail: Some(0),
                inventory: Some(inventory(&docs, false).unwrap()),
                ..Documents::default()
            },
            ..State::default()
        };
        let mut rt = Runtime::new(state, crate::view::render, (700.0, 900.0), Env::default());
        rt.update(|s, _| {
            s.set_mode(Mode::Decrypt);
            s.add_sources(std::slice::from_ref(&filename));
            assert!(s.queue[0].document_source.is_none());
        });
        rt.update(|s, tx| s.queue_document(false, tx));
        assert!(rt.state.page == Page::Queue);
        assert!(rt.state.mode == Mode::Decrypt && matches!(rt.state.phase, Phase::Idle));
        assert_eq!(rt.state.queue.len(), 1);
        let source = rt.state.queue[0].document_source.as_ref().unwrap();
        assert!(source.open().is_ok());
        assert!(!source.permits_destination(&docs.join("one")));
        assert!(!source.permits_destination(&docs.join("sub/one")));
        assert!(source.permits_destination(&outside.join("one")));
        fs::rename(&filename, docs.join("moved.age")).unwrap();
        fs::write(&filename, AGE).unwrap();
        assert!(source.open().is_err());
        assert_eq!(fs::read(&filename).unwrap(), AGE);
        rt.update(|s, tx| {
            s.start(tx);
            if vaelcrypt_core::PRIVATE_FILE_OUTPUT_AVAILABLE {
                assert!(matches!(s.phase, Phase::Error(message) if message.contains("outside Documents")));
            }
            s.page = Page::Documents;
            s.documents.inventory = Some(inventory(&docs, false).unwrap());
            s.documents.detail = Some(1); // moved.age sorts before one.age
            s.queue[0].saved_to = Some(outside.join("one"));
            s.queue[0].document_source = None;
            s.queue_document(false, tx);
            assert!(s.page == Page::Documents);
            assert!(s.documents.notice.unwrap().contains("already saved"));
            assert!(s.queue[0].document_source.is_none());
        });
    }

    #[cfg(unix)]
    #[test]
    fn inventory_never_traverses_linked_roots_entries_or_package_children() {
        use std::os::unix::fs::symlink;
        let temp = fixture_root();
        let docs = temp.path().join("docs");
        let external = temp.path().join("external");
        fs::create_dir(&docs).unwrap();
        fs::create_dir(&external).unwrap();
        fs::create_dir(docs.join("pair")).unwrap();
        fs::write(external.join("one.age"), AGE).unwrap();
        fs::write(docs.join("pair/archive.zip"), ZIP).unwrap();
        symlink(&external, docs.join("junction")).unwrap();
        symlink(external.join("one.age"), docs.join("link.age")).unwrap();
        symlink(external.join("one.age"), docs.join("pair/password.age")).unwrap();
        assert!(inventory(&docs, false).unwrap().rows.is_empty());
        assert!(inventory(&docs.join("junction/new"), true).is_err());
        assert!(!external.join("new").exists());
    }
}
