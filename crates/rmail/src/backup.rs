//! Bounded, verifiable data-directory backup and restore.
//!
//! A backup is a directory holding a versioned text manifest. Format 2 (what
//! [`create`] writes) keeps the file contents in a content-addressed object
//! store shared by all backups next to it (`<parent>/objects/<aa>/<sha256>`),
//! so each run stores only new contents and every backup still restores on
//! its own given that store. Format 1 (older backups, still restored and
//! verified) kept one numbered copy per file in `<backup>/objects/`.
//!
//! Only regular files and directories from the explicitly included top-level
//! entries are copied; symlinks, special files, duplicate paths and traversal
//! names fail closed. Every object is SHA-256 hashed and its size recorded.
//! Objects are written once (temporary file, fsync, rename) and their
//! directories synced before the manifest, which is staged in a sibling
//! temporary directory and renamed into place last: an interrupted run leaves
//! no manifest, and [`gc`] keeps every object a complete manifest names.
//!
//! Unchanged files are not read again: a file whose device and inode (path
//! where there are none), size and modification time match the previous backup's entry
//! reuses that entry's hash. A change that keeps all three (a rewrite in
//! place within the same nanosecond, or an mtime set back by hand) is missed
//! until the file changes again; Maildir messages are written once and only
//! renamed, so this does not happen to mail.
//!
//! This module does not stop services, snapshot PostgreSQL, rotate or roll
//! back a running instance, and does not run `pg_dump`.

use crate::util::sync_dir;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

pub const HEADER: &str = "rmail-backup 1";
pub const HEADER_V2: &str = "rmail-backup 2";
/// The shared object store's directory name, next to the backups.
pub const STORE: &str = "objects";
/// About 300 bytes per mail file: 512 MiB covers MAX_FILES with long paths.
pub const MAX_MANIFEST_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_FILES: usize = 1_000_000;
pub const MAX_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_DEPTH: u32 = 64;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupLimits {
    pub max_files: usize,
    pub max_bytes: u64,
    pub max_path_bytes: usize,
    pub max_depth: u32,
}

impl Default for BackupLimits {
    fn default() -> Self {
        Self {
            // A full mail store: one busy mailbox alone can hold 100k
            // messages (a 70-mailbox import had 194k files, 13 GiB).
            max_files: MAX_FILES,
            max_bytes: 500 * 1024 * 1024 * 1024,
            max_path_bytes: 1024,
            max_depth: 24,
        }
    }
}

impl BackupLimits {
    pub fn validate(self) -> Result<(), BackupError> {
        if !(1..=MAX_FILES).contains(&self.max_files)
            || !(1..=MAX_BYTES).contains(&self.max_bytes)
            || !(64..=MAX_PATH_BYTES).contains(&self.max_path_bytes)
            || !(1..=MAX_DEPTH).contains(&self.max_depth)
        {
            return Err(BackupError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackupSummary {
    pub files: usize,
    pub directories: usize,
    pub bytes: u64,
    /// Files listed but gone when read (moved or expunged during the run);
    /// not written to the manifest.
    pub skipped: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupError {
    InvalidLimits,
    InvalidPath,
    Symlink,
    Conflict,
    Missing,
    Io,
    Corrupt,
    TooLarge,
    HashMismatch,
    Busy,
}

impl fmt::Display for BackupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid backup limits",
            Self::InvalidPath => "invalid backup path",
            Self::Symlink => "symlink is not allowed in a backup",
            Self::Conflict => "backup target already exists",
            Self::Missing => "backup source is missing",
            Self::Io => "backup I/O failed",
            Self::Corrupt => "backup manifest is corrupt",
            Self::TooLarge => "backup exceeds its configured bounds",
            Self::HashMismatch => "backup object hash does not match the manifest",
            Self::Busy => "another backup is using this backup directory",
        })
    }
}

impl std::error::Error for BackupError {}

/// One manifest line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub directory: bool,
    pub bytes: u64,
    pub hash: String,
    /// Format 1: the object's number in the backup's own `objects/`.
    object: usize,
    /// Format 2: modification time in ns since the epoch (0 before it).
    pub mtime: u64,
    /// Format 2: device and inode at backup time (0 where there are none).
    dev: u64,
    inode: u64,
}

/// A parsed manifest of the backup directory it was read from.
#[derive(Clone, Debug)]
pub struct Manifest {
    pub version: u8,
    pub entries: Vec<Entry>,
    pub summary: BackupSummary,
    backup: PathBuf,
}

impl Manifest {
    pub fn read(backup: &Path, limits: BackupLimits) -> Result<Self, BackupError> {
        let manifest_path = backup.join("manifest");
        let metadata = fs::symlink_metadata(&manifest_path).map_err(|_| BackupError::Missing)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(BackupError::InvalidPath);
        }
        if metadata.len() > MAX_MANIFEST_BYTES as u64 {
            return Err(BackupError::TooLarge);
        }
        let text = fs::read_to_string(&manifest_path).map_err(|_| BackupError::Io)?;
        let (version, entries, summary) = parse_manifest(&text, limits)?;
        Ok(Self {
            version,
            entries,
            summary,
            backup: backup.to_path_buf(),
        })
    }

    /// Where the contents of the file `entry` are kept.
    pub fn object(&self, entry: &Entry) -> PathBuf {
        if self.version == 1 {
            return self.backup.join("objects").join(object_name(entry.object));
        }
        let store = self
            .backup
            .parent()
            .map_or_else(|| PathBuf::from(STORE), |parent| parent.join(STORE));
        object_in(&store, &entry.hash)
    }
}

/// The object store shared by `backup` and its siblings.
pub fn store_for(backup: &Path) -> Result<PathBuf, BackupError> {
    Ok(backup.parent().ok_or(BackupError::InvalidPath)?.join(STORE))
}

fn object_in(store: &Path, hash: &str) -> PathBuf {
    store.join(&hash[..2]).join(hash)
}

/// Hold the store's lock file while creating backups or collecting garbage,
/// so a CLI run and the server's schedule cannot interleave (released on drop).
pub fn lock_store(store: &Path) -> Result<File, BackupError> {
    ensure_store(store)?;
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(store.join(".lock"))
        .map_err(|_| BackupError::Io)?;
    file.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => BackupError::Busy,
        std::fs::TryLockError::Error(_) => BackupError::Io,
    })?;
    Ok(file)
}

fn ensure_store(store: &Path) -> Result<(), BackupError> {
    match fs::symlink_metadata(store) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => Ok(()),
        Ok(_) => Err(BackupError::InvalidPath),
        Err(_) => fs::create_dir(store).map_err(|_| BackupError::Io),
    }
}

/// Hashes of the previous backup's files by [`reuse_key`]: `(bytes, mtime, hash)`.
type Previous = HashMap<String, (u64, u64, String)>;

fn reuse_key(path: &str, dev: u64, inode: u64) -> String {
    // Paths hold no control characters, so an inode key never equals a path.
    if inode != 0 {
        format!("\0{dev}:{inode}")
    } else {
        path.to_owned()
    }
}

/// The newest complete format-2 backup next to `target` (by manifest mtime).
fn previous_files(target: &Path) -> Previous {
    let Some(parent) = target.parent() else {
        return Previous::new();
    };
    let newest = fs::read_dir(parent)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
        .filter_map(|entry| {
            let manifest = entry.path().join("manifest");
            let modified = manifest.metadata().ok()?.modified().ok()?;
            (manifest_header(&entry.path()).as_deref() == Some(HEADER_V2))
                .then(|| (modified, entry.path()))
        })
        .max();
    let Some((_, backup)) = newest else {
        return Previous::new();
    };
    let Ok(manifest) = Manifest::read(&backup, BackupLimits::default()) else {
        return Previous::new();
    };
    manifest
        .entries
        .into_iter()
        .filter(|entry| !entry.directory)
        .map(|entry| {
            (
                reuse_key(&entry.path, entry.dev, entry.inode),
                (entry.bytes, entry.mtime, entry.hash),
            )
        })
        .collect()
}

/// The first line of `backup/manifest`.
pub fn manifest_header(backup: &Path) -> Option<String> {
    let file = File::open(backup.join("manifest")).ok()?;
    let mut line = String::new();
    std::io::BufReader::new(file.take(64))
        .read_line(&mut line)
        .ok()?;
    Some(line.trim_end().to_owned())
}

struct Writer<'a> {
    store: &'a Path,
    previous: Previous,
    /// Store directories that gained an entry; synced before the manifest.
    dirty: BTreeSet<PathBuf>,
}

impl Writer<'_> {
    fn reuse(&self, relative: &str, id: (u64, u64), bytes: u64, mtime: u64) -> Option<String> {
        let (old_bytes, old_mtime, hash) = self.previous.get(&reuse_key(relative, id.0, id.1))?;
        // An object lost from the store must be stored again, not referenced.
        (*old_bytes == bytes
            && *old_mtime == mtime
            && fs::symlink_metadata(object_in(self.store, hash))
                .is_ok_and(|meta| meta.is_file() && meta.len() == bytes))
        .then(|| hash.clone())
    }

    fn store(&mut self, source: &Path, remaining: u64) -> Result<(u64, String), BackupError> {
        let tmp = self.store.join(format!(".tmp.{}", temp_suffix()));
        let outcome = (|| {
            let (bytes, hash) = copy_hash(source, &tmp, remaining)?;
            let object = object_in(self.store, &hash);
            if fs::symlink_metadata(&object).is_ok_and(|meta| meta.is_file() && meta.len() == bytes)
            {
                fs::remove_file(&tmp).map_err(|_| BackupError::Io)?;
                return Ok((bytes, hash));
            }
            let directory = object.parent().ok_or(BackupError::InvalidPath)?;
            if fs::symlink_metadata(directory).is_err() {
                fs::create_dir(directory).map_err(|_| BackupError::Io)?;
                self.dirty.insert(self.store.to_path_buf());
            }
            fs::rename(&tmp, &object).map_err(|_| BackupError::Io)?;
            self.dirty.insert(directory.to_path_buf());
            Ok((bytes, hash))
        })();
        if outcome.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        outcome
    }
}

/// Create a format-2 backup of the named top-level entries under `source`
/// at `target`, storing new contents in [`store_for`]`(target)`. Callers that
/// share the store hold [`lock_store`].
pub fn create(
    source: &Path,
    target: &Path,
    includes: &[&str],
    limits: BackupLimits,
) -> Result<BackupSummary, BackupError> {
    limits.validate()?;
    require_absolute_dir(source)?;
    require_absent_absolute(target)?;
    let store = store_for(target)?;
    // Dot names are staging, lock and stamp files; the store's own name too.
    if target
        .file_name()
        .is_some_and(|name| name.to_string_lossy().starts_with('.') || name == STORE)
    {
        return Err(BackupError::InvalidPath);
    }
    if target.starts_with(source)
        || source.starts_with(target)
        || store.starts_with(source)
        || source.starts_with(&store)
    {
        return Err(BackupError::InvalidPath);
    }
    if includes.is_empty() {
        return Err(BackupError::InvalidPath);
    }
    let mut names = BTreeSet::new();
    for include in includes {
        validate_component(include)?;
        if !names.insert((*include).to_owned()) {
            return Err(BackupError::InvalidPath);
        }
    }
    ensure_store(&store)?;
    let mut writer = Writer {
        store: &store,
        previous: previous_files(target),
        dirty: BTreeSet::new(),
    };

    let staging = staging_path(target)?;
    fs::create_dir(&staging).map_err(|_| BackupError::Io)?;
    let outcome = (|| -> Result<BackupSummary, BackupError> {
        let mut entries = Vec::new();
        let mut summary = BackupSummary::default();
        for name in names {
            let root = source.join(&name);
            match fs::symlink_metadata(&root) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() {
                        return Err(BackupError::Symlink);
                    }
                    walk(
                        &root,
                        &name,
                        0,
                        limits,
                        &mut writer,
                        &mut entries,
                        &mut summary,
                    )?;
                }
                Err(_) => return Err(BackupError::Missing),
            }
        }
        for directory in &writer.dirty {
            sync_dir(directory);
        }
        let manifest = render_manifest(&entries, summary)?;
        write_file(&staging.join("manifest"), manifest.as_bytes(), 0o600)?;
        sync_dir(&staging);
        sync_dir(target.parent().ok_or(BackupError::InvalidPath)?);
        fs::rename(&staging, target).map_err(|_| BackupError::Conflict)?;
        sync_dir(target.parent().ok_or(BackupError::InvalidPath)?);
        Ok(summary)
    })();
    if outcome.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    outcome
}

fn mtime_ns(metadata: &fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |since| {
            u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
        })
}

#[cfg(unix)]
fn inode(metadata: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}

#[cfg(not(unix))]
fn inode(_metadata: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

fn walk(
    path: &Path,
    relative: &str,
    depth: u32,
    limits: BackupLimits,
    writer: &mut Writer<'_>,
    entries: &mut Vec<Entry>,
    summary: &mut BackupSummary,
) -> Result<(), BackupError> {
    if depth > limits.max_depth {
        return Err(BackupError::TooLarge);
    }
    // Mail keeps moving under a running backup (delivery, flag renames,
    // expunge): a listed child that is gone when reached is skipped and
    // counted (`walk_maildir_cur` looks for a renamed one). Roots must exist.
    let vanished = |error: &io::Error| depth > 0 && error.kind() == io::ErrorKind::NotFound;
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if vanished(&error) => {
            summary.skipped += 1;
            return Ok(());
        }
        Err(_) => return Err(BackupError::Io),
    };
    if metadata.file_type().is_symlink() {
        return Err(BackupError::Symlink);
    }
    if metadata.is_dir() {
        validate_relative(relative, limits)?;
        let listing = match fs::read_dir(path) {
            Ok(listing) => listing,
            Err(error) if vanished(&error) => {
                summary.skipped += 1;
                return Ok(());
            }
            Err(_) => return Err(BackupError::Io),
        };
        entries.push(Entry {
            path: relative.to_owned(),
            directory: true,
            bytes: 0,
            hash: String::new(),
            object: 0,
            mtime: 0,
            dev: 0,
            inode: 0,
        });
        summary.directories += 1;
        // A Maildir's tmp/ holds only deliveries in flight: the directory is
        // kept (a restored Maildir needs it), its short-lived files are not.
        if path.file_name().is_some_and(|name| name == "tmp")
            && ["cur", "new"]
                .iter()
                .all(|sibling| path.with_file_name(sibling).is_dir())
        {
            return Ok(());
        }
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for entry in listing {
            let entry = entry.map_err(|_| BackupError::Io)?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(BackupError::InvalidPath)?;
            // The webmail search index is a cache rebuilt by searching, and
            // its journal may vanish mid-walk.
            if crate::search_index::is_index_file(name) {
                continue;
            }
            validate_component(name)?;
            children.push((format!("{relative}/{name}"), entry.path()));
        }
        // In a Maildir, new/ before cur/: a message moved new -> cur after
        // new/ was read is then still in cur/ when cur/ is listed.
        let maildir = ["cur", "new"].iter().all(|part| path.join(part).is_dir());
        children.sort_by_cached_key(|(child_relative, child_path)| {
            let cur_last = maildir && child_path.file_name().is_some_and(|name| name == "cur");
            (cur_last, child_relative.clone())
        });
        let in_cur = path.file_name().is_some_and(|name| name == "cur")
            && path.with_file_name("new").is_dir();
        for (child_relative, child_path) in children {
            let skipped = summary.skipped;
            walk(
                &child_path,
                &child_relative,
                depth + 1,
                limits,
                writer,
                entries,
                summary,
            )?;
            if in_cur && summary.skipped > skipped {
                walk_renamed(
                    path,
                    relative,
                    &child_path,
                    depth + 1,
                    limits,
                    writer,
                    entries,
                    summary,
                )?;
            }
        }
        return Ok(());
    }
    if !metadata.is_file() {
        return Err(BackupError::InvalidPath);
    }
    validate_relative(relative, limits)?;
    if summary.files >= limits.max_files {
        return Err(BackupError::TooLarge);
    }
    let remaining = limits.max_bytes - summary.bytes;
    let (mtime, (dev, inode)) = (mtime_ns(&metadata), inode(&metadata));
    let (bytes, hash) = match writer.reuse(relative, (dev, inode), metadata.len(), mtime) {
        Some(hash) if metadata.len() <= remaining => (metadata.len(), hash),
        Some(_) => return Err(BackupError::TooLarge),
        None => match writer.store(path, remaining) {
            // The source was gone when opened for the copy: skipped like one
            // gone before the stat. Store write errors still fail the run.
            Err(BackupError::Missing) if depth > 0 => {
                summary.skipped += 1;
                return Ok(());
            }
            stored => stored?,
        },
    };
    summary.bytes = summary.bytes.saturating_add(bytes);
    summary.files += 1;
    entries.push(Entry {
        path: relative.to_owned(),
        directory: false,
        bytes,
        hash,
        object: 0,
        mtime,
        dev,
        inode,
    });
    Ok(())
}

/// A message in a Maildir `cur/` that vanished was usually renamed by a flag
/// change (`<base>:2,` -> `<base>:2,S`): list `cur/` once more and store the
/// file with the same base name instead, which then no longer counts as
/// skipped. A second disappearance stays skipped.
#[allow(clippy::too_many_arguments)]
fn walk_renamed(
    cur: &Path,
    relative: &str,
    gone: &Path,
    depth: u32,
    limits: BackupLimits,
    writer: &mut Writer<'_>,
    entries: &mut Vec<Entry>,
    summary: &mut BackupSummary,
) -> Result<(), BackupError> {
    let base = |name: &str| name.split(':').next().unwrap_or_default().to_owned();
    let Some(gone_base) = gone.file_name().and_then(|name| name.to_str()).map(base) else {
        return Ok(());
    };
    let Ok(listing) = fs::read_dir(cur) else {
        return Ok(());
    };
    let renamed = listing.flatten().find_map(|entry| {
        let name = entry.file_name().into_string().ok()?;
        (base(&name) == gone_base && validate_component(&name).is_ok()).then_some(name)
    });
    let Some(name) = renamed else {
        return Ok(());
    };
    let files = summary.files;
    walk(
        &cur.join(&name),
        &format!("{relative}/{name}"),
        depth,
        limits,
        writer,
        entries,
        summary,
    )?;
    if summary.files > files {
        summary.skipped -= 1;
    }
    Ok(())
}

/// Restore a backup (either format) into a destination that must not exist
/// yet. Only entries under the top-level `includes` that `create` writes are
/// accepted, so a crafted manifest cannot plant queue jobs or reputation state.
pub fn restore(
    backup: &Path,
    destination: &Path,
    includes: &[&str],
    limits: BackupLimits,
) -> Result<BackupSummary, BackupError> {
    limits.validate()?;
    require_absolute_dir(backup)?;
    require_absent_absolute(destination)?;
    if destination.starts_with(backup) || backup.starts_with(destination) {
        return Err(BackupError::InvalidPath);
    }
    let manifest = Manifest::read(backup, limits)?;
    if manifest
        .entries
        .iter()
        .any(|entry| !includes.contains(&entry.path.split('/').next().unwrap_or_default()))
    {
        return Err(BackupError::InvalidPath);
    }
    let staging = staging_path(destination)?;
    fs::create_dir(&staging).map_err(|_| BackupError::Io)?;
    let outcome = (|| -> Result<BackupSummary, BackupError> {
        let mut summary = BackupSummary::default();
        let mut seen = BTreeSet::new();
        for entry in &manifest.entries {
            if !seen.insert(entry.path.clone()) {
                return Err(BackupError::Corrupt);
            }
            let target = staging.join(&entry.path);
            if entry.directory {
                fs::create_dir_all(&target).map_err(|_| BackupError::Io)?;
                summary.directories += 1;
            } else {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|_| BackupError::Io)?;
                }
                copy_verified(&manifest, entry, &target)?;
                // An old mod-sequence index would roll HIGHESTMODSEQ back
                // under clients' feet; without it the next listing restarts
                // from the clock, above every value handed out (crate::modseq).
                if target
                    .file_name()
                    .is_some_and(|name| name == "rmail-modseq")
                {
                    fs::remove_file(&target).map_err(|_| BackupError::Io)?;
                }
                summary.files += 1;
                summary.bytes = summary.bytes.saturating_add(entry.bytes);
            }
        }
        if summary.files != manifest.summary.files || summary.bytes != manifest.summary.bytes {
            return Err(BackupError::Corrupt);
        }
        sync_dir(&staging);
        sync_dir(destination.parent().ok_or(BackupError::InvalidPath)?);
        fs::rename(&staging, destination).map_err(|_| BackupError::Conflict)?;
        sync_dir(destination.parent().ok_or(BackupError::InvalidPath)?);
        Ok(summary)
    })();
    if outcome.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    outcome
}

/// Copy the file `entry` of `manifest` to the new file `target`, checking
/// size and hash, with the backed-up modification time where it is known.
pub fn copy_verified(manifest: &Manifest, entry: &Entry, target: &Path) -> Result<(), BackupError> {
    let object = manifest.object(entry);
    let metadata = fs::symlink_metadata(&object).map_err(|_| BackupError::Missing)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(BackupError::InvalidPath);
    }
    let (bytes, hash) = copy_hash(&object, target, entry.bytes).map_err(|error| match error {
        BackupError::TooLarge => BackupError::HashMismatch,
        other => other,
    })?;
    if bytes != entry.bytes || hash != entry.hash {
        let _ = fs::remove_file(target);
        return Err(BackupError::HashMismatch);
    }
    if entry.mtime != 0 {
        let at = UNIX_EPOCH + Duration::from_nanos(entry.mtime);
        let _ = OpenOptions::new()
            .write(true)
            .open(target)
            .and_then(|file| file.set_modified(at));
    }
    Ok(())
}

/// At most `limit` bytes from the start of the file `entry` (headers).
pub fn read_head(manifest: &Manifest, entry: &Entry, limit: u64) -> Result<Vec<u8>, BackupError> {
    let mut head = Vec::new();
    File::open(manifest.object(entry))
        .map_err(|_| BackupError::Missing)?
        .take(limit)
        .read_to_end(&mut head)
        .map_err(|_| BackupError::Io)?;
    Ok(head)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifySummary {
    /// Distinct objects read.
    pub objects: usize,
    pub bytes: u64,
    /// Objects missing, unreadable, or not matching size and hash.
    pub failed: usize,
}

/// Re-read every object `backup` references and check it against the manifest.
/// With `repair` (under [`lock_store`]) a bad shared object is renamed to
/// `<hash>.bad`, so the next backup reads the file again instead of
/// referencing the damaged copy.
pub fn verify(backup: &Path, repair: bool) -> Result<VerifySummary, BackupError> {
    let manifest = Manifest::read(backup, BackupLimits::default())?;
    let mut seen = HashSet::new();
    let mut summary = VerifySummary::default();
    for entry in manifest.entries.iter().filter(|entry| !entry.directory) {
        let object = manifest.object(entry);
        if !seen.insert(object.clone()) {
            continue;
        }
        summary.objects += 1;
        // `None`: missing or unreadable (an I/O error is never repaired).
        let read = fs::symlink_metadata(&object)
            .is_ok_and(|meta| meta.is_file())
            .then(|| File::open(&object).ok())
            .flatten()
            .and_then(|file| hash_stream(file, None, u64::MAX).ok());
        if read
            .as_ref()
            .is_some_and(|(bytes, hash)| *bytes == entry.bytes && *hash == entry.hash)
        {
            summary.bytes += entry.bytes;
            continue;
        }
        summary.failed += 1;
        // Set aside only an object whose own contents no longer match its
        // name: a wrong size or hash in one manifest leaves the shared copy alone.
        if repair
            && manifest.version == 2
            && read.is_some_and(|(_, hash)| {
                object.file_name().is_some_and(|name| name != hash.as_str())
            })
        {
            let mut aside = object.clone().into_os_string();
            aside.push(".bad");
            let _ = fs::rename(&object, aside);
        }
    }
    Ok(summary)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GcSummary {
    pub kept: usize,
    pub removed: usize,
    /// Bytes of the objects kept.
    pub bytes: u64,
}

/// Delete the objects in `store` that no complete format-2 manifest next to
/// it references. Run only under [`lock_store`]. Any manifest that cannot be
/// read stops it before anything is deleted; format-1 backups keep their own
/// objects and are not touched.
pub fn gc(store: &Path) -> Result<GcSummary, BackupError> {
    let parent = store.parent().ok_or(BackupError::InvalidPath)?;
    let mut referenced = HashSet::new();
    for entry in fs::read_dir(parent).map_err(|_| BackupError::Io)? {
        let entry = entry.map_err(|_| BackupError::Io)?;
        let path = entry.path();
        // Any directory with a manifest counts, whatever its name; only the
        // staging directories of interrupted runs are not complete backups.
        if is_staging(&entry.file_name().to_string_lossy()) || !path.join("manifest").is_file() {
            continue;
        }
        match manifest_header(&path).as_deref() {
            Some(HEADER) => continue,
            Some(HEADER_V2) => {
                let manifest = Manifest::read(&path, BackupLimits::default())?;
                referenced.extend(
                    manifest
                        .entries
                        .into_iter()
                        .filter(|entry| !entry.directory)
                        .map(|entry| entry.hash),
                );
            }
            _ => return Err(BackupError::Corrupt),
        }
    }
    let mut summary = GcSummary::default();
    for entry in fs::read_dir(store).map_err(|_| BackupError::Io)? {
        let entry = entry.map_err(|_| BackupError::Io)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // Left behind by an interrupted run; nothing writes while locked.
        if name.starts_with(".tmp.") {
            let _ = fs::remove_file(entry.path());
            continue;
        }
        if name.len() != 2 || !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        for object in fs::read_dir(entry.path()).map_err(|_| BackupError::Io)? {
            let object = object.map_err(|_| BackupError::Io)?;
            let hash = object.file_name().to_string_lossy().into_owned();
            // Set aside by a verification: a referenced hash is stored again
            // by the next backup's reading of the file.
            if hash.len() == 68 && hash.ends_with(".bad") && hash.starts_with(&name) {
                fs::remove_file(object.path()).map_err(|_| BackupError::Io)?;
                summary.removed += 1;
                continue;
            }
            if hash.len() != 64 || !hash.starts_with(&name) {
                continue;
            }
            if referenced.contains(&hash) {
                summary.kept += 1;
                summary.bytes += object.metadata().map_or(0, |meta| meta.len());
            } else {
                fs::remove_file(object.path()).map_err(|_| BackupError::Io)?;
                summary.removed += 1;
            }
        }
    }
    Ok(summary)
}

type Parsed = (u8, Vec<Entry>, BackupSummary);

fn parse_manifest(text: &str, limits: BackupLimits) -> Result<Parsed, BackupError> {
    let mut lines = text.lines();
    let version = match lines.next() {
        Some(HEADER) => 1,
        Some(HEADER_V2) => 2,
        _ => return Err(BackupError::Corrupt),
    };
    let expected_files =
        usize::try_from(parse_count(lines.next(), "files ")?).map_err(|_| BackupError::Corrupt)?;
    let expected_bytes = parse_count(lines.next(), "bytes ")?;
    if expected_files > limits.max_files || expected_bytes > limits.max_bytes {
        return Err(BackupError::TooLarge);
    }
    let mut entries = Vec::new();
    let mut files = 0usize;
    let mut directories = 0usize;
    let mut bytes = 0u64;
    for line in lines {
        if line.is_empty() {
            return Err(BackupError::Corrupt);
        }
        let mut fields = line.split(' ');
        let kind = fields.next().ok_or(BackupError::Corrupt)?;
        let encoded = fields.next().ok_or(BackupError::Corrupt)?;
        let path = decode_path(encoded)?;
        match kind {
            "dir" => {
                if fields.next().is_some() {
                    return Err(BackupError::Corrupt);
                }
                validate_relative(&path, limits)?;
                directories += 1;
                entries.push(Entry {
                    path,
                    directory: true,
                    bytes: 0,
                    hash: String::new(),
                    object: 0,
                    mtime: 0,
                    dev: 0,
                    inode: 0,
                });
            }
            "file" => {
                let size = fields.next().ok_or(BackupError::Corrupt)?;
                let hash = fields.next().ok_or(BackupError::Corrupt)?;
                let size = size.parse::<u64>().map_err(|_| BackupError::Corrupt)?;
                if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(BackupError::Corrupt);
                }
                let (mut object, mut mtime, mut dev, mut inode) = (0, 0, 0, 0);
                if version == 1 {
                    let object_token = fields.next().ok_or(BackupError::Corrupt)?;
                    object = object_token.parse().map_err(|_| BackupError::Corrupt)?;
                    if object_token != object_name(object) || object >= limits.max_files {
                        return Err(BackupError::Corrupt);
                    }
                } else {
                    let mut number = || -> Result<u64, BackupError> {
                        fields
                            .next()
                            .and_then(|field| field.parse().ok())
                            .ok_or(BackupError::Corrupt)
                    };
                    mtime = number()?;
                    dev = number()?;
                    inode = number()?;
                }
                if fields.next().is_some() {
                    return Err(BackupError::Corrupt);
                }
                validate_relative(&path, limits)?;
                files += 1;
                bytes = bytes.saturating_add(size);
                if files > limits.max_files || bytes > limits.max_bytes {
                    return Err(BackupError::TooLarge);
                }
                entries.push(Entry {
                    path,
                    directory: false,
                    bytes: size,
                    hash: hash.to_ascii_lowercase(),
                    object,
                    mtime,
                    dev,
                    inode,
                });
            }
            _ => return Err(BackupError::Corrupt),
        }
    }
    if files != expected_files || bytes != expected_bytes {
        return Err(BackupError::Corrupt);
    }
    Ok((
        version,
        entries,
        BackupSummary {
            files,
            directories,
            bytes,
            skipped: 0,
        },
    ))
}

fn render_manifest(entries: &[Entry], summary: BackupSummary) -> Result<String, BackupError> {
    let mut out = String::with_capacity(64 + entries.len() * 128);
    out.push_str(HEADER_V2);
    out.push('\n');
    out.push_str(&format!("files {}\n", summary.files));
    out.push_str(&format!("bytes {}\n", summary.bytes));
    for entry in entries {
        let encoded = STANDARD.encode(entry.path.as_bytes());
        if entry.directory {
            out.push_str(&format!("dir {encoded}\n"));
        } else {
            out.push_str(&format!(
                "file {encoded} {} {} {} {} {}\n",
                entry.bytes, entry.hash, entry.mtime, entry.dev, entry.inode
            ));
        }
    }
    if out.len() > MAX_MANIFEST_BYTES {
        return Err(BackupError::TooLarge);
    }
    Ok(out)
}

fn parse_count(line: Option<&str>, prefix: &str) -> Result<u64, BackupError> {
    let value = line
        .and_then(|line| line.strip_prefix(prefix))
        .ok_or(BackupError::Corrupt)?;
    let parsed: u64 = value.parse().map_err(|_| BackupError::Corrupt)?;
    if parsed.to_string() != value {
        return Err(BackupError::Corrupt);
    }
    Ok(parsed)
}

/// `(format, bytes)` from the first three manifest lines, without parsing the rest.
pub fn manifest_totals(backup: &Path) -> Option<(u8, u64)> {
    let file = File::open(backup.join("manifest")).ok()?;
    let mut lines = std::io::BufReader::new(file.take(4096)).lines();
    let version = match lines.next()?.ok()?.as_str() {
        HEADER => 1,
        HEADER_V2 => 2,
        _ => return None,
    };
    let _files = lines.next()?.ok()?;
    let bytes = parse_count(lines.next()?.ok().as_deref(), "bytes ").ok()?;
    Some((version, bytes))
}

fn decode_path(encoded: &str) -> Result<String, BackupError> {
    let bytes = STANDARD.decode(encoded).map_err(|_| BackupError::Corrupt)?;
    String::from_utf8(bytes).map_err(|_| BackupError::Corrupt)
}

fn validate_relative(value: &str, limits: BackupLimits) -> Result<(), BackupError> {
    if value.is_empty()
        || value.len() > limits.max_path_bytes
        || value.starts_with('/')
        || value.contains('\\')
        || value.chars().any(char::is_control)
    {
        return Err(BackupError::InvalidPath);
    }
    let path = Path::new(value);
    if path.is_absolute() || value.split('/').count() > limits.max_depth as usize + 1 {
        return Err(BackupError::TooLarge);
    }
    for component in path.components() {
        match component {
            Component::Normal(_) => {}
            _ => return Err(BackupError::InvalidPath),
        }
    }
    for part in value.split('/') {
        validate_component(part)?;
    }
    Ok(())
}

fn validate_component(value: &str) -> Result<(), BackupError> {
    if value.is_empty()
        || value.len() > 255
        || value == "."
        || value == ".."
        || value.contains(['/', '\\'])
        || value.chars().any(char::is_control)
    {
        return Err(BackupError::InvalidPath);
    }
    Ok(())
}

fn object_name(object: usize) -> String {
    format!("{object:08}")
}

fn require_absolute_dir(path: &Path) -> Result<(), BackupError> {
    if !path.is_absolute() {
        return Err(BackupError::InvalidPath);
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| BackupError::Missing)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(BackupError::InvalidPath);
    }
    Ok(())
}

fn require_absent_absolute(path: &Path) -> Result<(), BackupError> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(BackupError::InvalidPath);
    }
    let parent = path.parent().ok_or(BackupError::InvalidPath)?;
    let metadata = fs::symlink_metadata(parent).map_err(|_| BackupError::InvalidPath)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(BackupError::InvalidPath);
    }
    if fs::symlink_metadata(path).is_ok() {
        return Err(BackupError::Conflict);
    }
    Ok(())
}

fn staging_path(target: &Path) -> Result<PathBuf, BackupError> {
    let parent = target.parent().ok_or(BackupError::InvalidPath)?;
    Ok(parent.join(format!(".rmail-backup.{}.tmp", temp_suffix())))
}

fn is_staging(name: &str) -> bool {
    name.starts_with(".rmail-backup.") && name.ends_with(".tmp")
}

/// `<pid>.<ns>.<n>`: a restarted container reuses its pid and counter, so the
/// clock keeps names of an interrupted run from colliding.
fn temp_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}.{nanos}.{counter}", std::process::id())
}

fn copy_hash(source: &Path, target: &Path, remaining: u64) -> Result<(u64, String), BackupError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // Missing: the source itself is gone (nothing was written yet).
    let input = File::open(source).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => BackupError::Missing,
        _ => BackupError::Io,
    })?;
    let mut output = options.open(target).map_err(|_| BackupError::Io)?;
    let result = hash_stream(input, Some(&mut output), remaining).and_then(|result| {
        output.sync_all().map_err(|_| BackupError::Io)?;
        Ok(result)
    });
    if result.is_err() {
        // Only the file this call created (create_new) is removed.
        let _ = fs::remove_file(target);
    }
    result
}

/// SHA-256 and length of `input` (at most `remaining` bytes), copied to `output`.
fn hash_stream(
    mut input: impl Read,
    mut output: Option<&mut File>,
    remaining: u64,
) -> Result<(u64, String), BackupError> {
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = input.read(&mut buffer).map_err(|_| BackupError::Io)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > remaining {
            return Err(BackupError::TooLarge);
        }
        hasher.update(&buffer[..read]);
        if let Some(output) = output.as_mut() {
            output
                .write_all(&buffer[..read])
                .map_err(|_| BackupError::Io)?;
        }
    }
    Ok((total, hex(&hasher.finalize())))
}

fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), BackupError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(path).map_err(|_| BackupError::Io)?;
    file.write_all(bytes).map_err(|_| BackupError::Io)?;
    file.sync_all().map_err(|_| BackupError::Io)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mail_store_sized_manifest_fits() {
        // 200k Maildir files (a 70-mailbox store had 194k) used to exceed
        // the old 8 MiB manifest cap and fail every backup.
        let name = "domains/example.test/alice/Maildir/.INBOX.Archive/cur/1736839615.M709144P166438.mail.example.test,S=33563,W=34055:2,S";
        let entries: Vec<Entry> = (0..200_000)
            .map(|object| Entry {
                path: format!("{name}{object}"),
                directory: false,
                bytes: 34_055,
                hash: "0".repeat(64),
                object,
                mtime: 1_736_839_615_000_000_000,
                dev: 2049,
                inode: 123_456_789,
            })
            .collect();
        let summary = BackupSummary {
            files: entries.len(),
            directories: 0,
            bytes: 0,
            skipped: 0,
        };
        assert!(render_manifest(&entries, summary).is_ok());
    }

    fn source() -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("data");
        fs::create_dir_all(source.join("mail/example.test/alice/Maildir/new")).unwrap();
        fs::create_dir_all(source.join("queue/jobs")).unwrap();
        fs::create_dir_all(source.join("empty")).unwrap();
        fs::write(
            source.join("mail/example.test/alice/Maildir/new/message"),
            b"Subject: x\r\n\r\nbody\r\n",
        )
        .unwrap();
        fs::write(source.join("queue/jobs/job.job"), b"queue-job").unwrap();
        // Left out: the search index cache.
        fs::write(
            source.join("mail/example.test/alice/Maildir/rmail-search.db"),
            b"index",
        )
        .unwrap();
        (root, source)
    }

    fn destination(root: &Path) -> PathBuf {
        root.join("restore")
    }

    #[test]
    fn round_trip_preserves_files_directories_and_bytes() {
        let (root, source) = source();
        let backup = root.path().join("backup");
        let summary = create(
            &source,
            &backup,
            &["mail", "queue", "empty"],
            BackupLimits::default(),
        )
        .unwrap();
        assert_eq!(summary.files, 2);
        assert_eq!(summary.directories, 8);
        assert_eq!(summary.bytes, 29);

        let target = destination(root.path());
        let restored = restore(
            &backup,
            &target,
            &["mail", "queue", "empty"],
            BackupLimits::default(),
        )
        .unwrap();
        assert_eq!(restored, summary);
        assert_eq!(
            fs::read(target.join("mail/example.test/alice/Maildir/new/message")).unwrap(),
            b"Subject: x\r\n\r\nbody\r\n"
        );
        assert_eq!(
            fs::read(target.join("queue/jobs/job.job")).unwrap(),
            b"queue-job"
        );
        assert!(target.join("empty").is_dir());
        let manifest = fs::read_to_string(backup.join("manifest")).unwrap();
        assert!(manifest.starts_with("rmail-backup 2\nfiles 2\nbytes 29\n"));
    }

    #[test]
    fn conflicts_missing_sources_and_bounds_fail_closed() {
        let (root, source) = source();
        let backup = root.path().join("backup");
        create(&source, &backup, &["mail"], BackupLimits::default()).unwrap();
        assert_eq!(
            create(&source, &backup, &["mail"], BackupLimits::default()),
            Err(BackupError::Conflict)
        );
        assert_eq!(
            create(
                &source,
                &root.path().join("backup2"),
                &["missing"],
                BackupLimits::default()
            ),
            Err(BackupError::Missing)
        );
        assert_eq!(
            create(
                &source,
                &source.join("inside"),
                &["mail"],
                BackupLimits::default()
            ),
            Err(BackupError::InvalidPath)
        );
        let target = destination(root.path());
        restore(&backup, &target, &["mail"], BackupLimits::default()).unwrap();
        assert_eq!(
            restore(&backup, &target, &["mail"], BackupLimits::default()),
            Err(BackupError::Conflict)
        );
        assert_eq!(
            create(
                &source,
                &root.path().join("backup3"),
                &["mail"],
                BackupLimits {
                    max_files: 0,
                    ..BackupLimits::default()
                }
            ),
            Err(BackupError::InvalidLimits)
        );
        assert_eq!(
            create(
                &source,
                &root.path().join("backup4"),
                &["mail", "queue"],
                BackupLimits {
                    max_files: 1,
                    ..BackupLimits::default()
                }
            ),
            Err(BackupError::TooLarge)
        );
    }

    #[test]
    fn files_that_vanish_and_maildir_tmp_contents_are_skipped() {
        let (root, source) = source();
        let maildir = source.join("mail/example.test/alice/Maildir");
        fs::create_dir_all(maildir.join("cur")).unwrap();
        fs::create_dir_all(maildir.join("tmp")).unwrap();
        fs::write(maildir.join("tmp/in-flight"), b"partial").unwrap();
        let backup = root.path().join("backup");
        create(&source, &backup, &["mail"], BackupLimits::default()).unwrap();
        let manifest = Manifest::read(&backup, BackupLimits::default()).unwrap();
        let has = |path: &str| manifest.entries.iter().any(|entry| entry.path == path);
        assert!(has("mail/example.test/alice/Maildir/tmp"));
        assert!(!has("mail/example.test/alice/Maildir/tmp/in-flight"));
        assert!(has("mail/example.test/alice/Maildir/new/message"));

        // A child listed and then renamed away (a flag change) is skipped;
        // a missing root still fails in `create`.
        let store = root.path().join("store");
        fs::create_dir(&store).unwrap();
        let mut writer = Writer {
            store: &store,
            previous: Previous::new(),
            dirty: BTreeSet::new(),
        };
        let (mut entries, mut summary) = (Vec::new(), BackupSummary::default());
        walk(
            &maildir.join("cur/gone:2,"),
            "mail/example.test/alice/Maildir/cur/gone:2,",
            5,
            BackupLimits::default(),
            &mut writer,
            &mut entries,
            &mut summary,
        )
        .unwrap();
        assert!(entries.is_empty());
        // A failure on the store side is never taken for a vanished source.
        let missing_store = root.path().join("no-such-store");
        let mut broken = Writer {
            store: &missing_store,
            previous: Previous::new(),
            dirty: BTreeSet::new(),
        };
        assert_eq!(
            walk(
                &maildir.join("new/message"),
                "mail/example.test/alice/Maildir/new/message",
                5,
                BackupLimits::default(),
                &mut broken,
                &mut entries,
                &mut summary,
            ),
            Err(BackupError::Io)
        );
        assert_eq!(
            create(
                &source,
                &root.path().join("other"),
                &["absent"],
                BackupLimits::default()
            ),
            Err(BackupError::Missing)
        );
    }

    #[test]
    fn a_message_moved_during_the_walk_is_stored_under_its_new_name() {
        let (root, source) = source();
        let maildir = source.join("mail/example.test/alice/Maildir");
        fs::create_dir_all(maildir.join("cur")).unwrap();
        // new/ is read before cur/, so a message moved new -> cur in between
        // is found in cur/.
        let backup = root.path().join("backup");
        create(&source, &backup, &["mail"], BackupLimits::default()).unwrap();
        let manifest = Manifest::read(&backup, BackupLimits::default()).unwrap();
        let at = |part: &str| {
            manifest
                .entries
                .iter()
                .position(|entry| entry.path == format!("mail/example.test/alice/Maildir/{part}"))
                .unwrap()
        };
        assert!(at("new") < at("cur"));

        // Listed as `1:2,`, renamed to `1:2,S` (a flag change) before it was
        // read: stored under the new name, not counted as skipped.
        fs::write(maildir.join("cur/1:2,S"), b"Subject: x\r\n\r\nbody\r\n").unwrap();
        let store = root.path().join("store");
        fs::create_dir(&store).unwrap();
        let mut writer = Writer {
            store: &store,
            previous: Previous::new(),
            dirty: BTreeSet::new(),
        };
        let (mut entries, mut summary) = (Vec::new(), BackupSummary::default());
        let relative = "mail/example.test/alice/Maildir/cur";
        walk(
            &maildir.join("cur/1:2,"),
            &format!("{relative}/1:2,"),
            5,
            BackupLimits::default(),
            &mut writer,
            &mut entries,
            &mut summary,
        )
        .unwrap();
        assert_eq!(summary.skipped, 1);
        walk_renamed(
            &maildir.join("cur"),
            relative,
            &maildir.join("cur/1:2,"),
            5,
            BackupLimits::default(),
            &mut writer,
            &mut entries,
            &mut summary,
        )
        .unwrap();
        assert_eq!(summary.skipped, 0);
        assert_eq!(summary.files, 1);
        assert_eq!(entries[0].path, format!("{relative}/1:2,S"));
        // Gone for good: stays skipped.
        walk_renamed(
            &maildir.join("cur"),
            relative,
            &maildir.join("cur/9:2,"),
            5,
            BackupLimits::default(),
            &mut writer,
            &mut entries,
            &mut summary,
        )
        .unwrap();
        assert_eq!(summary.files, 1);
    }

    #[test]
    fn hash_mismatch_and_symlinks_are_rejected() {
        let (root, source) = source();
        let backup = root.path().join("backup");
        create(&source, &backup, &["mail"], BackupLimits::default()).unwrap();
        let manifest = Manifest::read(&backup, BackupLimits::default()).unwrap();
        let file = manifest
            .entries
            .iter()
            .find(|entry| !entry.directory)
            .unwrap();
        let object = manifest.object(file);
        let mut bytes = fs::read(&object).unwrap();
        bytes[0] ^= 0xff;
        fs::write(&object, bytes).unwrap();
        let target = destination(root.path());
        assert_eq!(
            restore(&backup, &target, &["mail"], BackupLimits::default()),
            Err(BackupError::HashMismatch)
        );
        assert!(!target.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_source = root.path().join("link-source");
            fs::create_dir(&link_source).unwrap();
            symlink("/etc/passwd", link_source.join("secret")).unwrap();
            assert_eq!(
                create(
                    &link_source,
                    &root.path().join("link-backup"),
                    &["secret"],
                    BackupLimits::default()
                ),
                Err(BackupError::Symlink)
            );
        }
    }

    #[test]
    fn traversal_entries_in_the_manifest_are_rejected() {
        let (root, source) = source();
        let backup = root.path().join("backup");
        create(&source, &backup, &["mail"], BackupLimits::default()).unwrap();
        let manifest = backup.join("manifest");
        let mut text = fs::read_to_string(&manifest).unwrap();
        let encoded = STANDARD.encode("../escape");
        text = format!("{text}file {encoded} 0 {} 0 0 0\n", "0".repeat(64));
        fs::write(&manifest, text).unwrap();
        let target = destination(root.path());
        assert_eq!(
            restore(&backup, &target, &["mail"], BackupLimits::default()),
            Err(BackupError::InvalidPath)
        );
        assert!(!target.exists());
        assert!(!root.path().join("escape").exists());
    }

    #[test]
    fn entries_outside_the_restore_scope_are_rejected() {
        let (root, source) = source();
        let backup = root.path().join("backup");
        create(
            &source,
            &backup,
            &["mail", "queue"],
            BackupLimits::default(),
        )
        .unwrap();
        let target = destination(root.path());
        assert_eq!(
            restore(&backup, &target, &["mail"], BackupLimits::default()),
            Err(BackupError::InvalidPath)
        );
        assert!(!target.exists());
    }

    fn store_files(store: &Path) -> usize {
        fs::read_dir(store)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().len() == 2)
            .map(|entry| fs::read_dir(entry.path()).unwrap().count())
            .sum()
    }

    #[test]
    fn unchanged_files_are_neither_stored_nor_read_again() {
        let (root, source) = source();
        let limits = BackupLimits::default();
        let includes = ["mail", "queue"];
        create(&source, &root.path().join("b1"), &includes, limits).unwrap();
        let store = root.path().join(STORE);
        assert_eq!(store_files(&store), 2);
        create(&source, &root.path().join("b2"), &includes, limits).unwrap();
        assert_eq!(store_files(&store), 2, "nothing new to store");

        // Same size and mtime: the hash is reused without reading (the
        // documented trade-off), so no object is added.
        let job = source.join("queue/jobs/job.job");
        let mtime = job.metadata().unwrap().modified().unwrap();
        fs::write(&job, b"QUEUE-JOB").unwrap();
        File::options()
            .write(true)
            .open(&job)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        create(&source, &root.path().join("b3"), &includes, limits).unwrap();
        assert_eq!(store_files(&store), 2);

        // A real change (new size) is stored, and identical contents under
        // two paths are stored once.
        fs::write(&job, b"queue-job-2").unwrap();
        fs::write(source.join("queue/jobs/copy.job"), b"queue-job-2").unwrap();
        create(&source, &root.path().join("b4"), &includes, limits).unwrap();
        assert_eq!(store_files(&store), 3);
        let restored = root.path().join("r4");
        restore(&root.path().join("b4"), &restored, &includes, limits).unwrap();
        assert_eq!(
            fs::read(restored.join("queue/jobs/copy.job")).unwrap(),
            b"queue-job-2"
        );
        let modified = |path: &Path| path.metadata().unwrap().modified().unwrap();
        assert_eq!(
            modified(&restored.join("queue/jobs/job.job")),
            modified(&job),
            "the mtime is restored"
        );
    }

    /// A format-1 backup as older releases wrote it.
    fn write_v1(backup: &Path, files: &[(&str, &[u8])]) {
        fs::create_dir_all(backup.join("objects")).unwrap();
        let mut lines = String::new();
        let mut total = 0;
        for (number, (path, bytes)) in files.iter().enumerate() {
            fs::write(backup.join("objects").join(object_name(number)), bytes).unwrap();
            let hash = hex(&Sha256::digest(bytes));
            let encoded = STANDARD.encode(path);
            lines.push_str(&format!(
                "file {encoded} {} {hash} {number:08}\n",
                bytes.len()
            ));
            total += bytes.len();
        }
        let manifest = format!("{HEADER}\nfiles {}\nbytes {total}\n{lines}", files.len());
        fs::write(backup.join("manifest"), manifest).unwrap();
    }

    #[test]
    fn format_1_backups_still_restore_and_verify_and_gc_leaves_them_alone() {
        let root = tempfile::tempdir().unwrap();
        let old = root.path().join("rmail-20261101-000000");
        write_v1(
            &old,
            &[("mail/a/Maildir/cur/1:2,S", b"one"), ("mail/b", b"two")],
        );
        let restored = root.path().join("restored");
        restore(&old, &restored, &["mail"], BackupLimits::default()).unwrap();
        assert_eq!(
            fs::read(restored.join("mail/a/Maildir/cur/1:2,S")).unwrap(),
            b"one"
        );
        assert_eq!(verify(&old, false).unwrap().failed, 0);
        assert_eq!(manifest_totals(&old), Some((1, 6)));

        let (_source_root, source) = source();
        let new = root.path().join("rmail-20261102-000000");
        create(&source, &new, &["mail"], BackupLimits::default()).unwrap();
        assert_eq!(manifest_totals(&new), Some((2, 20)));
        gc(&root.path().join(STORE)).unwrap();
        assert!(old.join("objects/00000000").is_file());
        assert!(old.join("objects/00000001").is_file());
    }

    #[test]
    fn gc_removes_only_objects_no_complete_manifest_references() {
        let (root, source) = source();
        let limits = BackupLimits::default();
        let message = source.join("mail/example.test/alice/Maildir/new/message");
        create(&source, &root.path().join("b1"), &["mail"], limits).unwrap();
        fs::write(&message, b"changed").unwrap();
        create(&source, &root.path().join("b2"), &["mail"], limits).unwrap();
        let store = root.path().join(STORE);
        assert_eq!(store_files(&store), 2);
        // b1 still references the old contents.
        assert_eq!(gc(&store).unwrap().removed, 0);
        // An interrupted run: a stray temporary object and a staging dir
        // with a partial manifest.
        fs::write(store.join(".tmp.1.1"), b"partial").unwrap();
        let staging = root.path().join(".rmail-backup.1.1.tmp");
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("manifest"), b"rmail-backup 2\nfi").unwrap();

        fs::remove_dir_all(root.path().join("b1")).unwrap();
        let summary = gc(&store).unwrap();
        assert_eq!((summary.kept, summary.removed, summary.bytes), (1, 1, 7));
        assert!(!store.join(".tmp.1.1").exists());
        restore(
            &root.path().join("b2"),
            &root.path().join("r2"),
            &["mail"],
            limits,
        )
        .unwrap();

        // An unreadable complete manifest stops the collection before it
        // deletes anything.
        let orphan = "ab".repeat(32);
        fs::create_dir_all(store.join("ab")).unwrap();
        fs::write(store.join("ab").join(&orphan), b"orphan").unwrap();
        fs::create_dir(root.path().join("b3")).unwrap();
        fs::write(root.path().join("b3/manifest"), b"rmail-backup 2\nbroken").unwrap();
        assert_eq!(gc(&store), Err(BackupError::Corrupt));
        assert!(store.join("ab").join(&orphan).exists());
    }

    #[test]
    fn any_named_backup_keeps_its_objects_and_dot_targets_are_refused() {
        let (root, source) = source();
        let limits = BackupLimits::default();
        assert_eq!(
            create(&source, &root.path().join(".manual"), &["mail"], limits),
            Err(BackupError::InvalidPath)
        );
        create(&source, &root.path().join("b1"), &["mail"], limits).unwrap();
        // Renamed by an operator: still a complete backup.
        fs::rename(root.path().join("b1"), root.path().join(".kept")).unwrap();
        let store = root.path().join(STORE);
        assert_eq!(gc(&store).unwrap().removed, 0);
        restore(
            &root.path().join(".kept"),
            &root.path().join("r"),
            &["mail"],
            limits,
        )
        .unwrap();
    }

    #[test]
    fn verify_reports_a_corrupted_object_and_the_lock_is_exclusive() {
        let (root, source) = source();
        let backup = root.path().join("b1");
        create(
            &source,
            &backup,
            &["mail", "queue"],
            BackupLimits::default(),
        )
        .unwrap();
        assert_eq!(
            verify(&backup, false).unwrap(),
            VerifySummary {
                objects: 2,
                bytes: 29,
                failed: 0
            }
        );
        let manifest = Manifest::read(&backup, BackupLimits::default()).unwrap();
        let file = manifest
            .entries
            .iter()
            .find(|entry| !entry.directory)
            .unwrap();
        let object = manifest.object(file);

        // A wrong size in a manifest fails it but never touches the shared,
        // intact object.
        let wrong = root.path().join("wrong");
        fs::create_dir(&wrong).unwrap();
        let text = fs::read_to_string(backup.join("manifest")).unwrap();
        let line = format!("{} {} ", file.bytes, file.hash);
        let bad = text.replacen(&line, &format!("{} {} ", file.bytes + 1, file.hash), 1);
        let bad = bad.replacen("bytes 29\n", "bytes 30\n", 1);
        fs::write(wrong.join("manifest"), bad).unwrap();
        assert_eq!(verify(&wrong, true).unwrap().failed, 1);
        assert!(object.is_file());
        fs::remove_dir_all(&wrong).unwrap();

        fs::write(&object, b"Subject: y\r\n\r\nbody\r\n").unwrap();
        let report = verify(&backup, false).unwrap();
        assert_eq!((report.objects, report.failed), (2, 1));
        assert!(object.is_file(), "no repair without the flag");
        // Without repair the next backup would reference the damaged copy;
        // with it the file is read and stored again.
        assert_eq!(verify(&backup, true).unwrap().failed, 1);
        let mut aside = object.clone().into_os_string();
        aside.push(".bad");
        assert!(Path::new(&aside).is_file());
        create(
            &source,
            &root.path().join("b2"),
            &["mail", "queue"],
            BackupLimits::default(),
        )
        .unwrap();
        assert_eq!(verify(&root.path().join("b2"), false).unwrap().failed, 0);
        assert_eq!(
            verify(&backup, false).unwrap().failed,
            0,
            "same contents, same object"
        );
        let store = store_for(&backup).unwrap();
        assert_eq!(gc(&store).unwrap().removed, 1, "the set-aside copy");
        assert!(!Path::new(&aside).exists());

        let lock = lock_store(&store).unwrap();
        assert_eq!(lock_store(&store).err(), Some(BackupError::Busy));
        drop(lock);
        assert!(lock_store(&store).is_ok());
    }
}
