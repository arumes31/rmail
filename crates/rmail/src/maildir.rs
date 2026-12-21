//! Bounded Maildir storage (Maildir++ layout).
//!
//! Standard `cur/{new,tmp}` delivery: a message is written to a unique file in
//! `tmp`, fsynced, then renamed into `new`. No partial message is ever visible
//! in `new`, and an existing name is never reused or overwritten.
//!
//! Layout validation refuses symlinked roots and subdirectories. Listing skips
//! symlinked entries, parses the `:2,` flag suffix, and stops at the configured
//! entry bound instead of silently claiming a complete listing. This module
//! owns no UID/GID logic and no IMAP session.

use crate::util::sync_dir;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_MESSAGE_CEILING: u64 = 1024 * 1024 * 1024;
pub const MAX_ENTRY_CEILING: usize = 1_000_000;
// The six standard flags (DFPRST) plus Dovecot keyword letters a-z.
pub const MAX_FLAG_COUNT: usize = 32;

static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaildirLimits {
    pub max_message_bytes: u64,
    pub max_entries: usize,
    pub max_flags: usize,
}

impl Default for MaildirLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: 100 * 1024 * 1024,
            max_entries: 100_000,
            max_flags: MAX_FLAG_COUNT,
        }
    }
}

impl MaildirLimits {
    pub fn validate(self) -> Result<(), MaildirError> {
        if !(1..=MAX_MESSAGE_CEILING).contains(&self.max_message_bytes)
            || !(1..=MAX_ENTRY_CEILING).contains(&self.max_entries)
            || self.max_flags > MAX_FLAG_COUNT
        {
            return Err(MaildirError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaildirLocation {
    New,
    Cur,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaildirEntry {
    pub path: PathBuf,
    /// Unique Maildir name without the `:2,` suffix.
    pub unique: String,
    pub location: MaildirLocation,
    pub bytes: u64,
    /// Sorted, de-duplicated flag letters from the `:2,` suffix.
    pub flags: Vec<char>,
    /// File modification time (IMAP INTERNALDATE), from the listing's stat.
    pub modified: SystemTime,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaildirListing {
    pub entries: Vec<MaildirEntry>,
    /// More entries existed than the limit allowed.
    pub truncated: bool,
    /// Entries skipped because they were symlinks or non-regular files.
    pub skipped: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaildirError {
    Io,
    InvalidRoot,
    InvalidLimits,
    TooLarge,
    InvalidFlags,
    Conflict,
}

impl std::fmt::Display for MaildirError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Io => "maildir I/O failed",
            Self::InvalidRoot => "invalid maildir root",
            Self::InvalidLimits => "invalid maildir limits",
            Self::TooLarge => "message exceeds the maildir limit",
            Self::InvalidFlags => "invalid maildir flags",
            Self::Conflict => "maildir entry name conflict",
        })
    }
}

impl std::error::Error for MaildirError {}

/// One validated Maildir. Construct with [`Maildir::open`] or [`Maildir::create`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Maildir {
    root: PathBuf,
}

impl Maildir {
    /// Create the root and `cur/new/tmp` with private permissions when missing.
    pub fn create(root: impl Into<PathBuf>) -> Result<Self, MaildirError> {
        let root = root.into();
        create_private_dir(&root)?;
        for sub in ["cur", "new", "tmp"] {
            create_private_dir(&root.join(sub))?;
        }
        Self::open(root)
    }

    /// Validate an existing complete Maildir layout.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, MaildirError> {
        let root = root.into();
        require_directory(&root)?;
        for sub in ["cur", "new", "tmp"] {
            require_directory(&root.join(sub))?;
        }
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Atomically publish one message into `new/`.
    pub fn deliver(
        &self,
        bytes: &[u8],
        limits: MaildirLimits,
    ) -> Result<MaildirEntry, MaildirError> {
        limits.validate()?;
        if bytes.len() as u64 > limits.max_message_bytes {
            return Err(MaildirError::TooLarge);
        }
        // Dovecot size fields let readers list without reading every message.
        // W= is Dovecot's: the size with each bare LF as CRLF, which is what
        // IMAP serves (maildir_mailbox::crlf).
        // A message with NUL (IMAP BINARY APPEND) is served in its textual
        // form (binary parts base64-encoded): W= is that size.
        let served = match crate::imap_mime::textual(bytes) {
            Some(text) => text.len(),
            None => {
                bytes.len()
                    + (0..bytes.len())
                        .filter(|&i| bytes[i] == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
                        .count()
            }
        };
        let unique = format!("{},S={},W={served}", unique_name(), bytes.len());
        let tmp = self.root.join("tmp").join(&unique);
        let published = self.root.join("new").join(&unique);

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file: File = options.open(&tmp).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                MaildirError::Conflict
            } else {
                MaildirError::Io
            }
        })?;

        let outcome = (|| -> Result<(), MaildirError> {
            file.write_all(bytes).map_err(|_| MaildirError::Io)?;
            file.sync_all().map_err(|_| MaildirError::Io)?;
            drop(file);
            fs::rename(&tmp, &published).map_err(|_| MaildirError::Io)?;
            sync_dir(&self.root.join("new"));
            Ok(())
        })();

        if outcome.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        outcome?;
        Ok(MaildirEntry {
            path: published.clone(),
            unique,
            location: MaildirLocation::New,
            bytes: bytes.len() as u64,
            flags: Vec::new(),
            modified: fs::metadata(&published)
                .and_then(|metadata| metadata.modified())
                .unwrap_or_else(|_| SystemTime::now()),
        })
    }

    /// List `new/` and `cur/` in stable name order, bounded by `limits`.
    pub fn list(&self, limits: MaildirLimits) -> Result<MaildirListing, MaildirError> {
        limits.validate()?;
        let mut listing = MaildirListing::default();
        for location in [MaildirLocation::New, MaildirLocation::Cur] {
            let directory = match location {
                MaildirLocation::New => self.root.join("new"),
                MaildirLocation::Cur => self.root.join("cur"),
            };
            require_directory(&directory)?;
            let entries = fs::read_dir(&directory).map_err(|_| MaildirError::Io)?;
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(_) => {
                        listing.skipped = listing.skipped.saturating_add(1);
                        continue;
                    }
                };
                let path = entry.path();
                let metadata = match fs::symlink_metadata(&path) {
                    Ok(metadata) => metadata,
                    Err(_) => {
                        listing.skipped = listing.skipped.saturating_add(1);
                        continue;
                    }
                };
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    listing.skipped = listing.skipped.saturating_add(1);
                    continue;
                }
                if listing.entries.len() >= limits.max_entries {
                    listing.truncated = true;
                    break;
                }
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    listing.skipped = listing.skipped.saturating_add(1);
                    continue;
                };
                let (unique, flags) = parse_name(&name, limits.max_flags);
                listing.entries.push(MaildirEntry {
                    path,
                    unique,
                    location,
                    bytes: metadata.len(),
                    flags,
                    modified: metadata.modified().unwrap_or(UNIX_EPOCH),
                });
            }
            if listing.truncated {
                break;
            }
        }
        listing
            .entries
            .sort_by(|a, b| a.unique.cmp(&b.unique).then(a.path.cmp(&b.path)));
        Ok(listing)
    }

    /// `(messages, unseen)` from the file names in `cur/` and `new/` alone (no
    /// per-file stat); `TooLarge` past `limits.max_entries`, as [`Self::list`]
    /// truncates.
    pub fn counts(&self, limits: MaildirLimits) -> Result<(usize, usize), MaildirError> {
        limits.validate()?;
        let mut seen = std::collections::HashMap::new();
        let mut files = 0usize;
        // cur/ first: a message briefly in both keeps its cur/ flags, as list() does.
        for sub in ["cur", "new"] {
            for entry in fs::read_dir(self.root.join(sub)).map_err(|_| MaildirError::Io)? {
                let Ok(entry) = entry else { continue };
                // The directory entry's type, not following symlinks, as list() skips them.
                if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                    continue;
                }
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                files += 1;
                if files > limits.max_entries {
                    return Err(MaildirError::TooLarge);
                }
                let (unique, flags) = parse_name(&name, limits.max_flags);
                seen.entry(unique).or_insert(flags.contains(&'S'));
            }
        }
        let unseen = seen.values().filter(|seen| !**seen).count();
        Ok((seen.len(), unseen))
    }

    /// Move `entry` into `cur/` with exactly `flags` (sorted, de-duplicated).
    pub fn set_flags(
        &self,
        entry: &MaildirEntry,
        flags: &[char],
        limits: MaildirLimits,
    ) -> Result<MaildirEntry, MaildirError> {
        limits.validate()?;
        let flags = normalize_flags(flags, limits.max_flags)?;
        let directory = self.root.join(match entry.location {
            MaildirLocation::New => "new",
            MaildirLocation::Cur => "cur",
        });
        let source = entry.path.clone();
        if source.parent() != Some(directory.as_path()) {
            return Err(MaildirError::Conflict);
        }
        let Some(name) = source.file_name().and_then(|name| name.to_str()) else {
            return Err(MaildirError::Conflict);
        };
        let remainder = name
            .strip_prefix(&entry.unique)
            .ok_or(MaildirError::Conflict)?;
        if !(remainder.is_empty() || remainder.starts_with(":2,")) {
            return Err(MaildirError::Conflict);
        }
        let metadata = fs::symlink_metadata(&source).map_err(|_| MaildirError::Io)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(MaildirError::InvalidRoot);
        }
        let suffix = if flags.is_empty() {
            String::new()
        } else {
            format!(":2,{}", flags.iter().collect::<String>())
        };
        let target = self
            .root
            .join("cur")
            .join(format!("{}{suffix}", entry.unique));
        if target == source {
            return Ok(MaildirEntry {
                path: target,
                location: MaildirLocation::Cur,
                flags: flags.to_vec(),
                ..entry.clone()
            });
        }
        if fs::symlink_metadata(&target).is_ok() {
            return Err(MaildirError::Conflict);
        }
        // No directory fsync per message (STORE 1:* would do thousands): a
        // caller storing new mail calls [`Self::sync`] once.
        fs::rename(&source, &target).map_err(|_| MaildirError::Io)?;
        Ok(MaildirEntry {
            path: target,
            unique: entry.unique.clone(),
            location: MaildirLocation::Cur,
            bytes: metadata.len(),
            flags: flags.to_vec(),
            modified: entry.modified,
        })
    }

    /// Re-describe a file previously listed from this Maildir (for example a
    /// snapshot's path) without listing the folder again. `None` when the path
    /// is not a regular file directly in `new/` or `cur/` (renamed or removed).
    pub fn entry_at(&self, path: &Path, limits: MaildirLimits) -> Option<MaildirEntry> {
        let location = if path.parent() == Some(self.root.join("new").as_path()) {
            MaildirLocation::New
        } else if path.parent() == Some(self.root.join("cur").as_path()) {
            MaildirLocation::Cur
        } else {
            return None;
        };
        let metadata = fs::symlink_metadata(path).ok()?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return None;
        }
        let (unique, flags) = parse_name(path.file_name()?.to_str()?, limits.max_flags);
        Some(MaildirEntry {
            path: path.to_path_buf(),
            unique,
            location,
            bytes: metadata.len(),
            flags,
            modified: metadata.modified().unwrap_or(UNIX_EPOCH),
        })
    }

    /// Delete one entry after re-checking that its path is the expected regular
    /// file inside this Maildir.
    pub fn remove(&self, entry: &MaildirEntry) -> Result<(), MaildirError> {
        let directory = self.root.join(match entry.location {
            MaildirLocation::New => "new",
            MaildirLocation::Cur => "cur",
        });
        if entry.path.parent() != Some(directory.as_path()) {
            return Err(MaildirError::Conflict);
        }
        let Some(name) = entry.path.file_name().and_then(|name| name.to_str()) else {
            return Err(MaildirError::Conflict);
        };
        let remainder = name
            .strip_prefix(&entry.unique)
            .ok_or(MaildirError::Conflict)?;
        if !(remainder.is_empty() || remainder.starts_with(":2,")) {
            return Err(MaildirError::Conflict);
        }
        let metadata = fs::symlink_metadata(&entry.path).map_err(|_| MaildirError::Io)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(MaildirError::InvalidRoot);
        }
        fs::remove_file(&entry.path).map_err(|_| MaildirError::Io)?;
        Ok(())
    }

    /// Put a message back under its own Maildir file `name` (a restore from
    /// a backup): `write` creates a new file in `tmp/`, which is then linked
    /// into `new/` or `cur/`, never over an existing file. Only the standard flags
    /// are kept; keyword letters index a keywords file that is not restored.
    /// Call [`Self::sync`] after a batch.
    pub fn restore(
        &self,
        name: &str,
        location: MaildirLocation,
        write: impl FnOnce(&Path) -> Result<(), MaildirError>,
    ) -> Result<PathBuf, MaildirError> {
        if name.is_empty()
            || name.len() > 255
            || name.starts_with('.')
            || name.contains(['/', '\\'])
            || name.chars().any(char::is_control)
        {
            return Err(MaildirError::InvalidRoot);
        }
        let (unique, flags) = parse_name(name, MAX_FLAG_COUNT);
        let target = match location {
            MaildirLocation::New => self.root.join("new").join(&unique),
            MaildirLocation::Cur => {
                let flags: String = flags.iter().filter(|f| "DFPRST".contains(**f)).collect();
                self.root.join("cur").join(format!("{unique}:2,{flags}"))
            }
        };
        // A fresh tmp name: a crashed restore may have left `tmp/<unique>`.
        let tmp = self.root.join("tmp").join(unique_name());
        if let Err(error) = write(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(error);
        }
        // A hard link never replaces a file that appeared meanwhile (a
        // rename would); tmp/ and new/cur/ share the file system.
        let linked = fs::hard_link(&tmp, &target);
        let _ = fs::remove_file(&tmp);
        match linked {
            Ok(()) => Ok(target),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                Err(MaildirError::Conflict)
            }
            Err(_) => Err(MaildirError::Io),
        }
    }

    /// Make the renames and removals in `new/` and `cur/` durable (once
    /// after a batch; [`Self::set_flags`] and [`Self::remove`] do not).
    pub fn sync(&self) {
        sync_dir(&self.root.join("new"));
        sync_dir(&self.root.join("cur"));
    }
}

fn unique_name() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let counter = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let host = std::env::var("HOSTNAME")
        .ok()
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.')
                .take(64)
                .collect::<String>()
        })
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "localhost".to_owned());
    let nonce = crate::util::random_hex(4).unwrap_or_default();
    // Zero-padded nanoseconds keep name order equal to delivery order.
    format!(
        "{}.{:09}.{}.{}.{}.{}",
        now.as_secs(),
        now.subsec_nanos(),
        std::process::id(),
        counter,
        nonce,
        host
    )
}

fn parse_name(name: &str, max_flags: usize) -> (String, Vec<char>) {
    let Some((unique, suffix)) = name.rsplit_once(":2,") else {
        return (name.to_owned(), Vec::new());
    };
    let mut flags: Vec<char> = suffix
        .chars()
        .filter(|flag| flag.is_ascii_alphabetic())
        .collect();
    flags.sort_unstable();
    flags.dedup();
    flags.truncate(max_flags);
    (unique.to_owned(), flags)
}

fn normalize_flags(flags: &[char], max_flags: usize) -> Result<Vec<char>, MaildirError> {
    if flags.len() > max_flags || flags.iter().any(|flag| !flag.is_ascii_alphabetic()) {
        return Err(MaildirError::InvalidFlags);
    }
    let mut flags = flags.to_vec();
    flags.sort_unstable();
    flags.dedup();
    if flags.len() > max_flags {
        return Err(MaildirError::InvalidFlags);
    }
    Ok(flags)
}

fn require_directory(path: &Path) -> Result<(), MaildirError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| MaildirError::InvalidRoot)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(MaildirError::InvalidRoot);
    }
    Ok(())
}

fn create_private_dir(path: &Path) -> Result<(), MaildirError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(MaildirError::InvalidRoot);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|_| MaildirError::Io)?;
            require_directory(path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(|_| MaildirError::Io)?;
            }
        }
        Err(_) => return Err(MaildirError::Io),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_never_replaces_a_file_and_ignores_stale_tmp_files() {
        let root = tempfile::tempdir().unwrap();
        let maildir = Maildir::create(root.path().join("Maildir")).unwrap();
        let fill = |body: &'static [u8]| {
            move |tmp: &Path| fs::write(tmp, body).map_err(|_| MaildirError::Io)
        };
        // Left by a crashed restore.
        fs::write(maildir.root().join("tmp/1.a.host"), b"stale").unwrap();
        let path = maildir
            .restore("1.a.host:2,Sa", MaildirLocation::Cur, fill(b"one"))
            .unwrap();
        assert_eq!(path, maildir.root().join("cur/1.a.host:2,S"));
        assert_eq!(fs::read(&path).unwrap(), b"one");
        assert_eq!(
            maildir.restore("1.a.host:2,Sa", MaildirLocation::Cur, fill(b"two")),
            Err(MaildirError::Conflict)
        );
        assert_eq!(fs::read(&path).unwrap(), b"one");
        assert_eq!(
            fs::read_dir(maildir.root().join("tmp")).unwrap().count(),
            1,
            "only the stale file"
        );
        assert!(
            maildir
                .restore("../x", MaildirLocation::New, fill(b"x"))
                .is_err()
        );
    }

    #[test]
    fn unique_names_have_fixed_width_nanoseconds() {
        let name = unique_name();
        let nanos = name.split('.').nth(1).unwrap();
        assert_eq!(nanos.len(), 9, "{name}");
        // Fixed width makes string order follow time order.
        assert!("1700000000.099000000" < "1700000000.100000000");
    }

    fn maildir() -> (tempfile::TempDir, Maildir) {
        let root = tempfile::tempdir().unwrap();
        let maildir = Maildir::create(root.path().join("Maildir")).unwrap();
        (root, maildir)
    }

    #[test]
    fn create_initializes_private_layout_idempotently() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Maildir");
        let maildir = Maildir::create(&path).unwrap();
        for sub in ["cur", "new", "tmp"] {
            assert!(path.join(sub).is_dir(), "{sub}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for sub in [".", "cur", "new", "tmp"] {
                let mode = fs::metadata(path.join(sub)).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700, "{sub}");
            }
        }
        assert!(Maildir::create(&path).is_ok());
        assert_eq!(Maildir::open(&path).unwrap(), maildir);
    }

    #[test]
    fn delivery_publishes_only_into_new_and_cleans_tmp() {
        let (_root, maildir) = maildir();
        let limits = MaildirLimits::default();
        let first = maildir
            .deliver(b"Subject: one\r\n\r\nbody\r\n", limits)
            .unwrap();
        let second = maildir
            .deliver(b"Subject: two\r\n\r\nbody\r\n", limits)
            .unwrap();
        assert_ne!(first.unique, second.unique);
        assert_eq!(first.location, MaildirLocation::New);
        assert!(first.path.starts_with(maildir.root().join("new")));
        assert_eq!(
            fs::read(&first.path).unwrap(),
            b"Subject: one\r\n\r\nbody\r\n"
        );
        assert_eq!(fs::read_dir(maildir.root().join("new")).unwrap().count(), 2);
        assert_eq!(fs::read_dir(maildir.root().join("cur")).unwrap().count(), 0);
        assert_eq!(fs::read_dir(maildir.root().join("tmp")).unwrap().count(), 0);
    }

    #[test]
    fn oversized_messages_are_rejected_without_artifacts() {
        let (_root, maildir) = maildir();
        let limits = MaildirLimits {
            max_message_bytes: 4,
            ..MaildirLimits::default()
        };
        assert_eq!(
            maildir.deliver(b"12345", limits),
            Err(MaildirError::TooLarge)
        );
        assert_eq!(fs::read_dir(maildir.root().join("new")).unwrap().count(), 0);
        assert_eq!(fs::read_dir(maildir.root().join("tmp")).unwrap().count(), 0);
    }

    #[test]
    fn listing_parses_flags_and_reports_truncation() {
        let (_root, maildir) = maildir();
        fs::write(maildir.root().join("new").join("a"), b"one").unwrap();
        fs::write(maildir.root().join("cur").join("b:2,SF"), b"two").unwrap();
        fs::write(maildir.root().join("cur").join("c:2,S"), b"three").unwrap();

        let full = maildir.list(MaildirLimits::default()).unwrap();
        assert_eq!(full.entries.len(), 3);
        assert!(!full.truncated);
        assert_eq!(full.entries[0].unique, "a");
        assert_eq!(full.entries[0].location, MaildirLocation::New);
        assert_eq!(full.entries[1].unique, "b");
        assert_eq!(full.entries[1].flags, vec!['F', 'S']);
        assert_eq!(full.entries[2].flags, vec!['S']);

        let bounded = maildir
            .list(MaildirLimits {
                max_entries: 2,
                ..MaildirLimits::default()
            })
            .unwrap();
        assert_eq!(bounded.entries.len(), 2);
        assert!(bounded.truncated);
    }

    #[test]
    fn set_flags_moves_to_cur_and_refuses_conflicts() {
        let (_root, maildir) = maildir();
        let limits = MaildirLimits::default();
        let entry = maildir.deliver(b"message", limits).unwrap();

        let moved = maildir.set_flags(&entry, &['S', 'F', 'S'], limits).unwrap();
        assert_eq!(moved.location, MaildirLocation::Cur);
        assert_eq!(moved.flags, vec!['F', 'S']);
        assert!(moved.path.starts_with(maildir.root().join("cur")));
        assert!(moved.path.to_string_lossy().ends_with(":2,FS"));
        assert!(!entry.path.exists());
        assert_eq!(fs::read(&moved.path).unwrap(), b"message");

        // Repeating the same flags is idempotent.
        let again = maildir.set_flags(&moved, &['S', 'F'], limits).unwrap();
        assert_eq!(again.path, moved.path);

        // A pre-existing target is never overwritten.
        let fresh = maildir.deliver(b"other", limits).unwrap();
        let conflict = maildir
            .root()
            .join("cur")
            .join(format!("{}:2,S", fresh.unique));
        fs::write(&conflict, b"keep").unwrap();
        assert_eq!(
            maildir.set_flags(&fresh, &['S'], limits),
            Err(MaildirError::Conflict)
        );
        assert_eq!(fs::read(&conflict).unwrap(), b"keep");

        for invalid in [vec!['1'], vec!['S', '\\'], vec!['S'; MAX_FLAG_COUNT + 1]] {
            assert_eq!(
                maildir.set_flags(&fresh, &invalid, limits),
                Err(MaildirError::InvalidFlags)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_layout_and_entries_are_refused_or_skipped() {
        use std::os::unix::fs::symlink;

        // A symlinked new/ is not a Maildir.
        let root = tempfile::tempdir().unwrap();
        let maildir = Maildir::create(root.path().join("Maildir")).unwrap();
        let outside = root.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::remove_dir(maildir.root().join("new")).unwrap();
        symlink(&outside, maildir.root().join("new")).unwrap();
        assert_eq!(
            Maildir::open(maildir.root()),
            Err(MaildirError::InvalidRoot)
        );
        assert_eq!(
            maildir.list(MaildirLimits::default()),
            Err(MaildirError::InvalidRoot)
        );

        // A symlinked entry is skipped and its target is untouched.
        let root = tempfile::tempdir().unwrap();
        let maildir = Maildir::create(root.path().join("Maildir")).unwrap();
        let target = root.path().join("outside.txt");
        fs::write(&target, b"outside").unwrap();
        fs::write(maildir.root().join("cur").join("real"), b"inside").unwrap();
        symlink(&target, maildir.root().join("cur").join("linked")).unwrap();
        let listing = maildir.list(MaildirLimits::default()).unwrap();
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].unique, "real");
        assert_eq!(listing.skipped, 1);
        assert_eq!(fs::read(&target).unwrap(), b"outside");
    }

    #[test]
    fn invalid_limits_are_rejected() {
        assert!(MaildirLimits::default().validate().is_ok());
        for limits in [
            MaildirLimits {
                max_message_bytes: 0,
                ..MaildirLimits::default()
            },
            MaildirLimits {
                max_message_bytes: MAX_MESSAGE_CEILING + 1,
                ..MaildirLimits::default()
            },
            MaildirLimits {
                max_entries: 0,
                ..MaildirLimits::default()
            },
            MaildirLimits {
                max_flags: MAX_FLAG_COUNT + 1,
                ..MaildirLimits::default()
            },
        ] {
            assert_eq!(limits.validate(), Err(MaildirError::InvalidLimits));
        }
        let (_root, maildir) = maildir();
        assert_eq!(
            maildir.deliver(
                b"x",
                MaildirLimits {
                    max_flags: MAX_FLAG_COUNT + 1,
                    ..MaildirLimits::default()
                }
            ),
            Err(MaildirError::InvalidLimits)
        );
    }

    #[test]
    fn entry_at_describes_a_listed_file_without_listing() {
        let (_root, maildir) = maildir();
        let limits = MaildirLimits::default();
        let delivered = maildir.deliver(b"one", limits).unwrap();
        assert_eq!(
            maildir.entry_at(&delivered.path, limits),
            Some(delivered.clone())
        );
        let flagged = maildir.set_flags(&delivered, &['S'], limits).unwrap();
        // The old path is gone after the rename; the new one resolves.
        assert_eq!(maildir.entry_at(&delivered.path, limits), None);
        let found = maildir.entry_at(&flagged.path, limits).unwrap();
        assert_eq!(
            (found.location, found.flags),
            (MaildirLocation::Cur, vec!['S'])
        );
        assert_eq!(found.modified, delivered.modified);
        assert_eq!(
            maildir.entry_at(&maildir.root().join("tmp").join("x"), limits),
            None
        );
    }
}
