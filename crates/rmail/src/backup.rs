//! Bounded, verifiable data-directory backup and restore.
//!
//! A backup is a directory containing a versioned text manifest plus flat
//! objects. Only regular files and directories from the explicitly included
//! top-level entries are copied; symlinks, special files, duplicate paths and
//! traversal names fail closed. Every object is SHA-256 hashed and its size is
//! recorded. Create and restore both stage into a sibling temporary directory
//! and rename on success, so a reader never sees a partial backup/restore.
//!
//! This module does not stop services, snapshot PostgreSQL, rotate or roll
//! back a running instance, and does not run `pg_dump`.

use crate::util::sync_dir;
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

pub const HEADER: &str = "rmail-backup 1";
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
        })
    }
}

impl std::error::Error for BackupError {}

#[derive(Clone, Debug)]
struct Entry {
    path: String,
    directory: bool,
    bytes: u64,
    hash: String,
    object: usize,
}

/// Create a backup of the named top-level entries under `source`.
pub fn create(
    source: &Path,
    target: &Path,
    includes: &[&str],
    limits: BackupLimits,
) -> Result<BackupSummary, BackupError> {
    limits.validate()?;
    require_absolute_dir(source)?;
    require_absent_absolute(target)?;
    if target.starts_with(source) || source.starts_with(target) {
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

    let staging = staging_path(target)?;
    fs::create_dir(&staging).map_err(|_| BackupError::Io)?;
    let outcome = (|| -> Result<BackupSummary, BackupError> {
        fs::create_dir(staging.join("objects")).map_err(|_| BackupError::Io)?;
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
                        &staging,
                        &mut entries,
                        &mut summary,
                    )?;
                }
                Err(_) => return Err(BackupError::Missing),
            }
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

fn walk(
    path: &Path,
    relative: &str,
    depth: u32,
    limits: BackupLimits,
    staging: &Path,
    entries: &mut Vec<Entry>,
    summary: &mut BackupSummary,
) -> Result<(), BackupError> {
    if depth > limits.max_depth {
        return Err(BackupError::TooLarge);
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| BackupError::Io)?;
    if metadata.file_type().is_symlink() {
        return Err(BackupError::Symlink);
    }
    if metadata.is_dir() {
        validate_relative(relative, limits)?;
        entries.push(Entry {
            path: relative.to_owned(),
            directory: true,
            bytes: 0,
            hash: String::new(),
            object: 0,
        });
        summary.directories += 1;
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for entry in fs::read_dir(path).map_err(|_| BackupError::Io)? {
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
        children.sort_by(|left, right| left.0.cmp(&right.0));
        for (child_relative, child_path) in children {
            walk(
                &child_path,
                &child_relative,
                depth + 1,
                limits,
                staging,
                entries,
                summary,
            )?;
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
    let object = summary.files;
    let object_path = staging.join("objects").join(object_name(object));
    let (bytes, hash) = copy_hash(path, &object_path, limits.max_bytes - summary.bytes)?;
    summary.bytes = summary.bytes.saturating_add(bytes);
    summary.files += 1;
    entries.push(Entry {
        path: relative.to_owned(),
        directory: false,
        bytes,
        hash,
        object,
    });
    Ok(())
}

/// Restore a backup into a destination that must not exist yet. Only entries
/// under the top-level `includes` that `create` writes are accepted, so a
/// crafted manifest cannot plant queue jobs or reputation state.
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
    let manifest_path = backup.join("manifest");
    let metadata = fs::symlink_metadata(&manifest_path).map_err(|_| BackupError::Missing)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(BackupError::InvalidPath);
    }
    if metadata.len() > MAX_MANIFEST_BYTES as u64 {
        return Err(BackupError::TooLarge);
    }
    let text = fs::read_to_string(&manifest_path).map_err(|_| BackupError::Io)?;
    let (entries, expected) = parse_manifest(&text, limits)?;
    if entries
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
        for entry in &entries {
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
                let object = backup.join("objects").join(object_name(entry.object));
                let metadata = fs::symlink_metadata(&object).map_err(|_| BackupError::Missing)?;
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(BackupError::InvalidPath);
                }
                let (bytes, hash) = copy_hash(&object, &target, limits.max_bytes)?;
                if bytes != entry.bytes || hash != entry.hash {
                    return Err(BackupError::HashMismatch);
                }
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
                summary.bytes = summary.bytes.saturating_add(bytes);
            }
        }
        if summary.files != expected.files || summary.bytes != expected.bytes {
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

fn parse_manifest(
    text: &str,
    limits: BackupLimits,
) -> Result<(Vec<Entry>, BackupSummary), BackupError> {
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Err(BackupError::Corrupt);
    }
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
                });
            }
            "file" => {
                let size = fields.next().ok_or(BackupError::Corrupt)?;
                let hash = fields.next().ok_or(BackupError::Corrupt)?;
                let object_token = fields.next().ok_or(BackupError::Corrupt)?;
                if fields.next().is_some() {
                    return Err(BackupError::Corrupt);
                }
                let size = size.parse::<u64>().map_err(|_| BackupError::Corrupt)?;
                if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(BackupError::Corrupt);
                }
                let object: usize = object_token.parse().map_err(|_| BackupError::Corrupt)?;
                if object_token != object_name(object) || object >= limits.max_files {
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
                });
            }
            _ => return Err(BackupError::Corrupt),
        }
    }
    if files != expected_files || bytes != expected_bytes {
        return Err(BackupError::Corrupt);
    }
    Ok((
        entries,
        BackupSummary {
            files,
            directories,
            bytes,
        },
    ))
}

fn render_manifest(entries: &[Entry], summary: BackupSummary) -> Result<String, BackupError> {
    let mut out = String::with_capacity(64 + entries.len() * 96);
    out.push_str(HEADER);
    out.push('\n');
    out.push_str(&format!("files {}\n", summary.files));
    out.push_str(&format!("bytes {}\n", summary.bytes));
    for entry in entries {
        let encoded = STANDARD.encode(entry.path.as_bytes());
        if entry.directory {
            out.push_str(&format!("dir {encoded}\n"));
        } else {
            out.push_str(&format!(
                "file {encoded} {} {} {:08}\n",
                entry.bytes, entry.hash, entry.object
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
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    Ok(parent.join(format!(
        ".rmail-backup.{}.{}.tmp",
        std::process::id(),
        counter
    )))
}

fn copy_hash(source: &Path, target: &Path, remaining: u64) -> Result<(u64, String), BackupError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut input = File::open(source).map_err(|_| BackupError::Io)?;
    let mut output = options.open(target).map_err(|_| BackupError::Io)?;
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
        output
            .write_all(&buffer[..read])
            .map_err(|_| BackupError::Io)?;
    }
    output.sync_all().map_err(|_| BackupError::Io)?;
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
            })
            .collect();
        let summary = BackupSummary {
            files: entries.len(),
            directories: 0,
            bytes: 0,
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
        assert!(manifest.starts_with("rmail-backup 1\nfiles 2\nbytes 29\n"));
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
    fn hash_mismatch_and_symlinks_are_rejected() {
        let (root, source) = source();
        let backup = root.path().join("backup");
        create(&source, &backup, &["mail"], BackupLimits::default()).unwrap();
        let object = backup.join("objects").join(object_name(0));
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
        text = format!("{text}file {encoded} 0 {} 00000000\n", "0".repeat(64));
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
}
