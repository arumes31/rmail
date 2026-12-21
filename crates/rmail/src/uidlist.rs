//! Dovecot's `dovecot-uidlist` (format 3): the per-folder map from Maildir
//! file name to IMAP UID. Sharing Dovecot's file keeps the UIDs of mailboxes
//! migrated from another server, so clients do not re-download every folder.
//!
//! ```text
//! 3 V1275660208 N25022 G3085f01b7f11094c501100008c4a11c1
//! 25006 :1276528487.M364837P9451.kurkku,S=1355,W=1394:2,
//! 25017 W2481 :1276533073.M242911P3632.kurkku:2,F
//! ```
//!
//! A file is matched by its base name (before `:`). New files get the next
//! UID, so UIDs only grow. Writers hold `dovecot-uidlist.lock`, write the new
//! content into it and rename it over the list, as Dovecot does. A write keeps
//! every listed entry, so a caller's stale folder listing can never drop or
//! renumber a UID; entries are removed only by [`forget`] after an expunge.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const FILE: &str = "dovecot-uidlist";
#[cfg(test)]
const LOCK: &str = "dovecot-uidlist.lock";
/// A lock older than this is left over from a crashed writer.
const STALE_LOCK: Duration = Duration::from_secs(60);
const LOCK_TRIES: u32 = 100;
const LOCK_WAIT: Duration = Duration::from_millis(20);
/// Larger lists are refused rather than read into memory unbounded.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UidListError {
    /// Locked by another writer for too long, or an I/O failure.
    Unavailable,
    /// No UIDs left (next UID would overflow).
    Exhausted,
}

/// UIDs for the files currently in one folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UidMap {
    pub validity: u32,
    pub next: u32,
    /// Base name -> UID, for the files passed to [`sync`].
    pub uids: HashMap<String, u32>,
}

struct Parsed {
    validity: u32,
    next: u32,
    /// Header fields other than the version, V and N (kept on rewrite).
    extra_header: Vec<String>,
    /// Base name -> (UID, fields between UID and `:`, file name as listed).
    entries: HashMap<String, (u32, String, String)>,
}

fn parse(text: &str) -> Option<Parsed> {
    let mut lines = text.lines();
    let mut header = lines.next()?.split_whitespace();
    if header.next()? != "3" {
        return None;
    }
    let (mut validity, mut next, mut extra_header) = (None, 1u32, Vec::new());
    for field in header {
        // Checked: a field starting with a multi-byte character is just unknown.
        match field.split_at_checked(1) {
            Some(("V", value)) => validity = value.parse().ok().filter(|v| *v != 0),
            Some(("N", value)) => next = value.parse().ok()?,
            _ => extra_header.push(field.to_owned()),
        }
    }
    let mut entries = HashMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (head, filename) = line.split_once(':')?;
        let (uid, fields) = head.split_once(' ')?;
        let uid: u32 = uid.parse().ok().filter(|uid| *uid != 0)?;
        let base = filename.split(':').next()?;
        next = next.max(uid.checked_add(1)?);
        let fields = fields.trim_end();
        let fields = if fields.is_empty() {
            String::new()
        } else {
            format!(" {fields}")
        };
        entries.insert(base.to_owned(), (uid, fields, filename.to_owned()));
    }
    Some(Parsed {
        validity: validity?,
        next,
        extra_header,
        entries,
    })
}

fn read(directory: &Path) -> Result<Option<Parsed>, UidListError> {
    let path = directory.join(FILE);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_FILE_BYTES => {}
        Ok(_) => return Err(UidListError::Unavailable),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(UidListError::Unavailable),
    }
    let bytes = fs::read(&path).map_err(|_| UidListError::Unavailable)?;
    // An unreadable list gets a fresh UIDVALIDITY: clients then resync, which
    // is the IMAP-defined recovery, instead of the folder failing forever.
    Ok(std::str::from_utf8(&bytes).ok().and_then(parse))
}

fn base(filename: &str) -> &str {
    filename.split(':').next().unwrap_or(filename)
}

/// Return UIDs for `files` (current file names in `directory`), assigning
/// new UIDs (in the given order) to files not yet listed.
pub fn sync(directory: &Path, files: &[&str]) -> Result<UidMap, UidListError> {
    let all_listed = |parsed: &Parsed| files.iter().all(|f| parsed.entries.contains_key(base(f)));
    if let Some(parsed) = read(directory)?
        && all_listed(&parsed)
    {
        return Ok(map(&parsed, files));
    }
    let lock = Lock::acquire(directory, FILE)?;
    // Re-read under the lock: another session may have added entries.
    let stored = read(directory)?;
    // A new list is written even for an empty folder: its UIDVALIDITY must
    // stay the same until the first message arrives.
    let new = stored.is_none();
    let mut parsed = stored.unwrap_or_else(|| Parsed {
        validity: fresh_validity(),
        next: 1,
        extra_header: Vec::new(),
        entries: HashMap::new(),
    });
    if all_listed(&parsed) && !new {
        return Ok(map(&parsed, files));
    }
    for file in files {
        if let Some(entry) = parsed.entries.get_mut(base(file)) {
            entry.2 = (*file).to_owned();
        } else if !directory.join("new").join(file).exists()
            && !directory.join("cur").join(file).exists()
        {
            // Moved or expunged since the caller's listing: a UID now would
            // never be forgotten. A renamed file gets one on its next listing.
            continue;
        } else {
            let uid = parsed.next;
            parsed.next = uid.checked_add(1).ok_or(UidListError::Exhausted)?;
            parsed.entries.insert(
                base(file).to_owned(),
                (uid, String::new(), (*file).to_owned()),
            );
        }
    }
    write(lock, &parsed)?;
    Ok(map(&parsed, files))
}

/// Drop the entries of expunged files (by base name or file name). Their UIDs
/// are never reused: `N` keeps the next UID.
pub fn forget(directory: &Path, files: &[&str]) -> Result<(), UidListError> {
    if files.is_empty() || read(directory)?.is_none() {
        return Ok(());
    }
    let lock = Lock::acquire(directory, FILE)?;
    let Some(mut parsed) = read(directory)? else {
        return Ok(());
    };
    let before = parsed.entries.len();
    for file in files {
        parsed.entries.remove(base(file));
    }
    if parsed.entries.len() == before {
        return Ok(());
    }
    write(lock, &parsed)
}

/// UIDVALIDITY and UID -> base name of each recorded file.
pub type Known = (u32, HashMap<u32, String>);

/// UIDVALIDITY and every UID still listed: a UID left out was expunged
/// (only [`forget`] drops entries). `None` without a readable list.
pub fn known(directory: &Path) -> Result<Option<Known>, UidListError> {
    Ok(read(directory)?.map(|parsed| {
        let uids = parsed
            .entries
            .into_iter()
            .map(|(base, (uid, ..))| (uid, base))
            .collect();
        (parsed.validity, uids)
    }))
}

/// Write every entry of `parsed`, in UID order, through the held lock.
fn write(lock: Lock<'_>, parsed: &Parsed) -> Result<(), UidListError> {
    let mut text = format!("3 V{} N{}", parsed.validity, parsed.next);
    for field in &parsed.extra_header {
        text.push(' ');
        text.push_str(field);
    }
    text.push('\n');
    let mut lines: Vec<(u32, &str, &str)> = parsed
        .entries
        .values()
        .map(|(uid, fields, file)| (*uid, fields.as_str(), file.as_str()))
        .collect();
    lines.sort_unstable();
    lines.dedup_by_key(|line| line.0);
    for (uid, fields, file) in lines {
        text.push_str(&format!("{uid}{fields} :{file}\n"));
    }
    lock.commit(text.as_bytes())
}

fn map(parsed: &Parsed, files: &[&str]) -> UidMap {
    UidMap {
        validity: parsed.validity,
        next: parsed.next,
        uids: files
            .iter()
            .filter_map(|f| Some((base(f).to_owned(), parsed.entries.get(base(f))?.0)))
            .collect(),
    }
}

fn fresh_validity() -> u32 {
    static LAST: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_secs());
    let candidate = u32::try_from(secs).unwrap_or(u32::MAX).max(1);
    let mut prev = LAST.load(std::sync::atomic::Ordering::Acquire);
    loop {
        let next = if candidate > prev {
            candidate
        } else if prev == u32::MAX {
            1
        } else {
            prev + 1
        };
        match LAST.compare_exchange_weak(
            prev,
            next,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        ) {
            Ok(_) => return next,
            Err(actual) => prev = actual,
        }
    }
}

/// Dovecot-style dotlock (`<name>.lock`); the new content is written into the
/// lock file itself and renamed over `<name>`. Also guards `dovecot-keywords`.
pub(crate) struct Lock<'a> {
    directory: &'a Path,
    name: &'static str,
    file: Option<fs::File>,
    /// Renamed over `<name>`: the lock file is gone and must not be removed
    /// (it could already be another writer's).
    committed: bool,
}

impl<'a> Lock<'a> {
    pub(crate) fn acquire(directory: &'a Path, name: &'static str) -> Result<Self, UidListError> {
        let path = directory.join(format!("{name}.lock"));
        for _ in 0..LOCK_TRIES {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(file) => {
                    return Ok(Self {
                        directory,
                        name,
                        file: Some(file),
                        committed: false,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if !(is_stale(&path) && take_stale(&path)) {
                        std::thread::sleep(LOCK_WAIT);
                    }
                }
                Err(_) => return Err(UidListError::Unavailable),
            }
        }
        Err(UidListError::Unavailable)
    }

    pub(crate) fn commit(mut self, bytes: &[u8]) -> Result<(), UidListError> {
        if !self.owned() {
            // Taken over as stale meanwhile: the name is another writer's now.
            self.committed = true;
            return Err(UidListError::Unavailable);
        }
        let file = self.file.as_mut().ok_or(UidListError::Unavailable)?;
        file.write_all(bytes)
            .map_err(|_| UidListError::Unavailable)?;
        file.sync_all().map_err(|_| UidListError::Unavailable)?;
        // Closed before the rename; a failure up to here leaves Drop to remove it.
        self.file = None;
        fs::rename(self.path(), self.directory.join(self.name))
            .map_err(|_| UidListError::Unavailable)?;
        // Durable before a UID from this list reaches a client: an older list
        // coming back after a crash would hand the same UID to another message.
        crate::util::sync_dir(self.directory);
        self.committed = true;
        Ok(())
    }
}

fn is_stale(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age > STALE_LOCK)
}

/// Move a stale lock out of the way under a name no other waiter uses, so
/// two waiters that both judged it stale cannot remove each other's new
/// lock. True when the lock is gone and can be retried at once.
fn take_stale(path: &Path) -> bool {
    static TAKEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = TAKEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.as_os_str().to_owned();
    let nonce = crate::util::random_hex(4).unwrap_or_default();
    name.push(format!(".{}.{n}.{nonce}.stale", std::process::id()));
    let taken = std::path::PathBuf::from(name);
    if fs::rename(path, &taken).is_err() {
        return false;
    }
    if !is_stale(&taken) {
        // Another waiter replaced the stale lock first: this is its live
        // lock. Put it back unless a third writer already holds the name.
        let _ = fs::hard_link(&taken, path);
        let _ = fs::remove_file(&taken);
        return false;
    }
    let _ = fs::remove_file(&taken);
    true
}

impl Lock<'_> {
    fn path(&self) -> std::path::PathBuf {
        self.directory.join(format!("{}.lock", self.name))
    }

    /// Whether the lock name still points at this writer's open file.
    fn owned(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let id = |m: fs::Metadata| (m.dev(), m.ino());
            match (
                self.file.as_ref().map(fs::File::metadata),
                fs::metadata(self.path()),
            ) {
                (Some(Ok(mine)), Ok(named)) => id(mine) == id(named),
                _ => false,
            }
        }
        #[cfg(not(unix))]
        true
    }
}

impl Drop for Lock<'_> {
    fn drop(&mut self) {
        // Not committed: release the lock without touching the list.
        if !self.committed && (self.file.is_none() || self.owned()) {
            let _ = fs::remove_file(self.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder whose `cur/` holds `names` (only listed files get a UID).
    fn folder(names: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("cur")).unwrap();
        for name in names {
            fs::write(dir.path().join("cur").join(name), "").unwrap();
        }
        dir
    }

    #[test]
    fn a_file_gone_since_the_listing_gets_no_uid() {
        let dir = folder(&["a"]);
        // "b" was listed, then moved or expunged before the UID was handed out.
        let map = sync(dir.path(), &["a", "b"]).unwrap();
        assert_eq!(map.uids.get("a"), Some(&1));
        assert_eq!(map.uids.get("b"), None);
        assert_eq!(map.next, 2);
        let text = fs::read_to_string(dir.path().join(FILE)).unwrap();
        assert!(!text.contains(":b"), "{text}");
    }

    #[test]
    fn a_header_field_starting_with_a_multibyte_character_is_kept_not_a_panic() {
        let parsed = parse("3 V7 N2 \u{e9}x\n1 :a\n").unwrap();
        assert_eq!((parsed.validity, parsed.next), (7, 2));
        assert_eq!(parsed.extra_header, vec!["\u{e9}x".to_owned()]);
    }

    #[test]
    fn an_empty_folder_keeps_its_uidvalidity() {
        let dir = tempfile::tempdir().unwrap();
        let first = sync(dir.path(), &[]).unwrap().validity;
        assert!(dir.path().join(FILE).exists(), "written at once");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(sync(dir.path(), &[]).unwrap().validity, first);
    }

    #[test]
    fn keeps_dovecot_uids_and_only_grows() {
        let dir = folder(&[
            "1276528487.M364837P9451.kurkku,S=1355,W=1394:2,S",
            "1276533073.M242911P3632.kurkku:2,F",
            "1700000000.M1P1.rmail",
            "1700000001.M2P2.rmail",
        ]);
        fs::write(
            dir.path().join(FILE),
            "3 V1275660208 N25022 G3085f01b7f11094c501100008c4a11c1\n\
             25006 :1276528487.M364837P9451.kurkku,S=1355,W=1394:2,\n\
             25017 W2481 :1276533073.M242911P3632.kurkku:2,F\n",
        )
        .unwrap();
        // Flags changed since Dovecot wrote the list; a new file arrived.
        let files = [
            "1276528487.M364837P9451.kurkku,S=1355,W=1394:2,S",
            "1276533073.M242911P3632.kurkku:2,F",
            "1700000000.M1P1.rmail",
        ];
        let map = sync(dir.path(), &files).unwrap();
        assert_eq!(map.validity, 1275660208);
        assert_eq!(
            map.uids["1276528487.M364837P9451.kurkku,S=1355,W=1394"],
            25006
        );
        assert_eq!(map.uids["1276533073.M242911P3632.kurkku"], 25017);
        assert_eq!(map.uids["1700000000.M1P1.rmail"], 25022);
        assert_eq!(map.next, 25023);

        let text = fs::read_to_string(dir.path().join(FILE)).unwrap();
        assert!(text.starts_with("3 V1275660208 N25023 G3085f01b7f11094c501100008c4a11c1\n"));
        assert!(text.contains("25017 W2481 :1276533073.M242911P3632.kurkku:2,F\n"));
        assert!(!dir.path().join(LOCK).exists());

        // An expunged UID is never reused.
        let map = sync(dir.path(), &["1700000001.M2P2.rmail"]).unwrap();
        assert_eq!(map.uids["1700000001.M2P2.rmail"], 25023);
    }

    #[test]
    fn creates_a_list_and_recovers_from_garbage() {
        let dir = folder(&["a", "b:2,S"]);
        let map = sync(dir.path(), &["a", "b:2,S"]).unwrap();
        assert_eq!((map.uids["a"], map.uids["b"], map.next), (1, 2, 3));
        let validity = map.validity;
        // Unchanged folder: no rewrite needed, same answer.
        assert_eq!(
            sync(dir.path(), &["a", "b:2,S"]).unwrap().validity,
            validity
        );

        fs::write(dir.path().join(FILE), "garbage").unwrap();
        let map = sync(dir.path(), &["a"]).unwrap();
        assert_eq!(map.uids["a"], 1);
    }

    #[test]
    fn a_stale_listing_never_drops_or_renumbers_a_uid() {
        let dir = folder(&["a", "b:2,S", "c", "b"]);
        let map = sync(dir.path(), &["a", "b:2,S"]).unwrap();
        assert_eq!((map.uids["a"], map.uids["b"]), (1, 2));
        // A listing taken before "b" existed, now with a new file "c".
        let map = sync(dir.path(), &["a", "c"]).unwrap();
        assert_eq!((map.uids["a"], map.uids["c"]), (1, 3));
        let text = fs::read_to_string(dir.path().join(FILE)).unwrap();
        assert!(text.contains("2 :b:2,S\n"), "{text}");
        // Every file already has a UID: answered without a rewrite.
        let before = fs::metadata(dir.path().join(FILE))
            .unwrap()
            .modified()
            .unwrap();
        let map = sync(dir.path(), &["a", "b:2,S", "c"]).unwrap();
        assert_eq!((map.uids["a"], map.uids["b"], map.uids["c"]), (1, 2, 3));
        assert_eq!(
            fs::metadata(dir.path().join(FILE))
                .unwrap()
                .modified()
                .unwrap(),
            before
        );

        // An expunge forgets the entry; the UID is not handed out again.
        forget(dir.path(), &["b:2,S"]).unwrap();
        let text = fs::read_to_string(dir.path().join(FILE)).unwrap();
        assert!(!text.contains(":b"), "{text}");
        let map = sync(dir.path(), &["a", "b"]).unwrap();
        assert_eq!((map.uids["a"], map.uids["b"], map.next), (1, 4, 5));
        assert!(!dir.path().join(LOCK).exists());
    }

    #[test]
    fn a_failed_commit_releases_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        // The rename over a non-empty directory fails.
        fs::create_dir_all(dir.path().join("dovecot-keywords").join("x")).unwrap();
        let lock = Lock::acquire(dir.path(), "dovecot-keywords").unwrap();
        assert!(lock.commit(b"0 Work\n").is_err());
        assert!(!dir.path().join("dovecot-keywords.lock").exists());
        // The next writer gets the lock at once.
        assert!(Lock::acquire(dir.path(), "dovecot-keywords").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_taken_over_meanwhile_neither_commits_nor_removes_the_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dovecot-keywords.lock");
        for commit in [true, false] {
            let lock = Lock::acquire(dir.path(), "dovecot-keywords").unwrap();
            // Another writer took the name over as stale and holds it now.
            fs::remove_file(&path).unwrap();
            fs::write(&path, "theirs").unwrap();
            if commit {
                assert!(lock.commit(b"0 Work\n").is_err());
            } else {
                drop(lock);
            }
            assert_eq!(fs::read_to_string(&path).unwrap(), "theirs");
            assert!(!dir.path().join("dovecot-keywords").exists());
            fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn a_stale_lock_is_taken_over_and_a_fresh_one_waits() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(LOCK);
        fs::write(&lock, "").unwrap();
        let old = SystemTime::now() - Duration::from_secs(120);
        fs::File::options()
            .write(true)
            .open(&lock)
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(sync(dir.path(), &["a"]).is_ok());
        assert!(!lock.exists());
    }

    #[test]
    fn a_waiter_late_to_a_stale_lock_leaves_the_new_holder_alone() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(LOCK);
        // Judged stale, but another waiter already replaced it with a live lock.
        fs::write(&lock, "live").unwrap();
        assert!(!take_stale(&lock));
        assert_eq!(fs::read_to_string(&lock).unwrap(), "live");
        // A really stale one is taken over, leaving nothing behind.
        fs::File::options()
            .write(true)
            .open(&lock)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(120))
            .unwrap();
        assert!(take_stale(&lock));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
