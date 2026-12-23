//! IMAP `Mailbox` adapter over [`Maildir`](crate::maildir) storage.
//!
//! `INBOX` maps to the user's Maildir root and other names to Maildir++
//! `.Name` folders (with `/` as the hierarchy delimiter). UIDs and
//! UIDVALIDITY come from Dovecot's `dovecot-uidlist` in each folder
//! ([`crate::uidlist`]), so they only grow and survive a legacy server migration.
//! Snapshots list files without reading them; bodies are read on demand and
//! bounded by the adapter limits. Every read/flag/delete goes through the
//! symlink-safe Maildir helpers.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::imap::{
    FlagUpdate, Mailbox, MailboxEntry, MailboxError, MailboxSnapshot, Message, StoreMode,
};
use crate::maildir::{Maildir, MaildirEntry, MaildirLimits, MaildirLocation};

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaildirMailboxLimits {
    pub max_mailboxes: usize,
    pub max_messages: usize,
    pub max_message_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for MaildirMailboxLimits {
    fn default() -> Self {
        Self {
            max_mailboxes: 64,
            max_messages: 1_000_000,
            max_message_bytes: 64 * 1024 * 1024, // 50 MiB SMTP plus added headers
            max_total_bytes: 200 * 1024 * 1024,
        }
    }
}

impl MaildirMailboxLimits {
    pub fn validate(self) -> Result<(), MailboxError> {
        if !(1..=1_024).contains(&self.max_mailboxes)
            || !(1..=crate::maildir::MAX_ENTRY_CEILING).contains(&self.max_messages)
            || !(1..=1024 * 1024 * 1024).contains(&self.max_message_bytes)
            || self.max_message_bytes > self.max_total_bytes
            || !(1..=4 * 1024 * 1024 * 1024).contains(&self.max_total_bytes)
        {
            return Err(MailboxError::Limit);
        }
        Ok(())
    }
}

/// A user's Maildir tree exposed through the IMAP storage trait.
#[derive(Debug)]
pub struct MaildirMailbox {
    root: PathBuf,
    limits: MaildirMailboxLimits,
    subscriptions: Vec<String>,
    /// Mailbox, UID and path of the last APPEND, so INTERNALDATE is set
    /// without listing the folder again.
    last_append: Option<(String, u32, PathBuf)>,
    /// Mailbox and UID -> path from the last fallback listing (see
    /// `current_path`), dropped by each snapshot; true once a miss relisted.
    paths: Mutex<Option<PathCache>>,
    /// Recorded UIDs whose file the last `expunged` check did not find.
    suspects: Mutex<HashSet<(String, u32)>>,
}

impl MaildirMailbox {
    /// Open an existing user Maildir root (`.../Maildir`).
    pub fn open(
        root: impl Into<PathBuf>,
        limits: MaildirMailboxLimits,
    ) -> Result<Self, MailboxError> {
        limits.validate()?;
        let root = root.into();
        Maildir::open(&root).map_err(|_| MailboxError::Unavailable)?;
        let subscriptions = read_subscriptions(&root, limits)?;
        Ok(Self {
            root,
            limits,
            subscriptions,
            last_append: None,
            paths: Mutex::default(),
            suspects: Mutex::default(),
        })
    }

    fn mailbox_directory(&self, mailbox: &str) -> Result<Option<PathBuf>, MailboxError> {
        if mailbox.eq_ignore_ascii_case("INBOX") {
            return Ok(Some(self.root.clone()));
        }
        let Some(directory) = folder_dir_name(mailbox) else {
            return Ok(None);
        };
        let path = self.root.join(directory);
        // Only a Maildir is a mailbox: server state kept in a dot directory
        // (the vacation markers) must not be deletable or renamable as one.
        if !path.join("cur").is_dir() {
            return Ok(None);
        }
        Ok(Some(path))
    }

    fn maildir_limits(&self) -> MaildirLimits {
        MaildirLimits {
            max_message_bytes: self.limits.max_message_bytes,
            max_entries: self.limits.max_messages,
            max_flags: crate::maildir::MAX_FLAG_COUNT,
        }
    }

    /// List a folder with each file's UID from `dovecot-uidlist`.
    fn listing(&self, mailbox: &str) -> Result<Option<Folder>, MailboxError> {
        let Some(directory) = self.mailbox_directory(mailbox)? else {
            return Ok(None);
        };
        let maildir = Maildir::open(&directory).map_err(|_| MailboxError::Unavailable)?;
        let listing = maildir
            .list(self.maildir_limits())
            .map_err(|_| MailboxError::Unavailable)?;
        if listing.truncated {
            return Err(MailboxError::Limit);
        }
        let names: Vec<&str> = listing
            .entries
            .iter()
            .map(file_name)
            .collect::<Option<_>>()
            .ok_or(MailboxError::Unavailable)?;
        let map = crate::uidlist::sync(&directory, &names).map_err(uidlist_error)?;
        let mut seen = HashSet::new();
        let mut entries = Vec::with_capacity(listing.entries.len());
        for entry in listing.entries {
            // No UID: the file went away after the listing (see uidlist::sync).
            let Some(&uid) = map.uids.get(&entry.unique) else {
                continue;
            };
            // The same message briefly in new/ and cur/: keep one.
            if seen.insert(uid) {
                entries.push((uid, entry));
            }
        }
        let keywords = Keywords::read(&directory)?;
        Ok(Some(Folder {
            maildir,
            entries,
            validity: map.validity,
            next: map.next,
            keywords,
        }))
    }

    fn find_entry(
        &self,
        mailbox: &str,
        uid: u32,
    ) -> Result<Option<(Maildir, MaildirEntry)>, MailboxError> {
        let Some(folder) = self.listing(mailbox)? else {
            return Ok(None);
        };
        Ok(folder
            .entries
            .into_iter()
            .find(|(found, _)| *found == uid)
            .map(|(_, entry)| (folder.maildir, entry)))
    }

    /// Read a snapshot message's file with `read`.
    fn read_file(
        &self,
        mailbox: &str,
        message: &Message,
        read: impl Fn(&Path) -> std::io::Result<Vec<u8>>,
    ) -> Result<Vec<u8>, MailboxError> {
        if let Some(raw) = message.source.as_deref().and_then(|path| read(path).ok()) {
            return Ok(raw);
        }
        // A flag change renames the file; then look it up by UID again.
        let path = self
            .current_path(mailbox, message.uid, false)?
            .ok_or(MailboxError::Unavailable)?;
        read(&path).map_err(|_| MailboxError::Unavailable)
    }

    /// Drop the UID->path map: anything that hands out new UIDs (snapshot,
    /// append, copy) may postdate it, and its misses count as gone.
    fn forget_paths(&self) {
        *self.paths.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// The path of `uid` now, for a message whose snapshot path is gone. The
    /// first miss lists the folder; later misses reuse that map, so a command
    /// over many files renamed by another writer lists the folder once, not
    /// once per message. A UID the map lacks lists the folder once more (a
    /// file renamed during the first listing is missing from it); after that
    /// the map's misses count as gone, unless `relist_misses` (a UID from
    /// outside any snapshot, which may postdate the map) lists on every miss.
    fn current_path(
        &self,
        mailbox: &str,
        uid: u32,
        relist_misses: bool,
    ) -> Result<Option<PathBuf>, MailboxError> {
        let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
        let mut missed = false;
        if let Some((listed, map, relisted)) = paths.as_ref()
            && listed == mailbox
        {
            match map.get(&uid) {
                Some(path) if path.is_file() => return Ok(Some(path.clone())),
                None if *relisted && !relist_misses => return Ok(None),
                None => missed = true,
                // Renamed again since: list once more.
                Some(_) => {}
            }
        }
        *paths = None;
        let Some(folder) = self.listing(mailbox)? else {
            return Ok(None);
        };
        let map: HashMap<u32, PathBuf> = folder
            .entries
            .into_iter()
            .map(|(uid, entry)| (uid, entry.path))
            .collect();
        let found = map.get(&uid).cloned();
        *paths = Some((mailbox.to_owned(), map, missed));
        Ok(found)
    }

    /// Apply `update` to `uid` found through the cached UID map
    /// ([`Self::current_path`]).
    fn flags_by_uid(
        &self,
        maildir: &Maildir,
        mailbox: &str,
        uid: u32,
        update: &FlagUpdate,
        relist_misses: bool,
    ) -> Result<Option<Vec<String>>, MailboxError> {
        let Some(entry) = self
            .current_path(mailbox, uid, relist_misses)?
            .and_then(|path| maildir.entry_at(&path, self.maildir_limits()))
        else {
            return Ok(None);
        };
        self.apply_flags(maildir, &entry, update).map(Some)
    }

    fn apply_flags(
        &self,
        maildir: &Maildir,
        entry: &MaildirEntry,
        update: &FlagUpdate,
    ) -> Result<Vec<String>, MailboxError> {
        // Removing a keyword the folder never had needs no new index.
        let adding: Vec<&str> = match update.mode {
            StoreMode::Remove => Vec::new(),
            _ => update.flags.iter().map(String::as_str).collect(),
        };
        let keywords = Keywords::with(maildir.root(), &adding, self.maildir_limits())?;
        let mut letters: BTreeSet<char> = entry.flags.iter().copied().collect();
        let mut requested = Vec::new();
        for flag in &update.flags {
            match flags_to_letter(flag).or_else(|| keywords.letter(flag)) {
                Some(letter) => requested.push(letter),
                // All 26 keyword letters of the folder are taken.
                None if !adding.is_empty() && valid_keyword(flag) => {
                    return Err(MailboxError::Limit);
                }
                None => {}
            }
        }
        match update.mode {
            StoreMode::Replace => {
                // Letters without a `dovecot-keywords` name are not IMAP-visible: keep them.
                letters.retain(|letter| {
                    letter.is_ascii_lowercase() && keywords.name(*letter).is_none()
                });
                letters.extend(requested);
            }
            StoreMode::Add => {
                letters.extend(requested);
            }
            StoreMode::Remove => {
                for letter in requested {
                    letters.remove(&letter);
                }
            }
        }
        let flags: Vec<char> = letters.into_iter().collect();
        let updated = maildir
            .set_flags(entry, &flags, self.maildir_limits())
            .map_err(|_| MailboxError::Unavailable)?;
        Ok(letters_to_flags(&updated.flags, &keywords))
    }
}

/// Longest header block SEARCH reads; a longer one is searched truncated.
const MAX_HEADER_BYTES: u64 = 256 * 1024;

/// The header block of a message file, through its blank line.
fn read_header(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::{BufRead, Read};
    let mut reader = std::io::BufReader::new(fs::File::open(path)?.take(MAX_HEADER_BYTES));
    let mut raw = Vec::new();
    loop {
        let start = raw.len();
        if reader.read_until(b'\n', &mut raw)? == 0 {
            break;
        }
        if matches!(&raw[start..], b"\r\n" | b"\n") {
            break;
        }
    }
    Ok(raw)
}

fn uidlist_error(error: crate::uidlist::UidListError) -> MailboxError {
    match error {
        crate::uidlist::UidListError::Exhausted => MailboxError::Limit,
        crate::uidlist::UidListError::Unavailable => MailboxError::Unavailable,
    }
}

fn file_name(entry: &MaildirEntry) -> Option<&str> {
    entry.path.file_name().and_then(|name| name.to_str())
}

/// One listed folder: files with their UIDs.
struct Folder {
    maildir: Maildir,
    entries: Vec<(u32, MaildirEntry)>,
    validity: u32,
    next: u32,
    keywords: Keywords,
}

fn summary(uid: u32, entry: &MaildirEntry, keywords: &Keywords) -> Message {
    Message {
        uid,
        flags: letters_to_flags(&entry.flags, keywords),
        internal_date: internal_date(entry.modified),
        raw: Vec::new(),
        // The size as served (CRLF lines, see `crlf`): Dovecot and rmail
        // record it as `W=` in the name; the file length is right only for
        // files that are already CRLF.
        size: virtual_size(&entry.unique).unwrap_or(entry.bytes),
        source: Some(entry.path.clone()),
        modseq: 0,
    }
}

fn virtual_size(unique: &str) -> Option<u64> {
    unique
        .split(',')
        .find_map(|field| field.strip_prefix("W="))
        .and_then(|v| v.parse().ok())
}

/// IMAP and every other reader get CRLF lines. Dovecot stores mail with
/// bare LF (imported legacy mail does) and converts when serving; sent as
/// is, clients such as iOS Mail fail to parse the header and show an empty
/// message from 1970. Only bare LF changes, so the result matches `W=`.
/// A message with NUL (BINARY APPEND) stays byte-exact: the session serves
/// non-BINARY items from its textual form (`imap_mime::textual`).
fn crlf(raw: Vec<u8>) -> Vec<u8> {
    if raw.contains(&0) {
        return raw;
    }
    bare_lf_to_crlf(raw)
}

/// Each bare LF as CRLF; `raw` comes back unchanged when it has none.
pub(crate) fn bare_lf_to_crlf(raw: Vec<u8>) -> Vec<u8> {
    let bare_lf = |i: usize| raw[i] == b'\n' && (i == 0 || raw[i - 1] != b'\r');
    let bare = (0..raw.len()).filter(|&i| bare_lf(i)).count();
    if bare == 0 {
        return raw;
    }
    let mut out = Vec::with_capacity(raw.len() + bare);
    for (i, &byte) in raw.iter().enumerate() {
        if bare_lf(i) {
            out.push(b'\r');
        }
        out.push(byte);
    }
    out
}

impl Mailbox for MaildirMailbox {
    /// Maildir++ keeps subfolders as `.Parent.Child`, as Dovecot does,
    /// so clients see the same hierarchy (and `A/B` was never storable).
    fn delimiter(&self) -> char {
        '.'
    }

    fn entries(&self) -> Result<Vec<MailboxEntry>, MailboxError> {
        let mut entries = vec![MailboxEntry {
            name: "INBOX".into(),
            attributes: Vec::new(),
        }];
        let scan = fs::read_dir(&self.root).map_err(|_| MailboxError::Unavailable)?;
        let mut found = 0usize;
        for entry in scan {
            let entry = entry.map_err(|_| MailboxError::Unavailable)?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(folder) = folder_name_from_dir(&name) else {
                continue;
            };
            let path = entry.path();
            if Maildir::open(&path).is_err() {
                continue;
            }
            if found >= self.limits.max_mailboxes {
                return Err(MailboxError::Limit);
            }
            found = found.saturating_add(1);
            entries.push(MailboxEntry {
                name: folder.to_owned(),
                // The IMAP layer derives \HasChildren from the full list.
                attributes: Vec::new(),
            });
        }
        entries.sort_by(|a, b| {
            let a_inbox = a.name.eq_ignore_ascii_case("INBOX");
            let b_inbox = b.name.eq_ignore_ascii_case("INBOX");
            b_inbox.cmp(&a_inbox).then(a.name.cmp(&b.name))
        });
        Ok(entries)
    }

    fn subscriptions(&self) -> Result<Vec<String>, MailboxError> {
        // Read afresh: other sessions (webmail, IMAP NOTIFY peers) change it.
        read_subscriptions(&self.root, self.limits)
    }

    fn snapshot(&self, mailbox: &str) -> Result<Option<MailboxSnapshot>, MailboxError> {
        // Messages of this snapshot may postdate the fallback map.
        self.forget_paths();
        let Some(folder) = self.listing(mailbox)? else {
            return Ok(None);
        };
        let mut messages: Vec<Message> = folder
            .entries
            .iter()
            .map(|(uid, entry)| summary(*uid, entry, &folder.keywords))
            .collect();
        messages.sort_by_key(|message| message.uid);
        // Every listing records the flags it sees, so a change made by any
        // writer gets a new mod-sequence here (see crate::modseq).
        let current: Vec<(u32, &[String])> = messages
            .iter()
            .map(|message| (message.uid, message.flags.as_slice()))
            .collect();
        let modseqs = crate::modseq::sync(folder.maildir.root(), folder.validity, &current)
            .map_err(uidlist_error)?;
        for message in &mut messages {
            message.modseq = modseqs
                .modseq
                .get(&message.uid)
                .copied()
                .unwrap_or(modseqs.highest);
        }
        Ok(Some(MailboxSnapshot {
            uid_validity: folder.validity,
            uid_next: folder.next,
            messages,
            highest_modseq: modseqs.highest,
            last_expunge_modseq: modseqs.last_expunge,
        }))
    }

    fn extensions(&self) -> crate::imap::BackendExtensions {
        crate::imap::BackendExtensions {
            condstore: true,
            metadata: true,
            ..Default::default()
        }
    }

    fn metadata_stamp(&self, mailbox: Option<&str>) -> Option<std::time::SystemTime> {
        use crate::imap_metadata::{MAILBOX_FILE, SERVER_FILE};
        let path = match mailbox {
            None => self.root.join(SERVER_FILE),
            Some(name) => self.mailbox_directory(name).ok()??.join(MAILBOX_FILE),
        };
        std::fs::symlink_metadata(path).ok()?.modified().ok()
    }

    fn metadata(
        &self,
        mailbox: Option<&str>,
    ) -> Result<std::collections::BTreeMap<String, Vec<u8>>, MailboxError> {
        use crate::imap_metadata::{MAILBOX_FILE, SERVER_FILE, read};
        match mailbox {
            None => read(&self.root, SERVER_FILE),
            Some(name) => {
                let directory = self
                    .mailbox_directory(name)?
                    .ok_or(MailboxError::NotFound)?;
                read(&directory, MAILBOX_FILE)
            }
        }
    }

    fn set_metadata(
        &mut self,
        mailbox: Option<&str>,
        changes: &[(String, Option<Vec<u8>>)],
    ) -> Result<(), MailboxError> {
        use crate::imap_metadata::{MAILBOX_FILE, SERVER_FILE, update};
        match mailbox {
            None => update(&self.root, SERVER_FILE, changes),
            Some(name) => {
                let directory = self
                    .mailbox_directory(name)?
                    .ok_or(MailboxError::NotFound)?;
                update(&directory, MAILBOX_FILE, changes)?;
                // RFC 7162 3.2: a mailbox annotation change raises HIGHESTMODSEQ.
                crate::modseq::bump(&directory).map_err(uidlist_error)?;
                Ok(())
            }
        }
    }

    /// Only the `dovecot-uidlist` header matters: no folder listing or stat.
    fn uid_validity(&self, mailbox: &str) -> Result<Option<u32>, MailboxError> {
        let Some(directory) = self.mailbox_directory(mailbox)? else {
            return Ok(None);
        };
        Maildir::open(&directory).map_err(|_| MailboxError::Unavailable)?;
        let map = crate::uidlist::sync(&directory, &[]).map_err(uidlist_error)?;
        Ok(Some(map.validity))
    }

    fn counts(&self, mailbox: &str) -> Result<Option<(usize, usize)>, MailboxError> {
        let Some(directory) = self.mailbox_directory(mailbox)? else {
            return Ok(None);
        };
        let maildir = Maildir::open(&directory).map_err(|_| MailboxError::Unavailable)?;
        match maildir.counts(self.maildir_limits()) {
            Ok(counts) => Ok(Some(counts)),
            Err(crate::maildir::MaildirError::TooLarge) => Err(MailboxError::Limit),
            Err(_) => Err(MailboxError::Unavailable),
        }
    }

    fn load_body(&self, mailbox: &str, message: &mut Message) -> Result<(), MailboxError> {
        if !message.raw.is_empty() || message.size == 0 {
            return Ok(());
        }
        if message.size > self.limits.max_message_bytes {
            return Err(MailboxError::Limit);
        }
        let raw = crlf(self.read_file(mailbox, message, |path| fs::read(path))?);
        if raw.len() as u64 > self.limits.max_message_bytes {
            return Err(MailboxError::Limit);
        }
        message.size = raw.len() as u64;
        message.raw = raw;
        Ok(())
    }

    fn load_header(&self, mailbox: &str, message: &mut Message) -> Result<(), MailboxError> {
        if !message.raw.is_empty() || message.size == 0 {
            return Ok(());
        }
        message.raw = crlf(self.read_file(mailbox, message, read_header)?);
        Ok(())
    }

    fn store_flags(
        &mut self,
        mailbox: &str,
        uid: u32,
        update: &FlagUpdate,
    ) -> Result<Option<Vec<String>>, MailboxError> {
        // The cached UID map: a loop over many UIDs lists the folder once.
        let Some(directory) = self.mailbox_directory(mailbox)? else {
            return Ok(None);
        };
        let maildir = Maildir::open(directory).map_err(|_| MailboxError::Unavailable)?;
        // The UID may postdate the map (another writer delivered it): list on a miss.
        self.flags_by_uid(&maildir, mailbox, uid, update, true)
    }

    /// Use the snapshot's path instead of listing the folder per message;
    /// fall back to the UID lookup when the file was renamed meanwhile.
    fn store_flags_at(
        &mut self,
        mailbox: &str,
        message: &Message,
        update: &FlagUpdate,
    ) -> Result<Option<Vec<String>>, MailboxError> {
        let Some(directory) = self.mailbox_directory(mailbox)? else {
            return Ok(None);
        };
        let maildir = Maildir::open(directory).map_err(|_| MailboxError::Unavailable)?;
        if let Some(path) = message.source.as_deref()
            && let Some(entry) = maildir.entry_at(path, self.maildir_limits())
            && let Ok(flags) = self.apply_flags(&maildir, &entry, update)
        {
            return Ok(Some(flags));
        }
        // A snapshot UID the map lacks is gone: no listing per expunged message.
        self.flags_by_uid(&maildir, mailbox, message.uid, update, false)
    }

    /// One listing without building and sorting a message per file.
    fn message_by_uid(&self, mailbox: &str, uid: u32) -> Result<Option<Message>, MailboxError> {
        // Like a snapshot, this may hand out a UID the fallback map predates.
        self.forget_paths();
        let Some((maildir, entry)) = self.find_entry(mailbox, uid)? else {
            return Ok(None);
        };
        let keywords = Keywords::read(maildir.root())?;
        Ok(Some(summary(uid, &entry, &keywords)))
    }

    /// Mtimes of `new/`, `cur/` and `dovecot-uidlist`; any delivery, flag
    /// rename, expunge or UID assignment changes one of them.
    fn change_token(&self, mailbox: &str) -> Option<Vec<SystemTime>> {
        let directory = self.mailbox_directory(mailbox).ok()??;
        let mut token = Vec::with_capacity(4);
        for path in [
            directory.join("new"),
            directory.join("cur"),
            directory.join("dovecot-uidlist"),
            // Annotation writes and METADATA only rewrite the mod-sequences.
            directory.join("rmail-modseq"),
        ] {
            let modified = fs::metadata(path).and_then(|m| m.modified()).ok()?;
            // A change later in the same timestamp tick would leave the mtime
            // as is: do not trust a token that is this fresh.
            if modified
                .elapsed()
                .ok()
                .is_none_or(|age| age < Duration::from_secs(2))
            {
                return None;
            }
            token.push(modified);
        }
        Some(token)
    }

    /// Those of `uids` (of UIDVALIDITY `validity`) the folder's UID list no
    /// longer holds: expunged by any writer, never just missed by a listing.
    fn expunged(
        &self,
        mailbox: &str,
        validity: u32,
        uids: &[u32],
    ) -> Result<Vec<u32>, MailboxError> {
        let directory = self
            .mailbox_directory(mailbox)?
            .ok_or(MailboxError::NotFound)?;
        let Some((current, known)) = crate::uidlist::known(&directory).map_err(uidlist_error)?
        else {
            return Ok(Vec::new());
        };
        if current != validity {
            return Ok(Vec::new());
        }
        let (mut gone, recorded): (Vec<u32>, Vec<u32>) = uids
            .iter()
            .copied()
            .partition(|uid| !known.contains_key(uid));
        if recorded.is_empty() {
            return Ok(gone);
        }
        // Still recorded, but a deletion whose `forget` failed leaves that
        // too: gone when no file of that name is left on two checks in a row
        // (one can miss a file another writer has briefly out of sight).
        // new/ first, as files only move from new/ to cur/.
        let mut present = HashSet::new();
        for sub in ["new", "cur"] {
            let entries =
                fs::read_dir(directory.join(sub)).map_err(|_| MailboxError::Unavailable)?;
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    present.insert(name.split(':').next().unwrap_or(name).to_owned());
                }
            }
        }
        let missing: HashSet<(String, u32)> = recorded
            .iter()
            .filter(|uid| !present.contains(&known[uid]))
            .map(|uid| (mailbox.to_owned(), *uid))
            .collect();
        let confirmed: Vec<u32> = {
            let mut suspects = self.suspects.lock().unwrap_or_else(|e| e.into_inner());
            let confirmed = missing
                .intersection(&suspects)
                .map(|(_, uid)| *uid)
                .collect();
            *suspects = missing;
            confirmed
        };
        let stale: Vec<&str> = confirmed.iter().map(|uid| known[uid].as_str()).collect();
        if !stale.is_empty() {
            // Heal the list; a failure only means the next check repeats this.
            let _ = crate::uidlist::forget(&directory, &stale);
            gone.extend(
                recorded
                    .iter()
                    .filter(|uid| stale.contains(&known[uid].as_str())),
            );
            gone.sort_unstable();
        }
        Ok(gone)
    }

    fn expunge(&mut self, mailbox: &str, uids: &[u32]) -> Result<Vec<u32>, MailboxError> {
        let Some(folder) = self.listing(mailbox)? else {
            return Ok(Vec::new());
        };
        let wanted: HashSet<u32> = uids.iter().copied().collect();
        let mut removed = Vec::new();
        let mut gone = Vec::new();
        let mut failed = false;
        for (uid, entry) in &folder.entries {
            if !entry.flags.contains(&'T') || !wanted.contains(uid) {
                continue;
            }
            if folder.maildir.remove(entry).is_err() {
                failed = true;
                break;
            }
            removed.push(*uid);
            gone.extend(file_name(entry));
        }
        if !removed.is_empty() {
            folder.maildir.sync();
        }
        // Forget what was removed even when a later file failed.
        crate::uidlist::forget(folder.maildir.root(), &gone).map_err(uidlist_error)?;
        if failed {
            return Err(MailboxError::Unavailable);
        }
        removed.sort_unstable();
        Ok(removed)
    }

    fn create_mailbox(&mut self, name: &str) -> Result<(), MailboxError> {
        let name = name.trim();
        if name.eq_ignore_ascii_case("INBOX") || self.mailbox_directory(name)?.is_some() {
            return Err(MailboxError::Exists);
        }
        let directory = folder_dir_name(name).ok_or(MailboxError::InvalidName)?;
        // A half-made folder (only cur/new/tmp, or empty) is finished below;
        // anything else under that name is not ours to turn into a mailbox.
        let unfinished = |path: &Path| {
            fs::read_dir(path).is_ok_and(|mut scan| {
                scan.all(|entry| {
                    entry.is_ok_and(|entry| {
                        ["cur", "new", "tmp"]
                            .iter()
                            .any(|n| entry.file_name() == *n)
                    })
                })
            })
        };
        let path = self.root.join(&directory);
        if path.exists() && !unfinished(&path) {
            return Err(MailboxError::Exists);
        }
        // Checked before the directory exists: empty folders cost no quota,
        // so an unchecked CREATE loop could exhaust the volume's inodes.
        if folder_count(&self.root) >= self.limits.max_mailboxes {
            return Err(MailboxError::Limit);
        }
        Maildir::create(self.root.join(directory)).map_err(|_| MailboxError::Unavailable)?;
        self.set_subscribed(name, true)
    }

    fn delete_mailbox(&mut self, name: &str) -> Result<(), MailboxError> {
        if name.eq_ignore_ascii_case("INBOX") {
            return Err(MailboxError::ReadOnly);
        }
        let directory = self
            .mailbox_directory(name)?
            .ok_or(MailboxError::NotFound)?;
        fs::remove_dir_all(directory).map_err(|_| MailboxError::Unavailable)?;
        self.set_subscribed(name, false)
    }

    fn rename_mailbox(&mut self, from: &str, to: &str) -> Result<(), MailboxError> {
        let to = to.trim();
        if from.eq_ignore_ascii_case("INBOX") || to.eq_ignore_ascii_case("INBOX") {
            return Err(MailboxError::ReadOnly);
        }
        self.mailbox_directory(from)?
            .ok_or(MailboxError::NotFound)?;
        let from_dir = folder_dir_name(from).ok_or(MailboxError::NotFound)?;
        let to_dir = folder_dir_name(to).ok_or(MailboxError::InvalidName)?;
        // Any directory, not only a mailbox: never rename onto server state.
        if self.root.join(&to_dir).exists() {
            return Err(MailboxError::Exists);
        }
        // Maildir++ children are sibling `.{from}.*` directories: move them too.
        let child_prefix = format!("{from_dir}.");
        let mut moves = vec![(from_dir, to_dir.clone())];
        for entry in fs::read_dir(&self.root).map_err(|_| MailboxError::Unavailable)? {
            let entry = entry.map_err(|_| MailboxError::Unavailable)?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(rest) = name.strip_prefix(&child_prefix) else {
                continue;
            };
            let target = format!("{to_dir}.{rest}");
            if folder_name_from_dir(&target).is_none() || target.len() > 255 {
                return Err(MailboxError::InvalidName);
            }
            if self.root.join(&target).exists() {
                return Err(MailboxError::Exists);
            }
            moves.push((name, target));
        }
        for (old_dir, new_dir) in moves {
            fs::rename(self.root.join(&old_dir), self.root.join(&new_dir))
                .map_err(|_| MailboxError::Unavailable)?;
            let (Some(old), Some(new)) = (
                folder_name_from_dir(&old_dir),
                folder_name_from_dir(&new_dir),
            ) else {
                continue;
            };
            let was_subscribed = read_subscriptions(&self.root, self.limits)?.contains(&old);
            self.set_subscribed(&old, false)?;
            if was_subscribed {
                self.set_subscribed(&new, true)?;
            }
        }
        Ok(())
    }

    fn set_subscribed(&mut self, name: &str, subscribed: bool) -> Result<(), MailboxError> {
        let lock =
            crate::uidlist::Lock::acquire(&self.root, "subscriptions").map_err(uidlist_error)?;
        // Re-read under the dotlock so concurrent sessions do not lose updates.
        self.subscriptions = read_subscriptions(&self.root, self.limits)?;
        let present = self.subscriptions.iter().any(|s| s == name);
        if present == subscribed {
            return Ok(());
        }
        if subscribed {
            if self.subscriptions.len() >= self.limits.max_mailboxes {
                return Err(MailboxError::Limit);
            }
            self.subscriptions.push(name.to_owned());
        } else {
            self.subscriptions.retain(|s| s != name);
        }
        // Dovecot's `subscriptions` file: one name per line, replaced atomically.
        let mut text = self.subscriptions.join("\n");
        text.push('\n');
        lock.commit(text.as_bytes()).map_err(uidlist_error)
    }

    fn append(
        &mut self,
        mailbox: &str,
        message: &[u8],
        flags: &[String],
    ) -> Result<u32, MailboxError> {
        let directory = self
            .mailbox_directory(mailbox)?
            .ok_or(MailboxError::NotFound)?;
        let target = Maildir::open(directory).map_err(|_| MailboxError::NotFound)?;
        // Keywords first: a failure here must not leave the message stored.
        let names: Vec<&str> = flags.iter().map(String::as_str).collect();
        let keywords = Keywords::with(target.root(), &names, self.maildir_limits())?;
        // A full keyword table drops the keyword, not the message
        // (migrations append whatever the old server had).
        let letters: Vec<char> = flags
            .iter()
            .filter_map(|flag| flags_to_letter(flag).or_else(|| keywords.letter(flag)))
            .collect();
        let delivered = target
            .deliver(message, self.maildir_limits())
            .map_err(|_| MailboxError::Limit)?;
        let stored = if letters.is_empty() {
            delivered
        } else {
            match target.set_flags(&delivered, &letters, self.maildir_limits()) {
                Ok(stored) => {
                    target.sync();
                    stored
                }
                Err(_) => {
                    // NO to the client, so no copy may stay behind for its retry.
                    // `set_flags` fails only before its rename: the file is still here.
                    remove_all(&target, std::slice::from_ref(&delivered));
                    return Err(MailboxError::Unavailable);
                }
            }
        };
        // A UID for just this file: sync never drops the other listed entries.
        let uid = file_name(&stored)
            .ok_or(MailboxError::Unavailable)
            .and_then(|name| crate::uidlist::sync(target.root(), &[name]).map_err(uidlist_error))
            .and_then(|map| {
                map.uids
                    .get(&stored.unique)
                    .copied()
                    .ok_or(MailboxError::Unavailable)
            });
        let uid = match uid {
            Ok(uid) => uid,
            Err(error) => {
                // As above: the client's retry must not find a copy already here.
                remove_all(&target, std::slice::from_ref(&stored));
                return Err(error);
            }
        };
        self.forget_paths();
        self.last_append = Some((mailbox.to_owned(), uid, stored.path));
        Ok(uid)
    }

    /// INTERNALDATE is the file's modification time.
    fn set_internal_date(
        &mut self,
        mailbox: &str,
        uid: u32,
        date: SystemTime,
    ) -> Result<(), MailboxError> {
        let set = |path: &Path| {
            fs::File::options()
                .write(true)
                .open(path)
                .and_then(|file| file.set_modified(date))
        };
        if let Some((appended, appended_uid, path)) = &self.last_append
            && appended == mailbox
            && *appended_uid == uid
            && set(path).is_ok()
        {
            return Ok(());
        }
        let listing = self.listing(mailbox)?.ok_or(MailboxError::NotFound)?;
        let (_, entry) = listing
            .entries
            .iter()
            .find(|(found, _)| *found == uid)
            .ok_or(MailboxError::NotFound)?;
        set(&entry.path).map_err(|_| MailboxError::Unavailable)
    }

    fn copy(
        &mut self,
        from: &str,
        uids: &[u32],
        to: &str,
        remove: bool,
    ) -> Result<Vec<u32>, MailboxError> {
        self.copy_into(from, uids, to, remove, false)
            .map(|(handled, _)| handled)
    }
}

impl MaildirMailbox {
    /// A fresh mod-sequence for `uids` of `mailbox` (annotation writes).
    pub fn touch(&self, mailbox: &str, validity: u32, uids: &[u32]) -> Result<(), MailboxError> {
        let directory = self
            .mailbox_directory(mailbox)?
            .ok_or(MailboxError::NotFound)?;
        crate::modseq::touch(&directory, validity, uids)
            .map(drop)
            .map_err(uidlist_error)
    }

    /// COPY/MOVE that also hands out the target UIDs (UIDVALIDITY and
    /// `(source UID, target UID)` pairs), for state keyed by UID.
    pub fn copy_mapped(
        &mut self,
        from: &str,
        uids: &[u32],
        to: &str,
        remove: bool,
    ) -> Result<(Vec<u32>, Option<CopyMap>), MailboxError> {
        self.copy_into(from, uids, to, remove, true)
    }

    fn copy_into(
        &mut self,
        from: &str,
        uids: &[u32],
        to: &str,
        remove: bool,
        mapped: bool,
    ) -> Result<(Vec<u32>, Option<CopyMap>), MailboxError> {
        self.forget_paths();
        let target = self.mailbox_directory(to)?.ok_or(MailboxError::NotFound)?;
        let target = Maildir::open(target).map_err(|_| MailboxError::NotFound)?;
        let source = self.listing(from)?.ok_or(MailboxError::NotFound)?;
        let wanted: HashSet<u32> = uids.iter().copied().collect();
        // Keyword letters index each folder's own `dovecot-keywords`: map
        // them by name, all before any file moves so a full table fails clean.
        let same = source.maildir.root() == target.root();
        let mut selected: Vec<(u32, &MaildirEntry)> = source
            .entries
            .iter()
            .filter(|(uid, _)| wanted.contains(uid))
            .map(|(uid, entry)| (*uid, entry))
            .collect();
        // Listed by file name: in source UID order the target UIDs ascend
        // with them, so COPYUID's two sets still correspond when normalised.
        selected.sort_unstable_by_key(|(uid, _)| *uid);
        let names: Vec<&str> = if same {
            Vec::new()
        } else {
            selected
                .iter()
                .flat_map(|(_, entry)| entry.flags.iter())
                .filter_map(|letter| source.keywords.name(*letter))
                .collect()
        };
        let keywords = Keywords::with(target.root(), &names, self.maildir_limits())?;
        let mut planned = Vec::new();
        for (uid, entry) in selected {
            let mut letters = Vec::with_capacity(entry.flags.len());
            for &letter in &entry.flags {
                if same || !letter.is_ascii_lowercase() {
                    letters.push(letter);
                } else if let Some(name) = source.keywords.name(letter) {
                    letters.push(keywords.letter(name).ok_or(MailboxError::Limit)?);
                }
                // An unnamed letter would alias another keyword in the target: drop it.
            }
            letters.sort_unstable();
            letters.dedup();
            planned.push((uid, entry, letters));
        }
        let mut handled = Vec::new();
        let mut moved = Vec::new();
        let mut copies = Vec::new();
        // (source UID, unique name, file name in the target).
        let mut placed: Vec<(u32, String, String)> = Vec::new();
        for (uid, entry, letters) in planned {
            if remove {
                // One atomic rename that keeps the unique name and mtime, straight
                // to the final name when the keyword letters differ in the target.
                let name = file_name(entry).ok_or(MailboxError::Unavailable)?;
                let path = if letters == entry.flags {
                    let sub = match entry.location {
                        MaildirLocation::New => "new",
                        MaildirLocation::Cur => "cur",
                    };
                    target.root().join(sub).join(name)
                } else {
                    let flags: String = letters.iter().collect();
                    target
                        .root()
                        .join("cur")
                        .join(format!("{}:2,{flags}", entry.unique))
                };
                if path.exists() || fs::rename(&entry.path, &path).is_err() {
                    crate::uidlist::forget(source.maildir.root(), &moved).map_err(uidlist_error)?;
                    return Err(MailboxError::Unavailable);
                }
                moved.push(name);
                if let Some(stored) = path.file_name().and_then(|n| n.to_str()) {
                    placed.push((uid, entry.unique.clone(), stored.to_owned()));
                }
            } else {
                match copy_file(&target, entry, &letters, self.maildir_limits()) {
                    Ok(copied) => {
                        if let Some(stored) = file_name(&copied) {
                            placed.push((uid, copied.unique.clone(), stored.to_owned()));
                        }
                        copies.push(copied);
                    }
                    Err(error) => {
                        // NO to the client: no copy of this command may stay.
                        remove_all(&target, &copies);
                        return Err(error);
                    }
                }
            }
            handled.push(uid);
        }
        if !placed.is_empty() {
            target.sync();
        }
        if !moved.is_empty() {
            source.maildir.sync();
        }
        crate::uidlist::forget(source.maildir.root(), &moved).map_err(uidlist_error)?;
        if !mapped || placed.is_empty() {
            return Ok((handled, None));
        }
        // UIDs for just these files, as APPEND does.
        let names: Vec<&str> = placed.iter().map(|(_, _, name)| name.as_str()).collect();
        let map = match crate::uidlist::sync(target.root(), &names) {
            Ok(map) => map,
            Err(error) => {
                // Moved files have left the source already: they stay.
                remove_all(&target, &copies);
                return Err(uidlist_error(error));
            }
        };
        let pairs = placed
            .iter()
            .filter_map(|(uid, unique, _)| Some((*uid, *map.uids.get(unique)?)))
            .collect();
        Ok((
            handled,
            Some(CopyMap {
                validity: map.validity,
                pairs,
            }),
        ))
    }
}

/// Deliver a copy of `entry` into `target` with `letters`; nothing stays on failure.
fn copy_file(
    target: &Maildir,
    entry: &MaildirEntry,
    letters: &[char],
    limits: MaildirLimits,
) -> Result<MaildirEntry, MailboxError> {
    let raw = fs::read(&entry.path).map_err(|_| MailboxError::Unavailable)?;
    let copied = target
        .deliver(&raw, limits)
        .map_err(|_| MailboxError::Limit)?;
    // INTERNALDATE is the mtime: a copy keeps the source's (RFC 9051 6.4.7).
    let _ = fs::File::options()
        .write(true)
        .open(&copied.path)
        .and_then(|file| file.set_modified(entry.modified));
    if letters.is_empty() {
        return Ok(copied);
    }
    target.set_flags(&copied, letters, limits).map_err(|_| {
        // `set_flags` fails only before its rename: the delivered file is still here.
        remove_all(target, std::slice::from_ref(&copied));
        MailboxError::Unavailable
    })
}

/// Undo deliveries for a NO; flushed, so a crash cannot bring them back.
fn remove_all(target: &Maildir, entries: &[MaildirEntry]) {
    for entry in entries {
        let _ = target.remove(entry);
    }
    target.sync();
}

/// Target UIDVALIDITY and `(source UID, target UID)` of a mapped copy.
/// Mailbox, UID -> path, and whether a miss already relisted.
type PathCache = (String, HashMap<u32, PathBuf>, bool);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyMap {
    pub validity: u32,
    pub pairs: Vec<(u32, u32)>,
}

/// Printable ASCII (modified UTF-7 covers the rest), no empty level.
fn valid_mailbox_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && name.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// Maildir++ directory (`.name`) of a folder. `/` and `\` cannot be in a
/// directory name, so they are stored as `~2f` and `~5c`. Everything else,
/// `~` included, is kept, so every existing directory keeps its name.
pub(crate) fn folder_dir_name(name: &str) -> Option<String> {
    if !valid_mailbox_name(name) {
        return None;
    }
    let directory = format!(".{}", name.replace('/', "~2f").replace('\\', "~5c"));
    (directory.len() <= 255).then_some(directory)
}

/// How many folders a Maildir root holds besides INBOX (0 when unreadable).
pub(crate) fn folder_count(root: &Path) -> usize {
    fs::read_dir(root).map_or(0, |scan| {
        scan.flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| folder_name_from_dir(name).is_some())
                    && entry.path().join("cur").is_dir()
            })
            .count()
    })
}

/// Folder name of a Maildir++ directory: the reverse of [`folder_dir_name`].
/// Only the exact `~2f` and `~5c` are escapes; any other `~` is kept.
pub(crate) fn folder_name_from_dir(directory: &str) -> Option<String> {
    let mut rest = directory.strip_prefix('.')?;
    let mut name = String::with_capacity(rest.len());
    while let Some(at) = rest.find('~') {
        name.push_str(&rest[..at]);
        let (c, used) = match rest.get(at + 1..at + 3) {
            Some("2f") => ('/', 3),
            Some("5c") => ('\\', 3),
            _ => ('~', 1),
        };
        name.push(c);
        rest = &rest[at + used..];
    }
    name.push_str(rest);
    valid_mailbox_name(&name).then_some(name)
}

fn letters_to_flags(letters: &[char], keywords: &Keywords) -> Vec<String> {
    let mut flags: Vec<String> = letters
        .iter()
        .filter_map(|letter| {
            Some(
                match letter {
                    'S' => "\\Seen",
                    'R' => "\\Answered",
                    'F' => "\\Flagged",
                    'T' => "\\Deleted",
                    'D' => "\\Draft",
                    // Keyword letters show by name; unnamed ones stay hidden.
                    _ => return keywords.name(*letter).map(str::to_owned),
                }
                .to_owned(),
            )
        })
        .collect();
    flags.sort();
    flags.dedup();
    flags
}

fn flags_to_letter(flag: &str) -> Option<char> {
    Some(match flag.to_ascii_lowercase().as_str() {
        "\\seen" => 'S',
        "\\answered" => 'R',
        "\\flagged" => 'F',
        "\\deleted" => 'T',
        "\\draft" => 'D',
        _ => return None,
    })
}

/// Longest keyword name stored; IMAP allows longer atoms, clients use short ones.
const MAX_KEYWORD_BYTES: usize = 64;
/// Dovecot keeps keywords as file-name letters `a`..`z`: 26 per folder.
const MAX_KEYWORDS: usize = 26;
const KEYWORDS_FILE: &str = "dovecot-keywords";

/// A keyword (`$Pinned`, `Work`): an IMAP atom, not a system flag.
pub(crate) fn valid_keyword(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_KEYWORD_BYTES
        && name.bytes().all(|byte| {
            byte.is_ascii_graphic()
                && !matches!(byte, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']')
        })
}

/// A folder's `dovecot-keywords` (lines `<index> <name>`, index 0 = letter
/// `a`), read and written in Dovecot's format so migrated mail keeps its
/// keywords and Dovecot could read ours.
#[derive(Debug, Default)]
struct Keywords {
    /// Every line as read, unknown ones included, so a rewrite keeps them.
    lines: Vec<(usize, String)>,
}

impl Keywords {
    fn read(directory: &Path) -> Result<Self, MailboxError> {
        let text = match fs::read_to_string(directory.join(KEYWORDS_FILE)) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(_) => return Err(MailboxError::Unavailable),
        };
        let lines = text
            .lines()
            .take(1024)
            .filter_map(|line| {
                let (index, name) = line.split_once(' ')?;
                Some((index.parse().ok()?, name.to_owned()))
            })
            .collect();
        Ok(Self { lines })
    }

    fn name(&self, letter: char) -> Option<&str> {
        let index = (letter as usize).checked_sub('a' as usize)?;
        self.lines
            .iter()
            .find(|(found, name)| *found == index && index < MAX_KEYWORDS && valid_keyword(name))
            .map(|(_, name)| name.as_str())
    }

    fn letter(&self, name: &str) -> Option<char> {
        self.lines
            .iter()
            .find(|(index, found)| *index < MAX_KEYWORDS && found.eq_ignore_ascii_case(name))
            .map(|(index, _)| (b'a' + *index as u8) as char)
    }

    /// The table with a letter for every keyword in `names` (others are
    /// ignored), adding missing ones under `dovecot-keywords.lock` at the
    /// lowest index no line and no file name in the folder uses. A name that
    /// does not fit (all 26 taken) is left without a letter.
    fn with(directory: &Path, names: &[&str], limits: MaildirLimits) -> Result<Self, MailboxError> {
        let missing = |keywords: &Self| {
            names
                .iter()
                .any(|name| valid_keyword(name) && keywords.letter(name).is_none())
        };
        let keywords = Self::read(directory)?;
        if !missing(&keywords) {
            return Ok(keywords);
        }
        let lock =
            crate::uidlist::Lock::acquire(directory, KEYWORDS_FILE).map_err(uidlist_error)?;
        // Re-read under the lock: another session may have added keywords.
        let mut keywords = Self::read(directory)?;
        if !missing(&keywords) {
            return Ok(keywords);
        }
        // Letters already in file names without a name (an older, lost table)
        // would make old mail show the new keyword: never reuse them.
        let listing = Maildir::open(directory)
            .and_then(|maildir| maildir.list(limits))
            .map_err(|_| MailboxError::Unavailable)?;
        // A file left out could carry the letter about to be given away.
        if listing.truncated {
            return Err(MailboxError::Limit);
        }
        let used: BTreeSet<char> = listing
            .entries
            .iter()
            .flat_map(|entry| entry.flags.iter().copied())
            .filter(char::is_ascii_lowercase)
            .collect();
        for name in names {
            if !valid_keyword(name) || keywords.letter(name).is_some() {
                continue;
            }
            let free = (0..MAX_KEYWORDS).find(|index| {
                !keywords.lines.iter().any(|(taken, _)| taken == index)
                    && !used.contains(&((b'a' + *index as u8) as char))
            });
            if let Some(index) = free {
                keywords.lines.push((index, (*name).to_owned()));
            }
        }
        let text: String = keywords
            .lines
            .iter()
            .map(|(index, name)| format!("{index} {name}\n"))
            .collect();
        lock.commit(text.as_bytes()).map_err(uidlist_error)?;
        Ok(keywords)
    }
}

fn read_subscriptions(
    root: &Path,
    limits: MaildirMailboxLimits,
) -> Result<Vec<String>, MailboxError> {
    let path = root.join("subscriptions");
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(MailboxError::Unavailable),
    };
    if text.len() as u64 > limits.max_total_bytes {
        return Err(MailboxError::Limit);
    }
    let mut subscriptions = Vec::new();
    for line in text.lines() {
        let name = line.trim();
        if name.is_empty() {
            continue;
        }
        if !valid_mailbox_name(name) {
            continue;
        }
        if subscriptions.len() >= limits.max_mailboxes {
            return Err(MailboxError::Limit);
        }
        if !subscriptions.iter().any(|known| known == name) {
            subscriptions.push(name.to_owned());
        }
    }
    Ok(subscriptions)
}

fn internal_date(timestamp: SystemTime) -> String {
    let seconds = timestamp
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (seconds / 86_400) as i64;
    let rem = seconds % 86_400;
    let (year, month, day) = crate::util::civil_from_days(days);
    format!(
        "{day:02}-{}-{year:04} {:02}:{:02}:{:02} +0000",
        MONTHS[(month - 1) as usize],
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maildir::MaildirLimits;
    use std::time::Duration;

    fn mailbox() -> (tempfile::TempDir, MaildirMailbox, Maildir) {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Maildir");
        let maildir = Maildir::create(&path).unwrap();
        let mailbox = MaildirMailbox::open(&path, MaildirMailboxLimits::default()).unwrap();
        (root, mailbox, maildir)
    }

    #[test]
    fn store_flags_finds_uids_appended_after_a_relisted_miss() {
        let (_root, mut mailbox, maildir) = mailbox();
        maildir.deliver(b"one", MaildirLimits::default()).unwrap();
        let add = |flag: &str| FlagUpdate {
            mode: StoreMode::Add,
            flags: vec![flag.into()],
        };
        // Two misses leave a relisted map whose misses count as gone.
        for _ in 0..2 {
            assert!(
                mailbox
                    .store_flags("INBOX", 999, &add("\\Seen"))
                    .unwrap()
                    .is_none()
            );
        }
        // APPEND hands out a UID the map predates (the rollback after a failed
        // annotation stores \Deleted on it).
        let uid = mailbox.append("INBOX", b"two", &[]).unwrap();
        let flags = mailbox
            .store_flags("INBOX", uid, &add("\\Deleted"))
            .unwrap();
        assert_eq!(flags, Some(vec!["\\Deleted".to_owned()]));
        // A miss on a gone UID, then mail from another writer (LMTP): the
        // next UID is still found, though the map was relisted.
        assert!(
            mailbox
                .store_flags("INBOX", 999, &add("\\Seen"))
                .unwrap()
                .is_none()
        );
        maildir.deliver(b"three", MaildirLimits::default()).unwrap();
        let flags = mailbox
            .store_flags("INBOX", uid + 1, &add("\\Seen"))
            .unwrap();
        assert_eq!(flags, Some(vec!["\\Seen".to_owned()]));
        let flags = mailbox.store_flags("INBOX", uid, &add("\\Seen")).unwrap();
        assert_eq!(
            flags,
            Some(vec!["\\Deleted".to_owned(), "\\Seen".to_owned()])
        );
    }

    #[test]
    fn folder_limit_is_checked_before_creating_and_state_directories_are_not_mailboxes() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Maildir");
        Maildir::create(&path).unwrap();
        let limits = MaildirMailboxLimits {
            max_mailboxes: 2,
            ..MaildirMailboxLimits::default()
        };
        let mut mailbox = MaildirMailbox::open(&path, limits).unwrap();
        // Server state in a dot directory: not a mailbox, and not counted.
        let state = path.join(".rmail-vacation");
        fs::create_dir(&state).unwrap();
        fs::write(state.join("marker"), b"").unwrap();
        assert_eq!(
            mailbox.delete_mailbox("rmail-vacation"),
            Err(MailboxError::NotFound)
        );
        assert_eq!(
            mailbox.rename_mailbox("rmail-vacation", "Mine"),
            Err(MailboxError::NotFound)
        );
        assert_eq!(
            mailbox.create_mailbox("rmail-vacation"),
            Err(MailboxError::Exists)
        );
        assert!(state.join("marker").exists());

        mailbox.create_mailbox("One").unwrap();
        mailbox.create_mailbox("Two").unwrap();
        assert_eq!(
            mailbox.rename_mailbox("One", "rmail-vacation"),
            Err(MailboxError::Exists)
        );
        assert!(state.join("marker").exists());
        // A folder left half-made (no `cur`) is finished by CREATE.
        fs::remove_dir_all(path.join(".Two")).unwrap();
        fs::create_dir_all(path.join(".Two").join("tmp")).unwrap();
        mailbox.create_mailbox("Two").unwrap();
        assert!(path.join(".Two").join("cur").is_dir());
        assert_eq!(mailbox.create_mailbox("Three"), Err(MailboxError::Limit));
        assert!(!path.join(".Three").exists());
        assert_eq!(folder_count(&path), 2);
    }

    #[test]
    fn inbox_snapshot_lists_messages_with_flags_and_unique_uids() {
        let (_root, mailbox, maildir) = mailbox();
        let limits = MaildirLimits::default();
        let first = maildir
            .deliver(b"Subject: one\r\n\r\none\r\n", limits)
            .unwrap();
        maildir
            .set_flags(&first, &['S', 'F'], limits)
            .expect("flags");
        maildir
            .deliver(b"Subject: two\r\n\r\ntwo\r\n", limits)
            .unwrap();

        let snapshot = mailbox.snapshot("inbox").unwrap().expect("INBOX");
        assert_eq!(snapshot.messages.len(), 2);
        assert_ne!(snapshot.uid_validity, 0);
        let mut uids: Vec<u32> = snapshot
            .messages
            .iter()
            .map(|message| message.uid)
            .collect();
        uids.sort_unstable();
        uids.dedup();
        assert_eq!(uids.len(), 2);
        assert_eq!(snapshot.uid_next, uids[1] + 1);
        // Snapshots do not read files; bodies load on demand.
        assert!(snapshot.messages[0].raw.is_empty());
        let mut first = snapshot.messages[0].clone();
        mailbox.load_body("INBOX", &mut first).unwrap();
        assert!(first.raw.windows(7).any(|w| w == b"Subject"));
        assert_eq!(first.size, first.raw.len() as u64);
        assert!(
            snapshot
                .messages
                .iter()
                .any(|message| message.flags.contains(&"\\Seen".to_owned())
                    && message.flags.contains(&"\\Flagged".to_owned()))
        );
        assert!(snapshot.messages[0].internal_date.ends_with("+0000"));

        // Stable across repeated snapshots.
        let again = mailbox.snapshot("INBOX").unwrap().expect("INBOX");
        let mut again_uids: Vec<u32> = again.messages.iter().map(|m| m.uid).collect();
        again_uids.sort_unstable();
        assert_eq!(uids, again_uids);
    }

    #[test]
    fn folders_list_and_resolve_and_invalid_names_are_absent() {
        let (_root, mailbox, _maildir) = mailbox();
        let folder = mailbox.root.join(".Archive");
        Maildir::create(&folder).unwrap();
        let entries = mailbox.entries().unwrap();
        assert_eq!(entries[0].name, "INBOX");
        assert!(entries.iter().any(|entry| entry.name == "Archive"));
        assert!(mailbox.snapshot("Archive").unwrap().is_some());
        assert!(mailbox.snapshot("Missing").unwrap().is_none());
        for name in ["../escape", ".hidden", "a/b", "a\\b", ""] {
            assert!(mailbox.snapshot(name).unwrap().is_none(), "{name:?}");
        }
    }

    #[test]
    fn store_flags_add_remove_replace_and_expunge() {
        let (_root, mut mailbox, maildir) = mailbox();
        let limits = MaildirLimits::default();
        maildir.deliver(b"keep", limits).unwrap();
        let doomed = maildir.deliver(b"delete me", limits).unwrap();
        let snapshot = mailbox.snapshot("INBOX").unwrap().expect("INBOX");
        let keep_uid = snapshot
            .messages
            .iter()
            .find(|message| message.size == 4)
            .map(|message| message.uid)
            .unwrap();
        let doomed_uid = snapshot
            .messages
            .iter()
            .find(|message| message.size == 9)
            .map(|message| message.uid)
            .unwrap();

        let added = mailbox
            .store_flags(
                "INBOX",
                keep_uid,
                &FlagUpdate {
                    mode: StoreMode::Add,
                    flags: vec!["\\Seen".into(), "\\Flagged".into()],
                },
            )
            .unwrap()
            .expect("flags");
        assert_eq!(added, vec!["\\Flagged".to_owned(), "\\Seen".to_owned()]);
        let removed = mailbox
            .store_flags(
                "INBOX",
                keep_uid,
                &FlagUpdate {
                    mode: StoreMode::Remove,
                    flags: vec!["\\Flagged".into()],
                },
            )
            .unwrap()
            .expect("flags");
        assert_eq!(removed, vec!["\\Seen".to_owned()]);
        let replaced = mailbox
            .store_flags(
                "INBOX",
                keep_uid,
                &FlagUpdate {
                    mode: StoreMode::Replace,
                    flags: vec!["\\Draft".into()],
                },
            )
            .unwrap()
            .expect("flags");
        assert_eq!(replaced, vec!["\\Draft".to_owned()]);
        assert!(
            mailbox
                .store_flags(
                    "INBOX",
                    0,
                    &FlagUpdate {
                        mode: StoreMode::Add,
                        flags: Vec::new()
                    }
                )
                .unwrap()
                .is_none()
        );

        mailbox
            .store_flags(
                "INBOX",
                doomed_uid,
                &FlagUpdate {
                    mode: StoreMode::Add,
                    flags: vec!["\\Deleted".into()],
                },
            )
            .unwrap();
        // An empty list names nothing; it is not "every \\Deleted message".
        assert!(mailbox.expunge("INBOX", &[]).unwrap().is_empty());
        let removed = mailbox.expunge("INBOX", &[doomed_uid]).unwrap();
        assert_eq!(removed, vec![doomed_uid]);
        let snapshot = mailbox.snapshot("INBOX").unwrap().expect("INBOX");
        assert_eq!(snapshot.messages.len(), 1);
        assert_eq!(snapshot.messages[0].uid, keep_uid);
        assert!(
            !maildir
                .list(limits)
                .unwrap()
                .entries
                .iter()
                .any(|entry| entry.unique == doomed.unique)
        );
    }

    #[test]
    fn limits_fail_closed_and_subscriptions_are_bounded() {
        let (_root, _mailbox, maildir) = mailbox();
        fs::write(
            maildir.root().join("subscriptions"),
            "INBOX\nArchive\nbad..name\nINBOX\n",
        )
        .unwrap();
        let mailbox = MaildirMailbox::open(
            maildir.root(),
            MaildirMailboxLimits {
                max_messages: 1,
                ..MaildirMailboxLimits::default()
            },
        )
        .unwrap();
        assert_eq!(mailbox.subscriptions().unwrap(), vec!["INBOX", "Archive"]);

        maildir.deliver(b"one", MaildirLimits::default()).unwrap();
        maildir.deliver(b"two", MaildirLimits::default()).unwrap();
        assert_eq!(mailbox.snapshot("INBOX"), Err(MailboxError::Limit));

        let mailbox = MaildirMailbox::open(
            maildir.root(),
            MaildirMailboxLimits {
                max_message_bytes: 2,
                max_total_bytes: 1024,
                ..MaildirMailboxLimits::default()
            },
        )
        .unwrap();
        // A too-large message does not block the folder, only its body.
        let mut message = mailbox.snapshot("INBOX").unwrap().unwrap().messages[0].clone();
        assert_eq!(
            mailbox.load_body("INBOX", &mut message),
            Err(MailboxError::Limit)
        );

        assert_eq!(
            MaildirMailboxLimits {
                max_mailboxes: 0,
                ..MaildirMailboxLimits::default()
            }
            .validate(),
            Err(MailboxError::Limit)
        );
        assert_eq!(
            MaildirMailboxLimits {
                max_message_bytes: 2048,
                max_total_bytes: 1024,
                ..MaildirMailboxLimits::default()
            }
            .validate(),
            Err(MailboxError::Limit)
        );
    }

    #[test]
    fn internal_date_uses_utc_and_pads_fields() {
        assert_eq!(
            internal_date(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            "14-Nov-2023 22:13:20 +0000"
        );
        assert_eq!(internal_date(UNIX_EPOCH), "01-Jan-1970 00:00:00 +0000");
    }

    #[test]
    fn concurrent_sessions_keep_each_others_subscriptions() {
        let (root, mut first, _maildir) = mailbox();
        let path = root.path().join("Maildir");
        let mut second = MaildirMailbox::open(&path, MaildirMailboxLimits::default()).unwrap();
        first.set_subscribed("Work", true).unwrap();
        second.set_subscribed("Home", true).unwrap();
        let reopened = MaildirMailbox::open(&path, MaildirMailboxLimits::default()).unwrap();
        assert_eq!(reopened.subscriptions().unwrap(), vec!["Work", "Home"]);
    }

    #[test]
    fn folders_create_rename_subscribe_and_delete() {
        let (root, mut mailbox, _maildir) = mailbox();
        mailbox.create_mailbox("Projects").unwrap();
        assert_eq!(
            mailbox.create_mailbox("Projects"),
            Err(MailboxError::Exists)
        );
        assert!(mailbox.snapshot("Projects").unwrap().is_some());
        assert_eq!(
            mailbox.subscriptions().unwrap(),
            vec!["Projects".to_owned()]
        );
        // Outlook folder names like "Krank/Corona": `/` is not the
        // delimiter, so it is a plain character, escaped on disk.
        mailbox
            .rename_mailbox("Projects", "Projects/Krank")
            .unwrap();
        assert!(root.path().join("Maildir/.Projects~2fKrank").is_dir());
        mailbox.create_mailbox(r"Projects/Krank.a~b\c").unwrap();
        let names: Vec<String> = mailbox
            .entries()
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.contains(&"Projects/Krank".to_owned()), "{names:?}");
        assert!(
            names.contains(&r"Projects/Krank.a~b\c".to_owned()),
            "{names:?}"
        );
        // A folder made before keeps its name: `~` is not an escape.
        Maildir::create(root.path().join("Maildir/.old~name")).unwrap();
        assert!(mailbox.snapshot("old~name").unwrap().is_some());
        assert_eq!(folder_name_from_dir(".a~2Fb").as_deref(), Some("a~2Fb"));
        mailbox
            .rename_mailbox("Projects/Krank", "Projects")
            .unwrap();
        assert!(mailbox.snapshot(r"Projects.a~b\c").unwrap().is_some());
        mailbox.delete_mailbox(r"Projects.a~b\c").unwrap();
        assert_eq!(
            mailbox.rename_mailbox("Projects", "Bad..Name"),
            Err(MailboxError::InvalidName)
        );
        assert_eq!(
            mailbox.rename_mailbox("Missing", "Other"),
            Err(MailboxError::NotFound)
        );
        mailbox.rename_mailbox("Projects", "Archive2026").unwrap();
        assert!(mailbox.snapshot("Projects").unwrap().is_none());
        assert_eq!(
            mailbox.subscriptions().unwrap(),
            vec!["Archive2026".to_owned()]
        );
        let reopened =
            MaildirMailbox::open(root.path().join("Maildir"), MaildirMailboxLimits::default())
                .unwrap();
        assert_eq!(
            reopened.subscriptions().unwrap(),
            vec!["Archive2026".to_owned()]
        );
        assert_eq!(mailbox.delete_mailbox("INBOX"), Err(MailboxError::ReadOnly));
        assert_eq!(
            mailbox.rename_mailbox("INBOX", "x"),
            Err(MailboxError::ReadOnly)
        );
        mailbox.delete_mailbox("Archive2026").unwrap();
        assert!(mailbox.snapshot("Archive2026").unwrap().is_none());
        assert!(mailbox.subscriptions().unwrap().is_empty());
        assert_eq!(
            mailbox.create_mailbox("../escape"),
            Err(MailboxError::InvalidName)
        );
    }

    fn store(
        mailbox: &mut MaildirMailbox,
        folder: &str,
        uid: u32,
        mode: StoreMode,
        flags: &[&str],
    ) -> Vec<String> {
        let update = FlagUpdate {
            mode,
            flags: flags.iter().map(|f| (*f).to_owned()).collect(),
        };
        mailbox.store_flags(folder, uid, &update).unwrap().unwrap()
    }

    #[test]
    fn keywords_add_remove_replace_and_keep_unnamed_letters() {
        let (_root, mut mailbox, maildir) = mailbox();
        let limits = MaildirLimits::default();
        let entry = maildir
            .deliver(b"Subject: kw\r\n\r\nkw\r\n", limits)
            .unwrap();
        // `z` has no name in dovecot-keywords: kept, never shown.
        maildir.set_flags(&entry, &['S', 'z'], limits).unwrap();
        let uid = mailbox.snapshot("INBOX").unwrap().unwrap().messages[0].uid;
        assert_eq!(
            mailbox.snapshot("INBOX").unwrap().unwrap().messages[0].flags,
            vec!["\\Seen"]
        );

        let added = store(
            &mut mailbox,
            "INBOX",
            uid,
            StoreMode::Add,
            &["$Pinned", "Work"],
        );
        assert_eq!(added, vec!["$Pinned", "Work", "\\Seen"]);
        assert_eq!(
            fs::read_to_string(maildir.root().join("dovecot-keywords")).unwrap(),
            "0 $Pinned\n1 Work\n"
        );
        // Case-insensitive: the existing name is reused, not a new index.
        let again = store(&mut mailbox, "INBOX", uid, StoreMode::Add, &["work"]);
        assert_eq!(again, vec!["$Pinned", "Work", "\\Seen"]);
        let removed = store(
            &mut mailbox,
            "INBOX",
            uid,
            StoreMode::Remove,
            &["$pinned", "Nope"],
        );
        assert_eq!(removed, vec!["Work", "\\Seen"]);
        let replaced = store(&mut mailbox, "INBOX", uid, StoreMode::Replace, &["Home"]);
        assert_eq!(replaced, vec!["Home"]);
        let file = maildir.list(limits).unwrap().entries[0].path.clone();
        assert!(file.to_string_lossy().ends_with(":2,cz"), "{file:?}");
        assert_eq!(
            fs::read_to_string(maildir.root().join("dovecot-keywords")).unwrap(),
            "0 $Pinned\n1 Work\n2 Home\n"
        );
        // Not keywords: ignored, no index taken.
        store(
            &mut mailbox,
            "INBOX",
            uid,
            StoreMode::Add,
            &["a\\b", &"x".repeat(65)],
        );
        assert_eq!(Keywords::read(maildir.root()).unwrap().lines.len(), 3);
        // The message by UID reads the same names.
        assert_eq!(
            mailbox.message_by_uid("INBOX", uid).unwrap().unwrap().flags,
            vec!["Home"]
        );
    }

    #[test]
    fn a_folder_holds_at_most_26_keywords() {
        let (_root, mut mailbox, maildir) = mailbox();
        maildir.deliver(b"one", MaildirLimits::default()).unwrap();
        let uid = mailbox.snapshot("INBOX").unwrap().unwrap().messages[0].uid;
        let names: Vec<String> = (0..26).map(|i| format!("k{i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(
            store(&mut mailbox, "INBOX", uid, StoreMode::Add, &names).len(),
            26
        );
        let update = FlagUpdate {
            mode: StoreMode::Add,
            flags: vec!["one-too-many".into()],
        };
        assert_eq!(
            mailbox.store_flags("INBOX", uid, &update),
            Err(MailboxError::Limit)
        );
        // APPEND keeps the message and drops the keyword that does not fit.
        let appended = mailbox
            .append(
                "INBOX",
                b"two",
                &["\\Seen".into(), "k3".into(), "extra".into()],
            )
            .unwrap();
        assert_eq!(
            mailbox
                .message_by_uid("INBOX", appended)
                .unwrap()
                .unwrap()
                .flags,
            vec!["\\Seen", "k3"]
        );
    }

    #[test]
    fn new_keywords_skip_letters_in_file_names_and_sessions_never_share_an_index() {
        let (_root, mut mailbox, maildir) = mailbox();
        let limits = MaildirLimits::default();
        // Letters a and c are on a file but the table naming them is lost.
        let entry = maildir.deliver(b"old", limits).unwrap();
        maildir.set_flags(&entry, &['a', 'c'], limits).unwrap();
        let uid = mailbox.snapshot("INBOX").unwrap().unwrap().messages[0].uid;
        assert_eq!(
            store(&mut mailbox, "INBOX", uid, StoreMode::Add, &["Work"]),
            vec!["Work"]
        );
        assert_eq!(
            fs::read_to_string(maildir.root().join("dovecot-keywords")).unwrap(),
            "1 Work\n"
        );
        // Sessions adding keywords at once each get their own index.
        let root = maildir.root().to_path_buf();
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let root = root.clone();
                std::thread::spawn(move || {
                    Keywords::with(&root, &[&format!("t{i}")], MaildirLimits::default()).unwrap();
                })
            })
            .collect();
        threads.into_iter().for_each(|t| t.join().unwrap());
        let table = Keywords::read(&root).unwrap();
        let mut indexes: Vec<usize> = table.lines.iter().map(|(index, _)| *index).collect();
        indexes.sort_unstable();
        indexes.dedup();
        assert_eq!(indexes.len(), 9, "{:?}", table.lines);
        assert!(!indexes.contains(&0) && !indexes.contains(&2));
        assert!(!root.join("dovecot-keywords.lock").exists());
    }

    #[test]
    fn no_keyword_is_given_away_when_the_folder_listing_is_cut() {
        let (_root, _mailbox, maildir) = mailbox();
        let limits = MaildirLimits::default();
        maildir.deliver(b"one", limits).unwrap();
        let entry = maildir.deliver(b"two", limits).unwrap();
        maildir.set_flags(&entry, &['a'], limits).unwrap();
        let cut = MaildirLimits {
            max_entries: 1,
            ..limits
        };
        assert_eq!(
            Keywords::with(maildir.root(), &["Work"], cut).unwrap_err(),
            MailboxError::Limit
        );
        assert!(!maildir.root().join("dovecot-keywords").exists());
        assert!(!maildir.root().join("dovecot-keywords.lock").exists());
        // Known names need no listing.
        Keywords::with(maildir.root(), &["Work"], limits).unwrap();
        assert_eq!(
            Keywords::with(maildir.root(), &["work"], cut)
                .unwrap()
                .letter("Work"),
            Some('b')
        );
    }

    #[test]
    fn append_that_fails_on_keywords_stores_nothing() {
        let (_root, mut mailbox, maildir) = mailbox();
        // An unreadable keyword table.
        fs::create_dir(maildir.root().join("dovecot-keywords")).unwrap();
        assert_eq!(
            mailbox.append("INBOX", b"Subject: x\r\n\r\nx\r\n", &["Work".into()]),
            Err(MailboxError::Unavailable)
        );
        assert!(
            maildir
                .list(MaildirLimits::default())
                .unwrap()
                .entries
                .is_empty()
        );
    }

    #[test]
    fn copy_and_move_map_keywords_to_the_target_folder() {
        let (root, mut mailbox, maildir) = mailbox();
        Maildir::create(root.path().join("Maildir").join(".Work")).unwrap();
        let limits = MaildirLimits::default();
        let entry = maildir.deliver(b"Subject: m\r\n\r\nm\r\n", limits).unwrap();
        maildir.set_flags(&entry, &['S', 'y'], limits).unwrap();
        let uid = mailbox.snapshot("INBOX").unwrap().unwrap().messages[0].uid;
        store(
            &mut mailbox,
            "INBOX",
            uid,
            StoreMode::Add,
            &["Alpha", "Beta"],
        );
        // The target already uses index 0 for another keyword.
        fs::write(
            root.path().join("Maildir/.Work/dovecot-keywords"),
            "0 Other\n",
        )
        .unwrap();

        mailbox.copy("INBOX", &[uid], "Work", false).unwrap();
        let copied = mailbox.snapshot("Work").unwrap().unwrap();
        assert_eq!(copied.messages[0].flags, vec!["Alpha", "Beta", "\\Seen"]);
        assert_eq!(
            fs::read_to_string(root.path().join("Maildir/.Work/dovecot-keywords")).unwrap(),
            "0 Other\n1 Alpha\n2 Beta\n"
        );

        mailbox.copy("INBOX", &[uid], "Work", true).unwrap();
        let work = mailbox.snapshot("Work").unwrap().unwrap();
        assert_eq!(work.messages.len(), 2);
        assert!(
            work.messages
                .iter()
                .all(|m| m.flags == ["Alpha", "Beta", "\\Seen"])
        );
        // Unnamed `y` would alias a target keyword: dropped on the way.
        let names: Vec<String> = Maildir::open(root.path().join("Maildir/.Work"))
            .unwrap()
            .list(limits)
            .unwrap()
            .entries
            .iter()
            .map(|e| e.path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().all(|n| n.ends_with(":2,Sbc")), "{names:?}");
        // The move published the final name in one rename: nothing with the
        // source's letters ever appeared in the target.
        let moved = names
            .iter()
            .filter(|n| n.starts_with(&entry.unique))
            .count();
        assert_eq!(moved, 1, "{names:?}");
        assert!(!names.iter().any(|n| n.ends_with(":2,Saby")), "{names:?}");
    }

    #[test]
    fn copy_keeps_flags_and_move_renames() {
        let (root, mut mailbox, maildir) = mailbox();
        let junk = Maildir::create(root.path().join("Maildir").join(".Junk")).unwrap();
        let limits = MaildirLimits::default();
        let first = maildir
            .deliver(b"Subject: one\r\n\r\none\r\n", limits)
            .unwrap();
        let first = maildir.set_flags(&first, &['S'], limits).unwrap();
        fs::File::options()
            .write(true)
            .open(&first.path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
            .unwrap();
        maildir
            .deliver(b"Subject: two\r\n\r\ntwo\r\n", limits)
            .unwrap();
        let uids: Vec<u32> = mailbox
            .snapshot("INBOX")
            .unwrap()
            .unwrap()
            .messages
            .iter()
            .map(|message| message.uid)
            .collect();
        let seen = mailbox
            .snapshot("INBOX")
            .unwrap()
            .unwrap()
            .messages
            .iter()
            .find(|message| !message.flags.is_empty())
            .unwrap()
            .uid;

        assert_eq!(
            mailbox.copy("INBOX", &[seen], "Junk", false).unwrap().len(),
            1
        );
        let copied = mailbox.snapshot("Junk").unwrap().unwrap();
        assert_eq!(copied.messages.len(), 1);
        assert_eq!(
            copied.messages[0].internal_date,
            "14-Nov-2023 22:13:20 +0000"
        );
        assert_eq!(copied.messages[0].flags, vec!["\\Seen".to_owned()]);

        assert_eq!(mailbox.copy("INBOX", &uids, "Junk", true).unwrap().len(), 2);
        assert!(
            mailbox
                .snapshot("INBOX")
                .unwrap()
                .unwrap()
                .messages
                .is_empty()
        );
        assert_eq!(junk.list(limits).unwrap().entries.len(), 3);
        assert_eq!(
            mailbox.copy("Junk", &uids, "Nope", true),
            Err(MailboxError::NotFound)
        );
    }

    #[test]
    fn dovecot_lf_only_mail_is_served_with_crlf_and_its_virtual_size() {
        let (root, mailbox, _maildir) = mailbox();
        // As Dovecot stores it: bare LF, S= file size, W= CRLF size.
        let raw =
            b"Date: Thu, 20 Nov 2026 10:00:00 +0000\nFrom: a@example.com\nSubject: hi\n\nbody\n";
        let crlf_len = raw.len() + raw.iter().filter(|&&b| b == b'\n').count();
        let name = format!("1763632800.M1P1.host,S={},W={crlf_len}:2,S", raw.len());
        fs::write(root.path().join("Maildir/cur").join(name), raw).unwrap();

        let snapshot = mailbox.snapshot("INBOX").unwrap().unwrap();
        let mut message = snapshot.messages[0].clone();
        assert_eq!(message.size, crlf_len as u64, "RFC822.SIZE before loading");
        let mut header = message.clone();
        mailbox.load_header("INBOX", &mut header).unwrap();
        assert!(
            header
                .raw
                .starts_with(b"Date: Thu, 20 Nov 2026 10:00:00 +0000\r\nFrom:")
        );
        mailbox.load_body("INBOX", &mut message).unwrap();
        assert_eq!(message.raw.len(), crlf_len);
        assert!(message.raw.ends_with(b"\r\n\r\nbody\r\n"));
        assert!(
            !message
                .raw
                .windows(2)
                .any(|w| w[1] == b'\n' && w[0] != b'\r')
        );
    }

    #[test]
    fn counts_and_uid_validity_match_the_snapshot() {
        let (_root, mut mailbox, maildir) = mailbox();
        let limits = MaildirLimits::default();
        maildir.deliver(b"new unseen", limits).unwrap();
        mailbox
            .append("INBOX", b"seen", &["\\Seen".into()])
            .unwrap();
        mailbox
            .append("INBOX", b"flagged", &["\\Flagged".into()])
            .unwrap();
        let snapshot = mailbox.snapshot("INBOX").unwrap().unwrap();
        let unseen = snapshot
            .messages
            .iter()
            .filter(|m| !m.flags.contains(&"\\Seen".to_owned()))
            .count();
        assert_eq!(
            mailbox.counts("INBOX").unwrap(),
            Some((snapshot.messages.len(), unseen))
        );
        assert_eq!(mailbox.counts("INBOX").unwrap(), Some((3, 2)));
        assert_eq!(
            mailbox.uid_validity("INBOX").unwrap(),
            Some(snapshot.uid_validity)
        );
        assert_eq!(mailbox.counts("Nope").unwrap(), None);
        assert_eq!(mailbox.uid_validity("Nope").unwrap(), None);
    }

    #[test]
    fn append_dates_and_flags_without_relisting() {
        let (_root, mut mailbox, maildir) = mailbox();
        let limits = MaildirLimits::default();
        maildir.deliver(b"first", limits).unwrap();
        let first = mailbox.snapshot("INBOX").unwrap().unwrap().messages[0].uid;
        let uid = mailbox
            .append("INBOX", b"Subject: x\r\n\r\nx", &["\\Seen".into()])
            .unwrap();
        assert!(uid > first);
        let date = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        mailbox.set_internal_date("INBOX", uid, date).unwrap();
        let snapshot = mailbox.snapshot("INBOX").unwrap().unwrap();
        let appended = snapshot.messages.iter().find(|m| m.uid == uid).unwrap();
        assert_eq!(appended.internal_date, "14-Nov-2023 22:13:20 +0000");
        assert_eq!(appended.flags, vec!["\\Seen".to_owned()]);
        // The earlier message kept its UID.
        assert!(snapshot.messages.iter().any(|m| m.uid == first));

        // Flags by snapshot path; a stale path falls back to the UID.
        let update = FlagUpdate {
            mode: StoreMode::Add,
            flags: vec!["\\Flagged".into()],
        };
        let flags = mailbox
            .store_flags_at("INBOX", appended, &update)
            .unwrap()
            .unwrap();
        assert_eq!(flags, vec!["\\Flagged".to_owned(), "\\Seen".to_owned()]);
        let update = FlagUpdate {
            mode: StoreMode::Remove,
            flags: vec!["\\Seen".into()],
        };
        let flags = mailbox
            .store_flags_at("INBOX", appended, &update)
            .unwrap()
            .unwrap();
        assert_eq!(flags, vec!["\\Flagged".to_owned()]);
    }

    #[test]
    fn expunged_reports_deleted_files_even_when_still_recorded() {
        let (_root, mailbox, maildir) = mailbox();
        let limits = MaildirLimits::default();
        let gone = maildir.deliver(b"a", limits).unwrap();
        // Listed before the second arrives, so it has the lower UID.
        mailbox.snapshot("INBOX").unwrap().unwrap();
        let renamed = maildir.deliver(b"b", limits).unwrap();
        let snapshot = mailbox.snapshot("INBOX").unwrap().unwrap();
        let uids: Vec<u32> = snapshot.messages.iter().map(|m| m.uid).collect();
        // One deleted without `forget` (its list entry stays), one renamed.
        maildir.remove(&gone).unwrap();
        maildir.set_flags(&renamed, &['S'], limits).unwrap();
        let validity = snapshot.uid_validity;
        // The first check could have missed a file out of sight for a moment.
        assert!(
            mailbox
                .expunged("INBOX", validity, &uids)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            mailbox.expunged("INBOX", validity, &uids).unwrap(),
            vec![uids[0]]
        );
        let list = fs::read_to_string(maildir.root().join("dovecot-uidlist")).unwrap();
        assert_eq!(list.lines().count(), 2, "healed: {list}");
    }

    #[test]
    fn expunge_and_move_forget_uids_but_keep_the_rest() {
        let (root, mut mailbox, maildir) = mailbox();
        Maildir::create(root.path().join("Maildir").join(".Junk")).unwrap();
        let limits = MaildirLimits::default();
        for body in [b"a", b"b", b"c"] {
            maildir.deliver(body, limits).unwrap();
        }
        let uids = |mailbox: &MaildirMailbox| -> Vec<u32> {
            let snapshot = mailbox.snapshot("INBOX").unwrap().unwrap();
            snapshot.messages.iter().map(|m| m.uid).collect()
        };
        let before = uids(&mailbox);
        mailbox
            .store_flags(
                "INBOX",
                before[0],
                &FlagUpdate {
                    mode: StoreMode::Add,
                    flags: vec!["\\Deleted".into()],
                },
            )
            .unwrap();
        assert_eq!(
            mailbox.expunge("INBOX", &before[..1]).unwrap(),
            vec![before[0]]
        );
        assert_eq!(
            mailbox.copy("INBOX", &[before[1]], "Junk", true).unwrap(),
            vec![before[1]]
        );
        let list = fs::read_to_string(maildir.root().join("dovecot-uidlist")).unwrap();
        assert_eq!(list.lines().count(), 2, "{list}");
        assert_eq!(uids(&mailbox), vec![before[2]]);
    }

    #[cfg(unix)]
    #[test]
    fn change_token_is_stable_until_the_folder_changes() {
        let (_root, mailbox, maildir) = mailbox();
        maildir.deliver(b"one", MaildirLimits::default()).unwrap();
        let validity = mailbox.snapshot("INBOX").unwrap().unwrap().uid_validity;
        // Fresh mtimes are not trusted.
        assert_eq!(mailbox.change_token("INBOX"), None);
        let old = SystemTime::now() - Duration::from_secs(60);
        for path in ["new", "cur", "dovecot-uidlist", "rmail-modseq"] {
            fs::File::open(maildir.root().join(path))
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        let token = mailbox.change_token("INBOX");
        assert!(token.is_some());
        assert_eq!(mailbox.change_token("INBOX"), token);
        // An annotation write (no file change) still ends the cached view.
        mailbox.touch("INBOX", validity, &[1]).unwrap();
        assert_ne!(mailbox.change_token("INBOX"), token);
        maildir.deliver(b"two", MaildirLimits::default()).unwrap();
        assert_ne!(mailbox.change_token("INBOX"), token);
    }

    #[test]
    fn search_reads_headers_only_skips_oversize_mail_and_keeps_a_budget() {
        use crate::imap::{ImapLimits, ImapSession, InMemoryAuthenticator};
        let (root, mailbox, maildir) = mailbox();
        let limits = MaildirLimits::default();
        let body = "x".repeat(10_000);
        maildir
            .deliver(format!("Subject: one\r\n\r\n{body}").as_bytes(), limits)
            .unwrap();
        maildir
            .deliver(b"Subject: two\r\n\r\nneedle\r\n", limits)
            .unwrap();
        let snapshot = mailbox.snapshot("INBOX").unwrap().unwrap();
        let mut big = snapshot
            .messages
            .iter()
            .find(|m| m.size > 10_000)
            .unwrap()
            .clone();
        let size = big.size;
        mailbox.load_header("INBOX", &mut big).unwrap();
        assert_eq!(big.raw, b"Subject: one\r\n\r\n");
        assert_eq!(big.size, size, "SIZE keys still see the whole message");

        let session = |mailbox, max_search_bytes| {
            let mut users = InMemoryAuthenticator::new();
            users.add_user("alice", b"secret".to_vec());
            let limits = ImapLimits {
                max_search_bytes,
                ..ImapLimits::default()
            };
            let mut session = ImapSession::new(mailbox, users, limits).unwrap();
            session.receive(b"a LOGIN alice secret\r\n");
            session.receive(b"b SELECT INBOX\r\n");
            session
        };
        let text = |units: Vec<Vec<u8>>| -> String {
            units
                .iter()
                .map(|unit| String::from_utf8_lossy(unit).into_owned())
                .collect()
        };
        // Header keys fit a budget smaller than one body; BODY does not.
        let mut small = session(mailbox, 1_000);
        let found = text(small.receive(b"c SEARCH SUBJECT two\r\n"));
        assert!(found.contains("c OK"), "{found}");
        let line = found.lines().find(|l| l.starts_with("* SEARCH")).unwrap();
        assert_eq!(line.split(' ').count(), 3, "one header match: {line}");
        let over = text(small.receive(b"d SEARCH BODY needle\r\n"));
        assert!(over.contains("d NO [LIMIT]"), "{over}");

        // An oversize message is non-matching instead of failing the search.
        let capped = MaildirMailbox::open(
            root.path().join("Maildir"),
            MaildirMailboxLimits {
                max_message_bytes: 1_000,
                ..MaildirMailboxLimits::default()
            },
        )
        .unwrap();
        let mut session = session(capped, 1 << 20);
        let found = text(session.receive(b"e SEARCH NOT BODY zzz\r\n"));
        assert!(found.contains("e OK"), "{found}");
        let line = found.lines().find(|l| l.starts_with("* SEARCH")).unwrap();
        assert_eq!(line.split(' ').count(), 3, "only the small message: {line}");
    }

    #[test]
    fn a_failed_uid_assignment_leaves_no_appended_or_copied_file() {
        let (_root, mut mailbox, _maildir) = mailbox();
        let one = mailbox
            .append("INBOX", b"Subject: one\r\n\r\n1\r\n", &[])
            .unwrap();
        let two = mailbox
            .append("INBOX", b"Subject: two\r\n\r\n2\r\n", &["\\Seen".into()])
            .unwrap();
        mailbox.create_mailbox("Archive").unwrap();
        mailbox.snapshot("Archive").unwrap();
        let archive = mailbox.root.join(".Archive");
        let files = || {
            ["new", "cur"]
                .iter()
                .map(|sub| fs::read_dir(archive.join(sub)).unwrap().count())
                .sum::<usize>()
        };
        // Another writer holds the UID list lock past the wait.
        let lock = archive.join("dovecot-uidlist.lock");
        fs::write(&lock, "").unwrap();
        assert!(
            mailbox
                .append("Archive", b"Subject: x\r\n\r\nx\r\n", &[])
                .is_err()
        );
        assert_eq!(files(), 0, "a retried APPEND would store it twice");
        assert!(
            mailbox
                .copy_mapped("INBOX", &[one, two], "Archive", false)
                .is_err()
        );
        assert_eq!(files(), 0, "a retried COPY would store them twice");
        fs::remove_file(&lock).unwrap();
        let (handled, map) = mailbox
            .copy_mapped("INBOX", &[one, two], "Archive", false)
            .unwrap();
        assert_eq!(
            (handled.len(), map.unwrap().pairs.len(), files()),
            (2, 2, 2)
        );
    }

    #[test]
    fn copied_messages_get_target_uids_in_source_uid_order() {
        let (_root, mut mailbox, _maildir) = mailbox();
        let inbox = mailbox.root.join("new");
        // UID 1 sorts after UID 2 by file name.
        fs::write(inbox.join("1700000000.b.host"), b"Subject: b\r\n\r\nb\r\n").unwrap();
        mailbox.snapshot("INBOX").unwrap();
        fs::write(inbox.join("1700000000.a.host"), b"Subject: a\r\n\r\na\r\n").unwrap();
        let uids: Vec<u32> = mailbox
            .snapshot("INBOX")
            .unwrap()
            .unwrap()
            .messages
            .iter()
            .map(|message| message.uid)
            .collect();
        assert_eq!(uids.len(), 2);
        mailbox.create_mailbox("Archive").unwrap();
        let (_, map) = mailbox
            .copy_mapped("INBOX", &uids, "Archive", false)
            .unwrap();
        let mut pairs = map.unwrap().pairs;
        pairs.sort_unstable();
        assert!(pairs[0].1 < pairs[1].1, "{pairs:?}");
    }

    #[test]
    fn files_renamed_by_another_writer_are_found_from_one_listing() {
        let (_root, mut mailbox, maildir) = mailbox();
        let limits = MaildirLimits::default();
        for subject in ["one", "two", "three"] {
            maildir
                .deliver(
                    format!("Subject: {subject}\r\n\r\n.\r\n").as_bytes(),
                    limits,
                )
                .unwrap();
        }
        let snapshot = mailbox.snapshot("INBOX").unwrap().unwrap();
        // Another session marks every message \Seen: each snapshot path is gone.
        for entry in maildir.list(limits).unwrap().entries {
            maildir.set_flags(&entry, &['S'], limits).unwrap();
        }
        let mut first = snapshot.messages[0].clone();
        mailbox.load_body("INBOX", &mut first).unwrap();
        let cached = |mailbox: &MaildirMailbox| {
            mailbox
                .paths
                .lock()
                .unwrap()
                .as_ref()
                .map(|(_, map, _)| map.len())
        };
        assert_eq!(cached(&mailbox), Some(3), "one listing for the command");
        for message in &snapshot.messages[1..] {
            let mut message = message.clone();
            mailbox.load_body("INBOX", &mut message).unwrap();
            assert!(!message.raw.is_empty());
        }
        let update = FlagUpdate {
            mode: StoreMode::Add,
            flags: vec!["\\Flagged".into()],
        };
        let flags = mailbox
            .store_flags_at("INBOX", &snapshot.messages[2], &update)
            .unwrap()
            .unwrap();
        assert!(flags.contains(&"\\Flagged".to_owned()));
        // The next snapshot drops the map.
        mailbox.snapshot("INBOX").unwrap();
        assert_eq!(cached(&mailbox), None);
    }
}
