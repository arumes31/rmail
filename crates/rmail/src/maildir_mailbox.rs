//! IMAP `Mailbox` adapter over [`Maildir`](crate::maildir) storage.
//!
//! `INBOX` maps to the user's Maildir root and other names to Maildir++
//! `.Name` folders (with `/` as the hierarchy delimiter). UIDs and
//! UIDVALIDITY come from Dovecot's `dovecot-uidlist` in each folder
//! ([`crate::uidlist`]), so they only grow and survive a legacy server migration.
//! Snapshots list files without reading them; bodies are read on demand and
//! bounded by the adapter limits. Every read/flag/delete goes through the
//! symlink-safe Maildir helpers.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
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
        })
    }

    fn mailbox_directory(&self, mailbox: &str) -> Result<Option<PathBuf>, MailboxError> {
        if mailbox.eq_ignore_ascii_case("INBOX") {
            return Ok(Some(self.root.clone()));
        }
        if !valid_mailbox_name(mailbox) {
            return Ok(None);
        }
        let path = self.root.join(format!(".{mailbox}"));
        if !path.exists() {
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
            let uid = *map
                .uids
                .get(&entry.unique)
                .ok_or(MailboxError::Unavailable)?;
            // The same message briefly in new/ and cur/: keep one.
            if seen.insert(uid) {
                entries.push((uid, entry));
            }
        }
        Ok(Some(Folder {
            maildir,
            entries,
            validity: map.validity,
            next: map.next,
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
        let (_, entry) = self
            .find_entry(mailbox, message.uid)?
            .ok_or(MailboxError::Unavailable)?;
        read(&entry.path).map_err(|_| MailboxError::Unavailable)
    }

    fn apply_flags(
        &self,
        maildir: &Maildir,
        entry: &MaildirEntry,
        update: &FlagUpdate,
    ) -> Result<Vec<String>, MailboxError> {
        let mut letters: BTreeSet<char> = entry.flags.iter().copied().collect();
        let requested: Vec<char> = update
            .flags
            .iter()
            .filter_map(|flag| flags_to_letter(flag))
            .collect();
        match update.mode {
            StoreMode::Replace => {
                // Dovecot keyword letters (a-z) are not IMAP-visible: keep them.
                letters.retain(char::is_ascii_lowercase);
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
        Ok(letters_to_flags(&updated.flags))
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
}

fn summary(uid: u32, entry: &MaildirEntry) -> Message {
    Message {
        uid,
        flags: letters_to_flags(&entry.flags),
        internal_date: internal_date(entry.modified),
        raw: Vec::new(),
        // The size as served (CRLF lines, see `crlf`): Dovecot and rmail
        // record it as `W=` in the name; the file length is right only for
        // files that are already CRLF.
        size: virtual_size(&entry.unique).unwrap_or(entry.bytes),
        source: Some(entry.path.clone()),
    }
}

fn virtual_size(unique: &str) -> Option<u64> {
    unique
        .split(',')
        .find_map(|field| field.strip_prefix("W="))
        .and_then(|v| v.parse().ok())
}

/// IMAP and every other reader get CRLF lines. Dovecot stores mail with
/// bare LF (imported Poste.io mail does) and converts when serving; sent as
/// is, clients such as iOS Mail fail to parse the header and show an empty
/// message from 1970. Only bare LF changes, so the result matches `W=`.
fn crlf(raw: Vec<u8>) -> Vec<u8> {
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
            let Some(folder) = name.strip_prefix('.') else {
                continue;
            };
            if folder.is_empty() || !valid_mailbox_name(folder) {
                continue;
            }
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
        Ok(self.subscriptions.clone())
    }

    fn snapshot(&self, mailbox: &str) -> Result<Option<MailboxSnapshot>, MailboxError> {
        let Some(folder) = self.listing(mailbox)? else {
            return Ok(None);
        };
        let mut messages: Vec<Message> = folder
            .entries
            .iter()
            .map(|(uid, entry)| summary(*uid, entry))
            .collect();
        messages.sort_by_key(|message| message.uid);
        Ok(Some(MailboxSnapshot {
            uid_validity: folder.validity,
            uid_next: folder.next,
            messages,
        }))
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
        let Some((maildir, entry)) = self.find_entry(mailbox, uid)? else {
            return Ok(None);
        };
        self.apply_flags(&maildir, &entry, update).map(Some)
    }

    /// Use the snapshot's path instead of listing the folder per message;
    /// fall back to the UID lookup when the file was renamed meanwhile.
    fn store_flags_at(
        &mut self,
        mailbox: &str,
        message: &Message,
        update: &FlagUpdate,
    ) -> Result<Option<Vec<String>>, MailboxError> {
        if let Some(path) = message.source.as_deref()
            && let Some(directory) = self.mailbox_directory(mailbox)?
            && let Ok(maildir) = Maildir::open(directory)
            && let Some(entry) = maildir.entry_at(path, self.maildir_limits())
            && let Ok(flags) = self.apply_flags(&maildir, &entry, update)
        {
            return Ok(Some(flags));
        }
        self.store_flags(mailbox, message.uid, update)
    }

    /// One listing without building and sorting a message per file.
    fn message_by_uid(&self, mailbox: &str, uid: u32) -> Result<Option<Message>, MailboxError> {
        Ok(self
            .find_entry(mailbox, uid)?
            .map(|(_, entry)| summary(uid, &entry)))
    }

    /// Mtimes of `new/`, `cur/` and `dovecot-uidlist`; any delivery, flag
    /// rename, expunge or UID assignment changes one of them.
    fn change_token(&self, mailbox: &str) -> Option<Vec<SystemTime>> {
        let directory = self.mailbox_directory(mailbox).ok()??;
        let mut token = Vec::with_capacity(3);
        for path in [
            directory.join("new"),
            directory.join("cur"),
            directory.join("dovecot-uidlist"),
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

    fn expunge(&mut self, mailbox: &str, uids: &[u32]) -> Result<Vec<u32>, MailboxError> {
        let Some(folder) = self.listing(mailbox)? else {
            return Ok(Vec::new());
        };
        let wanted: HashSet<u32> = uids.iter().copied().collect();
        let mut removed = Vec::new();
        let mut gone = Vec::new();
        let mut failed = false;
        for (uid, entry) in &folder.entries {
            if !entry.flags.contains(&'T') || (!wanted.is_empty() && !wanted.contains(uid)) {
                continue;
            }
            if folder.maildir.remove(entry).is_err() {
                failed = true;
                break;
            }
            removed.push(*uid);
            gone.extend(file_name(entry));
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
        if !valid_mailbox_name(name) {
            return Err(MailboxError::NotFound);
        }
        Maildir::create(self.root.join(format!(".{name}")))
            .map_err(|_| MailboxError::Unavailable)?;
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
        if !valid_mailbox_name(to) {
            return Err(MailboxError::NotFound);
        }
        if self.mailbox_directory(to)?.is_some() {
            return Err(MailboxError::Exists);
        }
        // Maildir++ children are sibling `.{from}.*` directories: move them too.
        let child_prefix = format!(".{from}.");
        let mut moves = vec![(from.to_owned(), to.to_owned())];
        for entry in fs::read_dir(&self.root).map_err(|_| MailboxError::Unavailable)? {
            let entry = entry.map_err(|_| MailboxError::Unavailable)?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(rest) = name.strip_prefix(&child_prefix) else {
                continue;
            };
            let target = format!("{to}.{rest}");
            if !valid_mailbox_name(&target) {
                return Err(MailboxError::NotFound);
            }
            if self.root.join(format!(".{target}")).exists() {
                return Err(MailboxError::Exists);
            }
            moves.push((name[1..].to_owned(), target));
        }
        for (old, new) in moves {
            fs::rename(
                self.root.join(format!(".{old}")),
                self.root.join(format!(".{new}")),
            )
            .map_err(|_| MailboxError::Unavailable)?;
            let was_subscribed = read_subscriptions(&self.root, self.limits)?.contains(&old);
            self.set_subscribed(&old, false)?;
            if was_subscribed {
                self.set_subscribed(&new, true)?;
            }
        }
        Ok(())
    }

    fn set_subscribed(&mut self, name: &str, subscribed: bool) -> Result<(), MailboxError> {
        // Re-read so another session's (device's) changes are not overwritten.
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
        crate::util::write_atomic(&self.root.join("subscriptions"), text.as_bytes(), 0o600)
            .map_err(|_| MailboxError::Unavailable)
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
        let delivered = target
            .deliver(message, self.maildir_limits())
            .map_err(|_| MailboxError::Limit)?;
        let letters: Vec<char> = flags
            .iter()
            .filter_map(|flag| flags_to_letter(flag))
            .collect();
        let stored = if letters.is_empty() {
            delivered
        } else {
            target
                .set_flags(&delivered, &letters, self.maildir_limits())
                .map_err(|_| MailboxError::Unavailable)?
        };
        // A UID for just this file: sync never drops the other listed entries.
        let name = file_name(&stored).ok_or(MailboxError::Unavailable)?;
        let map = crate::uidlist::sync(target.root(), &[name]).map_err(uidlist_error)?;
        let uid = *map
            .uids
            .get(&stored.unique)
            .ok_or(MailboxError::Unavailable)?;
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
        let target = self.mailbox_directory(to)?.ok_or(MailboxError::NotFound)?;
        let target = Maildir::open(target).map_err(|_| MailboxError::NotFound)?;
        let source = self.listing(from)?.ok_or(MailboxError::NotFound)?;
        let wanted: HashSet<u32> = uids.iter().copied().collect();
        let mut handled = Vec::new();
        let mut moved = Vec::new();
        for (uid, entry) in &source.entries {
            let uid = *uid;
            if !wanted.contains(&uid) {
                continue;
            }
            if remove {
                // A rename keeps the unique name, flags and mtime and is atomic.
                let sub = match entry.location {
                    MaildirLocation::New => "new",
                    MaildirLocation::Cur => "cur",
                };
                let name = file_name(entry).ok_or(MailboxError::Unavailable)?;
                if fs::rename(&entry.path, target.root().join(sub).join(name)).is_err() {
                    crate::uidlist::forget(source.maildir.root(), &moved).map_err(uidlist_error)?;
                    return Err(MailboxError::Unavailable);
                }
                moved.push(name);
            } else {
                let raw = fs::read(&entry.path).map_err(|_| MailboxError::Unavailable)?;
                let copied = target
                    .deliver(&raw, self.maildir_limits())
                    .map_err(|_| MailboxError::Limit)?;
                if !entry.flags.is_empty() {
                    target
                        .set_flags(&copied, &entry.flags, self.maildir_limits())
                        .map_err(|_| MailboxError::Unavailable)?;
                }
            }
            handled.push(uid);
        }
        crate::uidlist::forget(source.maildir.root(), &moved).map_err(uidlist_error)?;
        Ok(handled)
    }
}

fn valid_mailbox_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|byte| (0x20..=0x7e).contains(&byte) && !matches!(byte, b'/' | b'\\'))
}

fn letters_to_flags(letters: &[char]) -> Vec<String> {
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
                    _ => return None,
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
        let removed = mailbox.expunge("INBOX", &[]).unwrap();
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
            "INBOX\nArchive\nbad/name\nINBOX\n",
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
            Err(MailboxError::NotFound)
        );
    }

    #[test]
    fn copy_keeps_flags_and_move_renames() {
        let (root, mut mailbox, maildir) = mailbox();
        let junk = Maildir::create(root.path().join("Maildir").join(".Junk")).unwrap();
        let limits = MaildirLimits::default();
        let first = maildir
            .deliver(b"Subject: one\r\n\r\none\r\n", limits)
            .unwrap();
        maildir.set_flags(&first, &['S'], limits).unwrap();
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
        // As Dovecot (Poste.io) stores it: bare LF, S= file size, W= CRLF size.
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
        assert_eq!(mailbox.expunge("INBOX", &[]).unwrap(), vec![before[0]]);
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
        mailbox.snapshot("INBOX").unwrap();
        // Fresh mtimes are not trusted.
        assert_eq!(mailbox.change_token("INBOX"), None);
        let old = SystemTime::now() - Duration::from_secs(60);
        for path in ["new", "cur", "dovecot-uidlist"] {
            fs::File::open(maildir.root().join(path))
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        let token = mailbox.change_token("INBOX");
        assert!(token.is_some());
        assert_eq!(mailbox.change_token("INBOX"), token);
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
}
