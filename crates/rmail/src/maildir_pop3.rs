//! Maildir-backed POP3 store and the store enum used by the listener.
//!
//! POP3 authentication is performed by the SQL passdb (or the in-memory test
//! store); this adapter's `authenticate` therefore returns `false` and the
//! listener activates it after a successful deferred login. UIDLs follow
//! Dovecot's default `%08Xu%08Xv` (uidlist UID + UIDVALIDITY), so clients that
//! leave mail on the server keep their state across a legacy server migration.
//! Listing keeps only paths and sizes; bodies are read and canonicalised to
//! CRLF on RETR/TOP. Messages are deleted only on a successful `QUIT`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::imap::AuthenticatedUser;
use crate::maildir::{Maildir, MaildirLimits, canonical_len};
use crate::pop3::{MemoryStore, MessageStore, StoredMessage};
use crate::user_mailbox::user_maildir_path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaildirStoreLimits {
    pub max_messages: usize,
    pub max_message_bytes: u64,
}

impl Default for MaildirStoreLimits {
    fn default() -> Self {
        Self {
            max_messages: 100_000,
            max_message_bytes: 64 * 1024 * 1024,
        }
    }
}

impl MaildirStoreLimits {
    pub fn validate(self) -> Result<(), MaildirStoreError> {
        if !(1..=100_000).contains(&self.max_messages)
            || !(1..=1024 * 1024 * 1024).contains(&self.max_message_bytes)
        {
            return Err(MaildirStoreError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaildirStoreError {
    InvalidLimits,
    InvalidUser,
    Unavailable,
    Limit,
}

impl fmt::Display for MaildirStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid maildir store limits",
            Self::InvalidUser => "invalid maildir store user",
            Self::Unavailable => "maildir store unavailable",
            Self::Limit => "maildir store limit exceeded",
        })
    }
}

impl std::error::Error for MaildirStoreError {}

struct CachedMessage {
    path: PathBuf,
    octets: u64,
}

pub struct MaildirMessageStore {
    mail_root: Option<PathBuf>,
    limits: MaildirStoreLimits,
    overrides: crate::mail_home::HomeOverrides,
    allowed_home_roots: Vec<PathBuf>,
    active: Option<(Maildir, BTreeMap<String, CachedMessage>)>,
}

impl MaildirMessageStore {
    pub fn new(
        mail_root: impl Into<PathBuf>,
        limits: MaildirStoreLimits,
    ) -> Result<Self, MaildirStoreError> {
        limits.validate()?;
        let mail_root = mail_root.into();
        if !mail_root.is_dir() {
            return Err(MaildirStoreError::Unavailable);
        }
        Ok(Self {
            mail_root: Some(mail_root.clone()),
            limits,
            overrides: crate::mail_home::HomeOverrides::new(),
            allowed_home_roots: vec![mail_root],
            active: None,
        })
    }

    pub fn disabled() -> Self {
        Self {
            mail_root: None,
            limits: MaildirStoreLimits::default(),
            overrides: crate::mail_home::HomeOverrides::new(),
            allowed_home_roots: Vec::new(),
            active: None,
        }
    }

    /// Additional roots a per-login home override may point into.
    pub fn with_allowed_home_roots(mut self, roots: Vec<PathBuf>) -> Self {
        for root in roots {
            if !self.allowed_home_roots.contains(&root) {
                self.allowed_home_roots.push(root);
            }
        }
        self
    }

    fn active(&self) -> Result<&(Maildir, BTreeMap<String, CachedMessage>), MaildirStoreError> {
        self.active.as_ref().ok_or(MaildirStoreError::Unavailable)
    }

    /// Canonical CRLF bytes of one listed message; `None` if it vanished.
    fn load(&self, path: &Path) -> Result<Option<Vec<u8>>, MaildirStoreError> {
        let raw = match std::fs::read(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match relocate(self.active()?.0.root(), path) {
                    Ok(Some(moved)) => std::fs::read(moved),
                    Ok(None) => return Ok(None),
                    Err(_) => return Err(MaildirStoreError::Unavailable),
                }
            }
            other => other,
        };
        match raw {
            Ok(raw) if raw.len() as u64 > self.limits.max_message_bytes => {
                Err(MaildirStoreError::Limit)
            }
            // NUL (an IMAP BINARY APPEND): the textual form IMAP serves too.
            Ok(raw) => match crate::imap_mime::textual(&raw) {
                Some(text) => Ok(Some(text)),
                None => canonicalize(&raw).map(Some),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(MaildirStoreError::Unavailable),
        }
    }
}

impl MessageStore for MaildirMessageStore {
    type Error = MaildirStoreError;

    fn activate(&mut self, user: &AuthenticatedUser) -> Result<(), MaildirStoreError> {
        let Some(root) = &self.mail_root else {
            return Err(MaildirStoreError::Unavailable);
        };
        let path = match self.overrides.get_for(user) {
            Some(home) => crate::mail_home::resolve_user_maildir(
                root,
                user,
                Some(home),
                &self.allowed_home_roots,
            )
            .map_err(|_| MaildirStoreError::InvalidUser)?,
            None => user_maildir_path(root, user).map_err(|_| MaildirStoreError::InvalidUser)?,
        };
        let maildir = if path.is_dir() {
            Maildir::open(&path).map_err(|_| MaildirStoreError::Unavailable)?
        } else {
            Maildir::create(&path).map_err(|_| MaildirStoreError::Unavailable)?
        };
        self.active = Some((maildir, BTreeMap::new()));
        Ok(())
    }

    fn set_home_override(
        &mut self,
        user: &AuthenticatedUser,
        home: Option<&std::path::Path>,
    ) -> Result<(), MaildirStoreError> {
        let Some(home) = home else {
            return Ok(());
        };
        let Some(root) = &self.mail_root else {
            return Err(MaildirStoreError::Unavailable);
        };
        // Reject anything the delivery path would not accept.
        crate::mail_home::resolve_user_maildir(root, user, Some(home), &self.allowed_home_roots)
            .map_err(|_| MaildirStoreError::InvalidUser)?;
        let domain = user
            .domain
            .as_deref()
            .ok_or(MaildirStoreError::InvalidUser)?;
        let address = format!("{}@{}", user.username, domain);
        self.overrides
            .insert(&address, home)
            .map_err(|_| MaildirStoreError::InvalidUser)
    }

    /// Authentication is the SQL passdb's job; the listener activates this
    /// store only after that decision.
    fn authenticate(&self, _username: &str, _password: &[u8]) -> Result<bool, Self::Error> {
        Ok(false)
    }

    fn list_messages(
        &mut self,
        _username: &str,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, Self::Error> {
        let Some((maildir, _cache)) = self.active.take() else {
            return Err(MaildirStoreError::Unavailable);
        };
        let result = (|| {
            let listing = maildir
                .list(MaildirLimits {
                    max_message_bytes: self.limits.max_message_bytes,
                    max_entries: self.limits.max_messages.min(limit),
                    max_flags: crate::maildir::MAX_FLAG_COUNT,
                })
                .map_err(|_| MaildirStoreError::Unavailable)?;
            if listing.truncated {
                return Err(MaildirStoreError::Limit);
            }
            let names: Vec<&str> = listing
                .entries
                .iter()
                .map(|entry| entry.path.file_name().and_then(|name| name.to_str()))
                .collect::<Option<_>>()
                .ok_or(MaildirStoreError::Unavailable)?;
            let map = crate::uidlist::sync(maildir.root(), &names)
                .map_err(|_| MaildirStoreError::Unavailable)?;
            let mut cache = BTreeMap::new();
            let mut messages = Vec::with_capacity(listing.entries.len());
            for entry in listing.entries {
                // No UID: the file went away after the listing.
                let Some(&uid) = map.uids.get(&entry.unique) else {
                    continue;
                };
                let uidl = format!("{uid:08X}{:08X}", map.validity);
                if cache.contains_key(&uidl) {
                    continue; // Same message briefly in new/ and cur/.
                }
                // One oversize message is left out instead of failing the whole drop.
                if entry.bytes > self.limits.max_message_bytes {
                    continue;
                }
                let Some(octets) = listed_octets(&entry.unique, &entry.path)? else {
                    continue;
                };
                messages.push(StoredMessage::new(uidl.clone(), octets));
                cache.insert(
                    uidl,
                    CachedMessage {
                        path: entry.path,
                        octets,
                    },
                );
            }
            Ok((messages, cache))
        })();
        match result {
            Ok((messages, cache)) => {
                self.active = Some((maildir, cache));
                Ok(messages)
            }
            Err(error) => {
                self.active = None;
                Err(error)
            }
        }
    }

    fn read_message(
        &self,
        _username: &str,
        uid: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        let (_, cache) = self.active()?;
        let Some(message) = cache.get(uid) else {
            return Ok(None);
        };
        if message.octets > max_bytes as u64 {
            return Ok(None);
        }
        let bytes = self.load(&message.path)?;
        if bytes.as_ref().is_some_and(|bytes| bytes.len() > max_bytes) {
            return Ok(None);
        }
        Ok(bytes)
    }

    fn read_top(
        &self,
        _username: &str,
        uid: &str,
        body_lines: usize,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        let (_, cache) = self.active()?;
        let Some(message) = cache.get(uid) else {
            return Ok(None);
        };
        Ok(self
            .load(&message.path)?
            .and_then(|bytes| top_view(&bytes, body_lines, max_bytes)))
    }

    fn commit_deletions(&mut self, _username: &str, uids: &[String]) -> Result<(), Self::Error> {
        let Some((maildir, cache)) = &mut self.active else {
            return Err(MaildirStoreError::Unavailable);
        };
        let mut removed = Vec::new();
        let mut result = Ok(());
        for uid in uids {
            let Some(message) = cache.remove(uid) else {
                continue;
            };
            // IMAP may have renamed the file since LIST: delete it where it is
            // now, and forget the UID only once no copy of the message is left.
            let outcome = match std::fs::remove_file(&message.path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    match relocate(maildir.root(), &message.path) {
                        Ok(Some(moved)) => std::fs::remove_file(moved),
                        Ok(None) => Ok(()),
                        Err(error) => Err(error),
                    }
                }
                other => other,
            };
            if outcome.is_err() {
                cache.insert(uid.clone(), message);
                result = Err(MaildirStoreError::Unavailable);
                break;
            }
            if let Some(name) = message.path.file_name().and_then(|n| n.to_str()) {
                removed.push(name.to_owned());
            }
        }
        // The UID list keeps entries until told; deleted files leave it here.
        let names: Vec<&str> = removed.iter().map(String::as_str).collect();
        let _ = crate::uidlist::forget(maildir.root(), &names);
        result
    }
}

/// Where a listed file is now, after another session (IMAP) renamed it, e.g.
/// `new/X` to `cur/X:2,S`: same unique name, any flags. `None` when gone.
fn relocate(root: &Path, listed: &Path) -> std::io::Result<Option<PathBuf>> {
    let Some(name) = listed.file_name().and_then(|name| name.to_str()) else {
        return Ok(None);
    };
    let unique = name.rsplit_once(":2,").map_or(name, |(unique, _)| unique);
    for sub in ["cur", "new"] {
        for entry in std::fs::read_dir(root.join(sub))? {
            let entry = entry?;
            let found = entry.file_name();
            let Some(found) = found.to_str() else {
                continue;
            };
            let same = found.rsplit_once(":2,").map_or(found, |(unique, _)| unique) == unique;
            if same && entry.file_type()?.is_file() {
                return Ok(Some(entry.path()));
            }
        }
    }
    Ok(None)
}

/// Canonical POP3 text: every LF and bare CR becomes CRLF and CRLF is
/// preserved. A stray CR in one (e.g. imported) message must not make the whole
/// maildrop unavailable. The result always ends with CRLF when non-empty.
pub(crate) fn canonicalize(raw: &[u8]) -> Result<Vec<u8>, MaildirStoreError> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    let mut index = 0usize;
    while index < raw.len() {
        match raw[index] {
            b'\r' => {
                out.extend_from_slice(b"\r\n");
                index += if raw.get(index + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
            }
            b'\n' => {
                out.extend_from_slice(b"\r\n");
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    if !out.is_empty() && !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    Ok(out)
}

/// POP3 size of a listed message; `None` if it vanished (renamed or expunged) mid-listing, like `load()`.
fn listed_octets(unique: &str, path: &Path) -> Result<Option<u64>, MaildirStoreError> {
    if let Some(size) = virtual_size(unique) {
        return Ok(Some(size));
    }
    match std::fs::read(path) {
        Ok(raw) => Ok(Some(canonical_len(&raw))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(MaildirStoreError::Unavailable),
    }
}

/// Dovecot's `,W=<size>` field: the CRLF size, so listing needs no read.
/// shortcut: trusts W= as the exact RETR length; Dovecot writes it that way.
fn virtual_size(unique: &str) -> Option<u64> {
    unique
        .split(',')
        .find_map(|field| field.strip_prefix("W="))
        .and_then(|value| value.parse().ok())
}

fn top_view(bytes: &[u8], body_lines: usize, max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut in_body = false;
    let mut body_seen = 0usize;
    let mut start = 0usize;
    while start < bytes.len() {
        let end = bytes[start..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|offset| start + offset + 2)?;
        if in_body && body_seen >= body_lines {
            break;
        }
        if out.len() + (end - start) > max_bytes {
            return None;
        }
        out.extend_from_slice(&bytes[start..end]);
        if in_body {
            body_seen = body_seen.saturating_add(1);
        } else if &bytes[start..end] == b"\r\n" {
            in_body = true;
        }
        start = end;
    }
    Some(out)
}

/// Store used by the served POP3 listener: in-memory by default, Maildir when
/// a mail root is configured.
pub enum ServedPop3Store {
    Memory(MemoryStore),
    Maildir(MaildirMessageStore),
}

impl MessageStore for ServedPop3Store {
    type Error = String;

    fn activate(&mut self, user: &AuthenticatedUser) -> Result<(), Self::Error> {
        match self {
            Self::Memory(store) => store.activate(user).map_err(|error| error.to_string()),
            Self::Maildir(store) => store.activate(user).map_err(|error| error.to_string()),
        }
    }

    fn set_home_override(
        &mut self,
        user: &AuthenticatedUser,
        home: Option<&std::path::Path>,
    ) -> Result<(), Self::Error> {
        match self {
            Self::Memory(store) => store
                .set_home_override(user, home)
                .map_err(|error| error.to_string()),
            Self::Maildir(store) => store
                .set_home_override(user, home)
                .map_err(|error| error.to_string()),
        }
    }

    fn authenticate(&self, username: &str, password: &[u8]) -> Result<bool, Self::Error> {
        match self {
            Self::Memory(store) => store
                .authenticate(username, password)
                .map_err(|error| error.to_string()),
            Self::Maildir(store) => store
                .authenticate(username, password)
                .map_err(|error| error.to_string()),
        }
    }

    fn list_messages(
        &mut self,
        username: &str,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, Self::Error> {
        match self {
            Self::Memory(store) => store
                .list_messages(username, limit)
                .map_err(|error| error.to_string()),
            Self::Maildir(store) => store
                .list_messages(username, limit)
                .map_err(|error| error.to_string()),
        }
    }

    fn read_message(
        &self,
        username: &str,
        uid: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        match self {
            Self::Memory(store) => store
                .read_message(username, uid, max_bytes)
                .map_err(|error| error.to_string()),
            Self::Maildir(store) => store
                .read_message(username, uid, max_bytes)
                .map_err(|error| error.to_string()),
        }
    }

    fn read_top(
        &self,
        username: &str,
        uid: &str,
        body_lines: usize,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        match self {
            Self::Memory(store) => store
                .read_top(username, uid, body_lines, max_bytes)
                .map_err(|error| error.to_string()),
            Self::Maildir(store) => store
                .read_top(username, uid, body_lines, max_bytes)
                .map_err(|error| error.to_string()),
        }
    }

    fn commit_deletions(&mut self, username: &str, uids: &[String]) -> Result<(), Self::Error> {
        match self {
            Self::Memory(store) => store
                .commit_deletions(username, uids)
                .map_err(|error| error.to_string()),
            Self::Maildir(store) => store
                .commit_deletions(username, uids)
                .map_err(|error| error.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maildir::MaildirLimits;

    fn setup() -> (tempfile::TempDir, PathBuf, MaildirMessageStore, Maildir) {
        let root = tempfile::tempdir().unwrap();
        let mail_root = root.path().join("mail");
        std::fs::create_dir(&mail_root).unwrap();
        let store = MaildirMessageStore::new(&mail_root, MaildirStoreLimits::default()).unwrap();
        let maildir =
            Maildir::create(mail_root.join("example.test").join("alice").join("Maildir")).unwrap();
        (root, mail_root, store, maildir)
    }

    fn user() -> AuthenticatedUser {
        AuthenticatedUser {
            username: "alice".into(),
            domain: Some("example.test".into()),
        }
    }

    #[test]
    fn lists_canonical_messages_and_serves_read_and_top() {
        let (_root, _mail_root, mut store, maildir) = setup();
        maildir
            .deliver(
                b"Subject: one\n\nline1\nline2\nline3\n",
                MaildirLimits::default(),
            )
            .unwrap();
        maildir
            .deliver(b"Subject: two\r\n\r\nbody\r\n", MaildirLimits::default())
            .unwrap();
        store.activate(&user()).unwrap();

        let messages = store.list_messages("alice", 10).unwrap();
        assert_eq!(messages.len(), 2);
        for message in &messages {
            let bytes = store
                .read_message("alice", &message.uid, 10_000)
                .unwrap()
                .expect("message");
            assert_eq!(bytes.len() as u64, message.octets);
            assert!(bytes.ends_with(b"\r\n"));
            assert!(!bytes.windows(2).any(|w| w == b"\n\n"));
            assert!(!BytesLf::has_bare_lf(&bytes));
        }
        let top = store
            .read_top("alice", &messages[0].uid, 1, 10_000)
            .unwrap()
            .expect("top");
        assert!(top.starts_with(b"Subject:"));
        assert!(
            store
                .read_top("alice", &messages[0].uid, 1, 5)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .read_message("alice", "missing", 100)
                .unwrap()
                .is_none()
        );
    }

    struct BytesLf;
    impl BytesLf {
        fn has_bare_lf(bytes: &[u8]) -> bool {
            bytes
                .iter()
                .enumerate()
                .any(|(index, byte)| *byte == b'\n' && (index == 0 || bytes[index - 1] != b'\r'))
        }
    }

    #[test]
    fn oversize_message_is_left_out_of_the_listing() {
        let (_root, mail_root, _, maildir) = setup();
        let mut store = MaildirMessageStore::new(
            &mail_root,
            MaildirStoreLimits {
                max_message_bytes: 10,
                ..MaildirStoreLimits::default()
            },
        )
        .unwrap();
        maildir.deliver(b"small", MaildirLimits::default()).unwrap();
        maildir
            .deliver(b"far too large message", MaildirLimits::default())
            .unwrap();
        store.activate(&user()).unwrap();
        assert_eq!(store.list_messages("alice", 10).unwrap().len(), 1);
    }

    #[test]
    fn commit_deletions_is_idempotent_and_removes_files() {
        let (_root, _mail_root, mut store, maildir) = setup();
        maildir.deliver(b"one", MaildirLimits::default()).unwrap();
        maildir.deliver(b"two", MaildirLimits::default()).unwrap();
        store.activate(&user()).unwrap();
        let messages = store.list_messages("alice", 10).unwrap();
        let uid = messages[0].uid.clone();
        store
            .commit_deletions("alice", std::slice::from_ref(&uid))
            .unwrap();
        assert_eq!(
            maildir
                .list(MaildirLimits::default())
                .unwrap()
                .entries
                .len(),
            1
        );
        // Idempotent retry must not fail and must not delete another message.
        store
            .commit_deletions("alice", std::slice::from_ref(&uid))
            .unwrap();
        assert_eq!(
            maildir
                .list(MaildirLimits::default())
                .unwrap()
                .entries
                .len(),
            1
        );
    }

    #[test]
    fn deletions_and_reads_follow_a_file_renamed_by_imap() {
        let (_root, _mail_root, mut store, maildir) = setup();
        let delivered = maildir.deliver(b"one", MaildirLimits::default()).unwrap();
        store.activate(&user()).unwrap();
        let uid = store.list_messages("alice", 10).unwrap()[0].uid.clone();
        // IMAP marks it \Seen meanwhile: new/X becomes cur/X:2,S.
        let moved = maildir
            .set_flags(&delivered, &['S'], MaildirLimits::default())
            .unwrap();
        assert_eq!(
            store.read_message("alice", &uid, 100).unwrap().unwrap(),
            b"one\r\n"
        );
        assert!(store.read_top("alice", &uid, 0, 100).unwrap().is_some());
        store
            .commit_deletions("alice", std::slice::from_ref(&uid))
            .unwrap();
        assert!(!moved.path.exists());
        assert!(
            maildir
                .list(MaildirLimits::default())
                .unwrap()
                .entries
                .is_empty()
        );
    }

    #[test]
    fn limits_and_invalid_users_fail_closed() {
        let (_root, mail_root, mut store, maildir) = setup();
        for message in [b"one".as_slice(), b"two".as_slice()] {
            maildir.deliver(message, MaildirLimits::default()).unwrap();
        }
        let limited = MaildirMessageStore::new(
            &mail_root,
            MaildirStoreLimits {
                max_messages: 1,
                ..MaildirStoreLimits::default()
            },
        )
        .unwrap();
        let mut limited = limited;
        limited.activate(&user()).unwrap();
        assert_eq!(
            limited.list_messages("alice", 10),
            Err(MaildirStoreError::Limit)
        );

        store.activate(&user()).unwrap();
        assert_eq!(
            store.activate(&AuthenticatedUser {
                username: "../escape".into(),
                domain: Some("example.test".into()),
            }),
            Err(MaildirStoreError::InvalidUser)
        );
        assert!(
            MaildirMessageStore::new(mail_root.join("missing"), MaildirStoreLimits::default())
                .is_err()
        );
        assert_eq!(
            MaildirStoreLimits {
                max_messages: 0,
                ..MaildirStoreLimits::default()
            }
            .validate(),
            Err(MaildirStoreError::InvalidLimits)
        );
    }

    #[test]
    fn uidls_follow_dovecot_and_survive_relisting() {
        let (_root, _mail_root, mut store, maildir) = setup();
        let root = maildir.root().to_path_buf();
        std::fs::write(
            root.join("dovecot-uidlist"),
            "3 V1700000000 N8\n7 :1600000000.M1P1.old,S=4,W=6:2,S\n",
        )
        .unwrap();
        std::fs::write(
            root.join("cur").join("1600000000.M1P1.old,S=4,W=6:2,S"),
            b"a\nb\n",
        )
        .unwrap();
        maildir
            .deliver(b"new\r\n", MaildirLimits::default())
            .unwrap();
        store.activate(&user()).unwrap();
        let messages = store.list_messages("alice", 10).unwrap();
        let uids: Vec<&str> = messages.iter().map(|m| m.uid.as_str()).collect();
        assert!(uids.contains(&"000000076553F100"), "{uids:?}");
        assert!(uids.contains(&"000000086553F100"), "{uids:?}");
        let old = messages
            .iter()
            .find(|m| m.uid == "000000076553F100")
            .unwrap();
        assert_eq!(old.octets, 6);
        assert_eq!(
            store.read_message("alice", &old.uid, 100).unwrap().unwrap(),
            b"a\r\nb\r\n"
        );
        store.activate(&user()).unwrap();
        let again: Vec<String> = store
            .list_messages("alice", 10)
            .unwrap()
            .into_iter()
            .map(|m| m.uid)
            .collect();
        assert_eq!(again.len(), 2);
        assert!(again.iter().all(|uid| uids.contains(&uid.as_str())));
    }

    #[test]
    fn delivered_names_carry_sizes_and_listing_trusts_them() {
        let (_root, _mail_root, mut store, maildir) = setup();
        let entry = maildir
            .deliver(b"Subject: x\n\nbody\n", MaildirLimits::default())
            .unwrap();
        assert!(entry.unique.ends_with(",S=17,W=20"), "{}", entry.unique);
        // Listing must use W= without reading: changed bytes do not change octets.
        std::fs::write(&entry.path, b"x").unwrap();
        store.activate(&user()).unwrap();
        assert_eq!(store.list_messages("alice", 10).unwrap()[0].octets, 20);
    }

    #[test]
    fn vanished_message_without_size_is_skipped() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            listed_octets("1.000000001.1.1.host", &root.path().join("gone")),
            Ok(None)
        );
        std::fs::write(root.path().join("here"), b"a\nb").unwrap();
        assert_eq!(
            listed_octets("1.000000001.1.1.host", &root.path().join("here")),
            Ok(Some(6))
        );
    }

    #[test]
    fn canonical_len_matches_canonicalize() {
        for raw in [&b"a\nb\r\nc"[..], b"", b"a\rb\r", b"x\r\n", b"\n\n"] {
            assert_eq!(canonical_len(raw), canonicalize(raw).unwrap().len() as u64);
        }
    }

    #[test]
    fn canonicalization_normalizes_bare_cr_and_lf() {
        assert_eq!(canonicalize(b"a\nb\r\nc").unwrap(), b"a\r\nb\r\nc\r\n");
        assert_eq!(canonicalize(b"").unwrap(), b"");
        assert_eq!(canonicalize(b"a\rb\r").unwrap(), b"a\r\nb\r\n");
    }
}
