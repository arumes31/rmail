//! Maildir-backed POP3 store and the store enum used by the listener.
//!
//! POP3 authentication is performed by the SQL passdb (or the in-memory test
//! store); this adapter's `authenticate` therefore returns `false` and the
//! listener activates it after a successful deferred login. Messages are
//! canonicalised to CRLF on listing, cached within the configured bounds and
//! deleted from Maildir only on a successful `QUIT`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::imap::AuthenticatedUser;
use crate::maildir::{Maildir, MaildirLimits};
use crate::pop3::{MemoryStore, MessageStore, StoredMessage};
use crate::user_mailbox::user_maildir_path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaildirStoreLimits {
    pub max_messages: usize,
    pub max_message_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for MaildirStoreLimits {
    fn default() -> Self {
        Self {
            max_messages: 5_000,
            max_message_bytes: 50 * 1024 * 1024,
            max_total_bytes: 200 * 1024 * 1024,
        }
    }
}

impl MaildirStoreLimits {
    pub fn validate(self) -> Result<(), MaildirStoreError> {
        if !(1..=100_000).contains(&self.max_messages)
            || !(1..=1024 * 1024 * 1024).contains(&self.max_message_bytes)
            || !(1..=4 * 1024 * 1024 * 1024).contains(&self.max_total_bytes)
            || self.max_message_bytes > self.max_total_bytes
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
    bytes: Vec<u8>,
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
                    max_flags: 5,
                })
                .map_err(|_| MaildirStoreError::Unavailable)?;
            if listing.truncated {
                return Err(MaildirStoreError::Limit);
            }
            let mut cache = BTreeMap::new();
            let mut messages = Vec::with_capacity(listing.entries.len());
            let mut total = 0u64;
            for entry in listing.entries {
                if entry.bytes > self.limits.max_message_bytes {
                    return Err(MaildirStoreError::Limit);
                }
                let raw = std::fs::read(&entry.path).map_err(|_| MaildirStoreError::Unavailable)?;
                let bytes = canonicalize(&raw)?;
                total = total.saturating_add(bytes.len() as u64);
                if total > self.limits.max_total_bytes {
                    return Err(MaildirStoreError::Limit);
                }
                messages.push(StoredMessage::new(entry.unique.clone(), bytes.len() as u64));
                cache.insert(
                    entry.unique,
                    CachedMessage {
                        path: entry.path,
                        bytes,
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
        if message.bytes.len() > max_bytes {
            return Ok(None);
        }
        Ok(Some(message.bytes.clone()))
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
        let top = top_view(&message.bytes, body_lines, max_bytes);
        Ok(top)
    }

    fn commit_deletions(&mut self, _username: &str, uids: &[String]) -> Result<(), Self::Error> {
        let Some((_maildir, cache)) = &mut self.active else {
            return Err(MaildirStoreError::Unavailable);
        };
        for uid in uids {
            let Some(message) = cache.remove(uid) else {
                continue;
            };
            match std::fs::remove_file(&message.path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    cache.insert(uid.clone(), message);
                    return Err(MaildirStoreError::Unavailable);
                }
            }
        }
        Ok(())
    }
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

/// Validate a configured mail root for the listener.
pub fn root_exists(root: &Path) -> bool {
    root.is_dir()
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
    fn canonicalization_normalizes_bare_cr_and_lf() {
        assert_eq!(canonicalize(b"a\nb\r\nc").unwrap(), b"a\r\nb\r\nc\r\n");
        assert_eq!(canonicalize(b"").unwrap(), b"");
        assert_eq!(canonicalize(b"a\rb\r").unwrap(), b"a\r\nb\r\n");
    }
}
