//! Bounded IMAP4rev1 protocol foundation: command decoder/parser, session state
//! machine, and a small in-memory backend for tests.
//!
//! This module deliberately does not open a socket, speak TLS, or touch the
//! database. It accepts already-read bytes and returns complete response byte
//! strings, so a future listener can own framing, timeouts, TLS and PG-backed
//! implementations of [`Mailbox`] and [`Authenticator`].
//!
//! Included commands: CAPABILITY, NOOP, LOGOUT, LOGIN, AUTHENTICATE PLAIN,
//! LIST, LSUB, SELECT, EXAMINE, STATUS, FETCH, STORE, EXPUNGE, CLOSE, SEARCH,
//! COPY, MOVE, UID FETCH/STORE/SEARCH/EXPUNGE/COPY/MOVE, APPEND (UIDPLUS),
//! CREATE, DELETE, RENAME, SUBSCRIBE/UNSUBSCRIBE, STARTTLS, IDLE, NAMESPACE,
//! ID, ENABLE, and the ENVELOPE/BODYSTRUCTURE/RFC822 fetch items with
//! numbered body parts (`BODY[1.2.MIME]`). NOOP, CHECK and IDLE report new,
//! removed and re-flagged messages. SORT and THREAD (RFC 5256) live in
//! [`crate::imap_sort`]; LITERAL+ literals are accepted.
//!
//! IMAP4rev2 (RFC 9051) is offered next to IMAP4rev1: `ENABLE IMAP4rev2`
//! switches SEARCH to ESEARCH replies, adds the LIST reply and `[CLOSED]` to
//! SELECT, drops `RECENT` and makes mailbox names UTF-8 (as UTF8=ACCEPT,
//! RFC 6855, does; names stay modified UTF-7 in storage, see
//! [`crate::imap_utf7`]). Also: UNSELECT, ESEARCH/SEARCHRES (`RETURN (...)`,
//! `$`), BINARY (RFC 3516: FETCH BINARY and `~{n}` APPEND of binary bodies,
//! stored byte-exact; other FETCH items send such bodies base64-encoded, see
//! [`crate::imap_mime::textual`]), COMPRESS=DEFLATE (the listener wraps the
//! stream) and NOTIFY (RFC 5465, polled like IDLE). ESORT and CONTEXT=SORT
//! (RFC 5267) extend SORT; ANNOTATE-EXPERIMENT-1 (RFC 5257) per-message
//! annotations go through [`Mailbox::annotations`] ([`crate::imap_annotate`]).
//!
//! Resource policy is explicit in [`ImapLimits`]. Command lines, literals,
//! sequences, fetch item lists, LIST results, messages and response bytes are
//! all bounded before allocation where practical. Malformed input produces a
//! tagged (or untagged when no safe tag exists) BAD response and never panics.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fmt::Write as _;

/// Resource policy for one IMAP session.
///
/// The defaults follow common IMAP4rev1 practice (8 KiB command lines) and are
/// deliberately conservative for literals and responses. Limits are validated
/// by [`ImapSession::new`]; zero values and values above hard ceilings are
/// rejected rather than silently clamped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImapLimits {
    /// Maximum bytes in one command line segment (excluding the CRLF).
    pub max_command_line_bytes: usize,
    /// Maximum bytes for a whole command, including literal payloads.
    pub max_command_bytes: usize,
    /// Maximum bytes in a single literal.
    pub max_literal_bytes: usize,
    /// Maximum number of literals in one command.
    pub max_literals_per_command: usize,
    /// Maximum mailboxes returned by LIST or LSUB.
    pub max_mailboxes: usize,
    /// Maximum messages accepted in a selected mailbox snapshot.
    pub max_messages: usize,
    /// Maximum size of one raw message touched by FETCH.
    pub max_message_bytes: usize,
    /// Maximum fetch items in one FETCH command.
    pub max_fetch_items: usize,
    /// Maximum sequence-set ranges in one command.
    pub max_sequence_ranges: usize,
    /// Maximum search keys (including NOT/OR branches) in one SEARCH.
    pub max_search_terms: usize,
    /// Maximum parenthesis nesting in SEARCH.
    pub max_search_depth: usize,
    /// Maximum bytes emitted for one command, including untagged data.
    pub max_response_bytes: usize,
    /// Maximum bytes in a tag echoed in responses.
    pub max_tag_bytes: usize,
    /// Maximum bytes in a mailbox name.
    pub max_mailbox_name_bytes: usize,
    /// Maximum bytes in one flag/keyword.
    pub max_flag_bytes: usize,
    /// Maximum flags in one STORE or one header-field list.
    pub max_flags: usize,
    /// Maximum items in one STATUS command.
    pub max_status_items: usize,
    /// Maximum fields in a BODY[HEADER.FIELDS (...)] section.
    pub max_header_fields: usize,
    /// Failed authentication attempts before the session is closed.
    pub max_auth_failures: u32,
    /// Message bytes one SEARCH may read before it answers `NO [LIMIT]`.
    pub max_search_bytes: usize,
}

/// Largest literal accepted before login (credentials only).
const PRE_AUTH_LITERAL_BYTES: usize = 64 * 1024;
/// Longest command line accepted before login.
const PRE_AUTH_LINE_BYTES: usize = 8 * 1024;
/// Message bytes one COPY/MOVE may read to train the spam filter.
const LEARN_READ_BYTES: u64 = 8 * 1024 * 1024;

impl Default for ImapLimits {
    fn default() -> Self {
        Self {
            // Clients send UID sets listing every message of a folder with
            // years of deletions (a 43k-message archive had 4,681 ranges,
            // ~56 KB; a fragmented 100k folder can need ~1 MiB). Refusing them
            // left the client without headers (empty messages dated 1970).
            // Before login the line stays at PRE_AUTH_LINE_BYTES.
            max_command_line_bytes: 1_048_576,
            // A 50 MiB SMTP message plus the headers delivery adds must fit an
            // APPEND (Sent copies) and a full BODY[] FETCH.
            max_command_bytes: 55_574_528,
            max_literal_bytes: 54_525_952,
            max_literals_per_command: 8,
            max_mailboxes: 4_096,
            max_messages: 1_000_000,
            max_message_bytes: 67_108_864, // APPEND of 50 MiB sent copies
            max_fetch_items: 32,
            max_sequence_ranges: 100_000,
            max_search_terms: 128,
            max_search_depth: 8,
            max_response_bytes: 100_663_296,
            max_tag_bytes: 64,
            max_mailbox_name_bytes: 1_024,
            max_flag_bytes: 128,
            max_flags: 64,
            max_status_items: 16,
            max_header_fields: 64,
            max_auth_failures: 10,
            max_search_bytes: 1_073_741_824,
        }
    }
}

impl ImapLimits {
    /// Reject limits that would permit overflow or nonsensical policy.
    pub fn validate(&self) -> Result<(), ImapError> {
        if !in_range(self.max_command_line_bytes, 64, 1_048_576)
            || !in_range(self.max_command_bytes, 64, 67_108_864)
            || !in_range(self.max_literal_bytes, 0, 67_108_864)
            || !in_range(self.max_literals_per_command, 1, 256)
            || !in_range(self.max_mailboxes, 1, 1_000_000)
            || !in_range(self.max_messages, 1, 10_000_000)
            || !in_range(self.max_message_bytes, 1, 1_073_741_824)
            || !in_range(self.max_fetch_items, 1, 1_024)
            || !in_range(self.max_sequence_ranges, 1, 100_000)
            || !in_range(self.max_search_terms, 1, 4_096)
            || !in_range(self.max_search_depth, 1, 64)
            || !in_range(self.max_response_bytes, 64, 100_663_296)
            || !in_range(self.max_tag_bytes, 1, 1_024)
            || !in_range(self.max_mailbox_name_bytes, 1, 65_536)
            || !in_range(self.max_flag_bytes, 1, 4_096)
            || !in_range(self.max_flags, 1, 1_024)
            || !in_range(self.max_status_items, 1, 64)
            || !in_range(self.max_header_fields, 1, 256)
            || !(1..=10_000).contains(&self.max_auth_failures)
            || self.max_search_bytes == 0
            || self.max_command_bytes < self.max_command_line_bytes
            || self.max_literal_bytes > self.max_command_bytes
        {
            return Err(ImapError::InvalidLimits);
        }
        Ok(())
    }
}

/// Longest SEARCH text operand (HEADER/FROM/.../BODY/TEXT).
const MAX_SEARCH_STRING_BYTES: usize = 1024;

/// Extensions offered after sign-in.
const AUTHENTICATED_CAPABILITIES: &str = "MOVE IDLE UIDPLUS NAMESPACE ID ENABLE SPECIAL-USE \
     CHILDREN SORT THREAD=ORDEREDSUBJECT THREAD=REFERENCES LITERAL+ STATUS=SIZE \
     LIST-EXTENDED LIST-STATUS UNSELECT ESEARCH SEARCHRES CONTEXT=SEARCH ESORT CONTEXT=SORT BINARY \
     UTF8=ACCEPT NOTIFY";

/// Most SEARCH RETURN (UPDATE) results kept current at once (RFC 5267
/// 4.3.1; more get `NO [NOUPDATE]`).
const MAX_SEARCH_CONTEXTS: usize = 8;

/// Largest SORT RETURN (UPDATE) result kept in order (its sort values stay
/// in memory); a larger one gets `NO [NOUPDATE]`.
const MAX_SORT_CONTEXT_ITEMS: usize = 50_000;

/// Most mailboxes one NOTIFY SET may watch (`NO [NOTIFICATIONOVERFLOW]`).
const MAX_NOTIFY_MAILBOXES: usize = 1000;

/// Events NOTIFY supports, for `[BADEVENT]` (metadata ones with METADATA).
const NOTIFY_EVENTS: &str = "MessageNew MessageExpunge FlagChange MailboxName SubscriptionChange";

fn in_range(value: usize, min: usize, max: usize) -> bool {
    (min..=max).contains(&value)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImapError {
    InvalidLimits,
}

impl fmt::Display for ImapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("IMAP limits are invalid"),
        }
    }
}

impl std::error::Error for ImapError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    NotAuthenticated,
    Authenticated,
    Selected,
    Logout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreMode {
    Replace,
    Add,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlagUpdate {
    pub mode: StoreMode,
    pub flags: Vec<String>,
}

/// One message as exposed by a backend.
///
/// `raw` holds the RFC 5322 bytes once loaded. A snapshot may leave it empty
/// (with `size` and `source` set) so a folder is listed without reading every
/// file; [`Mailbox::load_body`] fills it when a command needs the content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub uid: u32,
    pub flags: Vec<String>,
    /// IMAP `INTERNALDATE` value, e.g. `"07-Feb-2024 12:00:00 +0000"`.
    pub internal_date: String,
    pub raw: Vec<u8>,
    /// Size in bytes (`RFC822.SIZE`), known without loading `raw`.
    pub size: u64,
    /// Where the backend reads `raw` from, if not loaded yet.
    pub source: Option<std::path::PathBuf>,
    /// RFC 7162 mod-sequence (0 when the backend keeps none).
    pub modseq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxSnapshot {
    pub uid_validity: u32,
    pub uid_next: u32,
    pub messages: Vec<Message>,
    /// HIGHESTMODSEQ (0: no mod-sequences, NOMODSEQ).
    pub highest_modseq: u64,
    /// Mod-sequence of the last expunge (0: unknown, assume any).
    pub last_expunge_modseq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxEntry {
    pub name: String,
    pub attributes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailboxError {
    /// The mailbox to create (or rename to) already exists.
    Exists,
    NotFound,
    ReadOnly,
    Limit,
    /// The user's or domain's storage quota would be exceeded (RFC 9208).
    OverQuota,
    Unavailable,
    /// The name cannot be stored (e.g. a `/` in a Maildir++ folder name).
    InvalidName,
}

impl fmt::Display for MailboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("mailbox not found"),
            Self::Exists => f.write_str("mailbox already exists"),
            Self::ReadOnly => f.write_str("mailbox is read-only"),
            Self::Limit => f.write_str("mailbox limit exceeded"),
            Self::OverQuota => f.write_str("quota exceeded"),
            Self::Unavailable => f.write_str("mailbox is unavailable"),
            Self::InvalidName => f.write_str("invalid mailbox name"),
        }
    }
}

impl std::error::Error for MailboxError {}

/// Verified IMAP login passed to a backend that needs per-user storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedUser {
    pub username: String,
    pub domain: Option<String>,
}

/// Storage extensions a backend really implements. The session advertises
/// only these, so a client never relies on state the backend does not keep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BackendExtensions {
    /// [`Mailbox::quota_roots`] reports the enforced quotas (RFC 9208).
    pub quota: bool,
    /// Snapshots carry durable mod-sequences that change with every flag
    /// change and expunge by any writer (RFC 7162 CONDSTORE/QRESYNC).
    pub condstore: bool,
    /// [`Mailbox::metadata`] stores annotations durably (RFC 5464).
    pub metadata: bool,
    /// [`Mailbox::read_only`] tells shared (read-only) mailboxes apart, so
    /// the ACL read side (RFC 4314) reports true rights.
    pub acl: bool,
    /// [`Mailbox::annotations`] stores per-message annotations durably
    /// (RFC 5257 ANNOTATE-EXPERIMENT-1).
    pub annotate: bool,
}

/// One RFC 9208 quota root with its STORAGE usage and limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaRoot {
    pub name: String,
    pub used_bytes: u64,
    pub limit_bytes: u64,
}

/// Storage boundary for the session. Implementations are synchronous; a future
/// listener can run them on `spawn_blocking` or replace this with an async
/// facade without changing the wire parser.
pub trait Mailbox {
    /// Bind a per-user backend after a successful login. The default keeps the
    /// pre-authentication backend (deterministic test doubles).
    fn activate(&mut self, _user: &AuthenticatedUser) -> Result<(), MailboxError> {
        Ok(())
    }

    /// Bind a per-login `identity_userdb.home` override before [`activate`].
    fn set_home_override(
        &mut self,
        _user: &AuthenticatedUser,
        _home: Option<&std::path::Path>,
    ) -> Result<(), MailboxError> {
        Ok(())
    }

    fn entries(&self) -> Result<Vec<MailboxEntry>, MailboxError>;
    fn subscriptions(&self) -> Result<Vec<String>, MailboxError>;
    fn snapshot(&self, mailbox: &str) -> Result<Option<MailboxSnapshot>, MailboxError>;
    /// UIDVALIDITY alone, or `None` if the mailbox does not exist.
    fn uid_validity(&self, mailbox: &str) -> Result<Option<u32>, MailboxError> {
        Ok(self
            .snapshot(mailbox)?
            .map(|snapshot| snapshot.uid_validity))
    }
    /// `(messages, unseen)`, or `None` if the mailbox does not exist.
    fn counts(&self, mailbox: &str) -> Result<Option<(usize, usize)>, MailboxError> {
        Ok(self.snapshot(mailbox)?.map(|snapshot| {
            let unseen = snapshot
                .messages
                .iter()
                .filter(|message| !has_flag(&message.flags, "\\Seen"))
                .count();
            (snapshot.messages.len(), unseen)
        }))
    }
    /// Fill `message.raw` when the snapshot left it unloaded.
    fn load_body(&self, _mailbox: &str, _message: &mut Message) -> Result<(), MailboxError> {
        Ok(())
    }
    /// Fill `message.raw` with at least the header block (SEARCH on header
    /// keys); `message.size` stays the full size.
    fn load_header(&self, mailbox: &str, message: &mut Message) -> Result<(), MailboxError> {
        self.load_body(mailbox, message)
    }
    /// Return the resulting flags, or `None` if the message no longer exists.
    fn store_flags(
        &mut self,
        mailbox: &str,
        uid: u32,
        update: &FlagUpdate,
    ) -> Result<Option<Vec<String>>, MailboxError>;
    /// [`Self::store_flags`] for a message of the current snapshot; a backend
    /// may use `message.source` instead of looking the UID up again.
    fn store_flags_at(
        &mut self,
        mailbox: &str,
        message: &Message,
        update: &FlagUpdate,
    ) -> Result<Option<Vec<String>>, MailboxError> {
        self.store_flags(mailbox, message.uid, update)
    }
    /// A cheap value that changes whenever `mailbox` may have changed, or
    /// `None` when unknown; IDLE skips the rescan while it stays equal.
    fn change_token(&self, _mailbox: &str) -> Option<Vec<std::time::SystemTime>> {
        None
    }
    /// Those of `uids` (missing from a snapshot of UIDVALIDITY `validity`)
    /// that are really expunged. A backend whose listing can miss a file
    /// being renamed leaves out the UIDs it still holds; default: all.
    fn expunged(
        &self,
        _mailbox: &str,
        _validity: u32,
        uids: &[u32],
    ) -> Result<Vec<u32>, MailboxError> {
        Ok(uids.to_vec())
    }
    /// Remove `uids` and return only the UIDs actually removed.
    fn expunge(&mut self, mailbox: &str, uids: &[u32]) -> Result<Vec<u32>, MailboxError>;
    /// Copy (or with `remove`, move) `uids` from `from` into the existing
    /// mailbox `to`. Returns the source UIDs actually handled; `NotFound`
    /// means `to` does not exist.
    fn copy(
        &mut self,
        _from: &str,
        _uids: &[u32],
        _to: &str,
        _remove: bool,
    ) -> Result<Vec<u32>, MailboxError> {
        Err(MailboxError::Unavailable)
    }
    /// [`Self::copy`] that also returns the `(source UID, target UID)` pairs
    /// for COPYUID (RFC 4315); empty when the backend cannot tell them.
    #[allow(clippy::type_complexity)]
    fn copy_mapped(
        &mut self,
        from: &str,
        uids: &[u32],
        to: &str,
        remove: bool,
    ) -> Result<(Vec<u32>, Vec<(u32, u32)>), MailboxError> {
        Ok((self.copy(from, uids, to, remove)?, Vec::new()))
    }
    /// Store `message` in the existing `mailbox` with `flags` (APPEND) and
    /// return its UID; `NotFound` means the mailbox does not exist.
    fn append(
        &mut self,
        _mailbox: &str,
        _message: &[u8],
        _flags: &[String],
    ) -> Result<u32, MailboxError> {
        Err(MailboxError::Unavailable)
    }
    /// Set the INTERNALDATE of a stored message (APPEND date-time, migration).
    fn set_internal_date(
        &mut self,
        _mailbox: &str,
        _uid: u32,
        _date: std::time::SystemTime,
    ) -> Result<(), MailboxError> {
        Ok(())
    }
    /// Create an empty mailbox.
    fn create_mailbox(&mut self, _name: &str) -> Result<(), MailboxError> {
        Err(MailboxError::Unavailable)
    }
    /// Delete a mailbox and its messages (never INBOX).
    fn delete_mailbox(&mut self, _name: &str) -> Result<(), MailboxError> {
        Err(MailboxError::Unavailable)
    }
    /// Rename a mailbox (never INBOX).
    fn rename_mailbox(&mut self, _from: &str, _to: &str) -> Result<(), MailboxError> {
        Err(MailboxError::Unavailable)
    }
    /// Add or remove a subscription.
    fn set_subscribed(&mut self, _name: &str, _subscribed: bool) -> Result<(), MailboxError> {
        Err(MailboxError::Unavailable)
    }
    /// Hierarchy delimiter used by LIST/LSUB responses and `%` matching.
    fn delimiter(&self) -> char {
        '/'
    }
    /// The storage extensions this backend implements.
    fn extensions(&self) -> BackendExtensions {
        BackendExtensions::default()
    }
    /// The quota roots governing every mailbox of the signed-in user.
    fn quota_roots(&self) -> Result<Vec<QuotaRoot>, MailboxError> {
        Ok(Vec::new())
    }
    /// Mailboxes an administrator shared with the user (read-only access).
    fn set_shared(&mut self, _addresses: Vec<String>) {}
    /// Whether `mailbox` may only be read (a shared mailbox): SELECT then
    /// opens it read-only and every write fails with `ReadOnly`.
    fn read_only(&self, _mailbox: &str) -> bool {
        false
    }
    /// Prefix (without delimiter) of the shared mailboxes, if any.
    fn shared_namespace(&self) -> Option<&str> {
        None
    }
    /// RFC 5464 annotations of `mailbox` (`None`: server annotations),
    /// entry names lowercased.
    fn metadata(&self, _mailbox: Option<&str>) -> Result<BTreeMap<String, Vec<u8>>, MailboxError> {
        Err(MailboxError::Unavailable)
    }
    /// Set (`Some`) or remove (`None`) annotations; `Limit` when the
    /// mailbox would hold too many.
    fn set_metadata(
        &mut self,
        _mailbox: Option<&str>,
        _changes: &[(String, Option<Vec<u8>>)],
    ) -> Result<(), MailboxError> {
        Err(MailboxError::Unavailable)
    }
    /// One message of the current snapshot by UID (body not loaded), or
    /// `None`; a backend may skip building the whole snapshot.
    fn message_by_uid(&self, mailbox: &str, uid: u32) -> Result<Option<Message>, MailboxError> {
        Ok(self
            .snapshot(mailbox)?
            .and_then(|s| s.messages.into_iter().find(|m| m.uid == uid)))
    }
    /// RFC 5257 annotations of `uids` (`None`: every message) in `mailbox`
    /// the signed-in user can read.
    fn annotations(
        &self,
        _mailbox: &str,
        _uids: Option<&[u32]>,
    ) -> Result<Vec<crate::imap_annotate::Annotation>, MailboxError> {
        Err(MailboxError::Unavailable)
    }
    /// Apply `writes` to every message of `uids`, all or nothing; `Limit`
    /// when a message would hold too many values (ANNOTATE TOOMANY).
    fn set_annotations(
        &mut self,
        _mailbox: &str,
        _uids: &[u32],
        _writes: &[crate::imap_annotate::AnnotationWrite],
    ) -> Result<(), MailboxError> {
        Err(MailboxError::Unavailable)
    }
    /// Cheap change watermark `(max_changed, count)` to skip full scans when
    /// no annotation changed.
    fn annotation_watermark(&self) -> Result<(i64, i64), MailboxError> {
        Err(MailboxError::Unavailable)
    }
    /// Change counters of every annotation the user can read, to tell
    /// changes by other sessions (NOTIFY AnnotationChange).
    fn annotation_versions(&self) -> Result<crate::imap_annotate::Versions, MailboxError> {
        Err(MailboxError::Unavailable)
    }
    /// File modification stamp for `rmail-metadata` / `rmail-metadata-server`.
    fn metadata_stamp(&self, _mailbox: Option<&str>) -> Option<std::time::SystemTime> {
        None
    }
}

#[derive(Debug, Clone)]
struct InMemoryStoredMailbox {
    uid_validity: u32,
    uid_next: u32,
    messages: Vec<Message>,
    highest_modseq: u64,
    last_expunge_modseq: u64,
}

impl InMemoryStoredMailbox {
    fn next_modseq(&mut self) -> u64 {
        self.highest_modseq += 1;
        self.highest_modseq
    }
}

/// The one user of [`InMemoryMailbox`] (owner of its `.priv` annotations).
const IN_MEMORY_USER: &str = "user";

/// Small deterministic backend used by tests and examples.
#[derive(Debug, Clone)]
pub struct InMemoryMailbox {
    mailboxes: BTreeMap<String, InMemoryStoredMailbox>,
    subscriptions: BTreeSet<String>,
    next_uid_validity: u32,
    delimiter: char,
    annotations: crate::imap_annotate::AnnotationStore,
}

impl Default for InMemoryMailbox {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryMailbox {
    pub fn new() -> Self {
        Self {
            mailboxes: BTreeMap::new(),
            subscriptions: BTreeSet::new(),
            next_uid_validity: 1,
            delimiter: '/',
            annotations: crate::imap_annotate::AnnotationStore::memory(),
        }
    }

    fn validity(&self, mailbox: &str) -> Result<(String, u32), MailboxError> {
        let name = self.stored_name(mailbox).ok_or(MailboxError::NotFound)?;
        let validity = self.mailboxes[&name].uid_validity;
        Ok((name, validity))
    }

    /// Resolve `INBOX` case-insensitively, as required by IMAP4rev1. Other
    /// mailbox names remain case-sensitive.
    fn stored_name(&self, name: &str) -> Option<String> {
        if self.mailboxes.contains_key(name) {
            return Some(name.to_owned());
        }
        if name.eq_ignore_ascii_case("INBOX") && self.mailboxes.contains_key("INBOX") {
            return Some("INBOX".to_owned());
        }
        None
    }

    /// Add a selectable mailbox. Returns false for an empty or duplicate name.
    pub fn add_mailbox(&mut self, name: impl Into<String>) -> bool {
        let name = name.into();
        let name = if name.eq_ignore_ascii_case("INBOX") {
            "INBOX".to_owned()
        } else {
            name
        };
        if name.is_empty() || self.stored_name(&name).is_some() {
            return false;
        }
        let uid_validity = self.next_uid_validity;
        self.next_uid_validity = self.next_uid_validity.saturating_add(1).max(1);
        self.mailboxes.insert(
            name,
            InMemoryStoredMailbox {
                uid_validity,
                uid_next: 1,
                messages: Vec::new(),
                highest_modseq: 1,
                last_expunge_modseq: 0,
            },
        );
        true
    }

    /// Subscribe an existing mailbox. Returns false if it does not exist.
    pub fn subscribe(&mut self, name: &str) -> bool {
        let Some(name) = self.stored_name(name) else {
            return false;
        };
        self.subscriptions.insert(name)
    }

    /// Append a message with the mailbox's next UID. Returns the assigned UID.
    pub fn add_message(
        &mut self,
        mailbox: &str,
        flags: &[&str],
        internal_date: impl Into<String>,
        raw: impl Into<Vec<u8>>,
    ) -> Option<u32> {
        let mailbox = self.stored_name(mailbox)?;
        let stored = self.mailboxes.get_mut(&mailbox)?;
        let uid = stored.uid_next;
        stored.uid_next = stored.uid_next.checked_add(1)?;
        let raw = raw.into();
        let modseq = stored.next_modseq();
        stored.messages.push(Message {
            uid,
            flags: flags.iter().map(|flag| (*flag).to_owned()).collect(),
            internal_date: internal_date.into(),
            size: raw.len() as u64,
            raw,
            source: None,
            modseq,
        });
        Some(uid)
    }

    pub fn message_count(&self, mailbox: &str) -> Option<usize> {
        let mailbox = self.stored_name(mailbox)?;
        self.mailboxes
            .get(&mailbox)
            .map(|stored| stored.messages.len())
    }
}

impl Mailbox for InMemoryMailbox {
    fn entries(&self) -> Result<Vec<MailboxEntry>, MailboxError> {
        Ok(self
            .mailboxes
            .keys()
            .map(|name| MailboxEntry {
                name: name.clone(),
                attributes: Vec::new(),
            })
            .collect())
    }

    fn subscriptions(&self) -> Result<Vec<String>, MailboxError> {
        Ok(self.subscriptions.iter().cloned().collect())
    }

    fn snapshot(&self, mailbox: &str) -> Result<Option<MailboxSnapshot>, MailboxError> {
        let Some(mailbox) = self.stored_name(mailbox) else {
            return Ok(None);
        };
        Ok(self.mailboxes.get(&mailbox).map(|stored| MailboxSnapshot {
            uid_validity: stored.uid_validity,
            uid_next: stored.uid_next,
            messages: stored.messages.clone(),
            highest_modseq: stored.highest_modseq,
            last_expunge_modseq: stored.last_expunge_modseq,
        }))
    }

    fn extensions(&self) -> BackendExtensions {
        BackendExtensions {
            condstore: true,
            annotate: true,
            ..BackendExtensions::default()
        }
    }

    fn annotations(
        &self,
        mailbox: &str,
        uids: Option<&[u32]>,
    ) -> Result<Vec<crate::imap_annotate::Annotation>, MailboxError> {
        let (name, validity) = self.validity(mailbox)?;
        self.annotations
            .get("", IN_MEMORY_USER, &name, validity, uids)
    }

    fn set_annotations(
        &mut self,
        mailbox: &str,
        uids: &[u32],
        writes: &[crate::imap_annotate::AnnotationWrite],
    ) -> Result<(), MailboxError> {
        let (name, validity) = self.validity(mailbox)?;
        self.annotations
            .set("", IN_MEMORY_USER, &name, validity, uids, writes)?;
        // RFC 5257 4.5 / RFC 7162: an annotation change is a message change.
        if let Some(stored) = self.mailboxes.get_mut(&name) {
            let modseq = stored.next_modseq();
            for message in &mut stored.messages {
                if uids.contains(&message.uid) {
                    message.modseq = modseq;
                }
            }
        }
        Ok(())
    }

    fn annotation_watermark(&self) -> Result<(i64, i64), MailboxError> {
        self.annotations.watermark("", IN_MEMORY_USER)
    }

    fn annotation_versions(&self) -> Result<crate::imap_annotate::Versions, MailboxError> {
        self.annotations.versions("", IN_MEMORY_USER)
    }

    fn store_flags(
        &mut self,
        mailbox: &str,
        uid: u32,
        update: &FlagUpdate,
    ) -> Result<Option<Vec<String>>, MailboxError> {
        let Some(mailbox) = self.stored_name(mailbox) else {
            return Err(MailboxError::NotFound);
        };
        let Some(stored) = self.mailboxes.get_mut(&mailbox) else {
            return Err(MailboxError::NotFound);
        };
        let Some(index) = stored
            .messages
            .iter()
            .position(|message| message.uid == uid)
        else {
            return Ok(None);
        };
        let modseq = stored.highest_modseq + 1;
        let message = &mut stored.messages[index];
        let before = message.flags.clone();
        match update.mode {
            StoreMode::Replace => message.flags = update.flags.clone(),
            StoreMode::Add => {
                for flag in &update.flags {
                    if !message
                        .flags
                        .iter()
                        .any(|existing| existing.eq_ignore_ascii_case(flag))
                    {
                        message.flags.push(flag.clone());
                    }
                }
            }
            StoreMode::Remove => {
                message.flags.retain(|existing| {
                    !update
                        .flags
                        .iter()
                        .any(|flag| flag.eq_ignore_ascii_case(existing))
                });
            }
        }
        let flags = message.flags.clone();
        if flags != before {
            message.modseq = modseq;
            stored.highest_modseq = modseq;
        }
        Ok(Some(flags))
    }

    fn expunge(&mut self, mailbox: &str, uids: &[u32]) -> Result<Vec<u32>, MailboxError> {
        let Some(mailbox) = self.stored_name(mailbox) else {
            return Err(MailboxError::NotFound);
        };
        let Some(stored) = self.mailboxes.get_mut(&mailbox) else {
            return Err(MailboxError::NotFound);
        };
        let wanted: HashSet<u32> = uids.iter().copied().collect();
        let mut removed = Vec::new();
        stored.messages.retain(|message| {
            if wanted.contains(&message.uid) {
                removed.push(message.uid);
                false
            } else {
                true
            }
        });
        if !removed.is_empty() {
            stored.last_expunge_modseq = stored.next_modseq();
            let validity = stored.uid_validity;
            self.annotations.expunge("", &mailbox, validity, &removed)?;
        }
        Ok(removed)
    }

    fn create_mailbox(&mut self, name: &str) -> Result<(), MailboxError> {
        if self.add_mailbox(name) {
            Ok(())
        } else {
            Err(MailboxError::Exists)
        }
    }

    fn delete_mailbox(&mut self, name: &str) -> Result<(), MailboxError> {
        let stored = self.stored_name(name).ok_or(MailboxError::NotFound)?;
        if stored == "INBOX" {
            return Err(MailboxError::ReadOnly);
        }
        self.mailboxes.remove(&stored);
        self.subscriptions.remove(&stored);
        self.annotations.delete_mailbox("", &stored)
    }

    fn rename_mailbox(&mut self, from: &str, to: &str) -> Result<(), MailboxError> {
        let stored = self.stored_name(from).ok_or(MailboxError::NotFound)?;
        if stored == "INBOX" || to.eq_ignore_ascii_case("INBOX") {
            return Err(MailboxError::ReadOnly);
        }
        if self.stored_name(to).is_some() {
            return Err(MailboxError::Exists);
        }
        let mailbox = self
            .mailboxes
            .remove(&stored)
            .ok_or(MailboxError::NotFound)?;
        self.mailboxes.insert(to.to_owned(), mailbox);
        if self.subscriptions.remove(&stored) {
            self.subscriptions.insert(to.to_owned());
        }
        // Children are not renamed here, so neither are their annotations.
        self.annotations.rename("", &stored, to, '\0')
    }

    fn set_subscribed(&mut self, name: &str, subscribed: bool) -> Result<(), MailboxError> {
        if subscribed {
            self.subscribe(name);
        } else {
            self.subscriptions.remove(name);
        }
        Ok(())
    }

    fn copy(
        &mut self,
        from: &str,
        uids: &[u32],
        to: &str,
        remove: bool,
    ) -> Result<Vec<u32>, MailboxError> {
        Ok(self.copy_mapped(from, uids, to, remove)?.0)
    }

    fn copy_mapped(
        &mut self,
        from: &str,
        uids: &[u32],
        to: &str,
        remove: bool,
    ) -> Result<(Vec<u32>, Vec<(u32, u32)>), MailboxError> {
        let from = self.stored_name(from).ok_or(MailboxError::NotFound)?;
        let to = self.stored_name(to).ok_or(MailboxError::NotFound)?;
        let picked: Vec<Message> = self.mailboxes[&from]
            .messages
            .iter()
            .filter(|message| uids.contains(&message.uid))
            .cloned()
            .collect();
        let handled: Vec<u32> = picked.iter().map(|message| message.uid).collect();
        let mut pairs = Vec::new();
        for message in picked {
            let flags: Vec<&str> = message.flags.iter().map(String::as_str).collect();
            let uid = message.uid;
            let copied = self
                .add_message(&to, &flags, message.internal_date, message.raw)
                .ok_or(MailboxError::Limit)?;
            pairs.push((uid, copied));
        }
        let source = self.mailboxes[&from].uid_validity;
        let target = self.mailboxes[&to].uid_validity;
        self.annotations.copy(
            (!remove).then_some(IN_MEMORY_USER),
            ("", &from, source),
            ("", &to, target),
            &pairs,
        )?;
        if remove {
            self.expunge(&from, &handled)?;
        }
        Ok((handled, pairs))
    }

    fn delimiter(&self) -> char {
        self.delimiter
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthIdentity {
    pub username: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    Unavailable,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("authentication backend unavailable"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Credential verification boundary. Password bytes are passed verbatim so
/// SASL PLAIN and LOGIN can support non-UTF-8 secrets.
pub trait Authenticator {
    fn authenticate(
        &self,
        username: &str,
        password: &[u8],
    ) -> Result<Option<AuthIdentity>, AuthError>;
}

/// Deterministic authenticator for tests. No hashing, no persistence.
pub struct InMemoryAuthenticator {
    users: BTreeMap<String, Vec<u8>>,
}

impl Default for InMemoryAuthenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryAuthenticator {
    pub fn new() -> Self {
        Self {
            users: BTreeMap::new(),
        }
    }

    pub fn add_user(&mut self, username: impl Into<String>, password: impl Into<Vec<u8>>) -> bool {
        let username = username.into();
        if username.is_empty() {
            return false;
        }
        self.users.insert(username, password.into()).is_none()
    }
}

impl Authenticator for InMemoryAuthenticator {
    fn authenticate(
        &self,
        username: &str,
        password: &[u8],
    ) -> Result<Option<AuthIdentity>, AuthError> {
        match self.users.get(username) {
            Some(expected) if crate::admin_auth::constant_time_eq(expected, password) => {
                Ok(Some(AuthIdentity {
                    username: username.to_owned(),
                }))
            }
            _ => Ok(None),
        }
    }
}

/// Result of decoding one complete command, before command-specific parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RawCommand {
    /// Best-effort, syntactically safe tag suitable for a BAD response.
    tag: Option<String>,
    tokens: Vec<Token>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Atom(String),
    /// Quoted string or literal bytes.
    String(Vec<u8>),
    LParen,
    RParen,
}

#[derive(Default)]
struct CommandDecoder {
    buf: Vec<u8>,
    start: usize,
    tokens: Vec<Token>,
    tag: Option<String>,
    literal: Option<LiteralState>,
    discard_literal: Option<u64>,
    skip_line: bool,
    sasl: bool,
    literal_count: usize,
    command_bytes: usize,
    /// A plain `{n}` literal of this command held a NUL (only `~{n}` may).
    nul_literal: bool,
}

struct LiteralState {
    remaining: usize,
    data: Vec<u8>,
    /// `~{n}` (literal8, RFC 3516).
    binary: bool,
}

enum DecodeEvent {
    Command(RawCommand),
    Continuation,
    Sasl(Vec<u8>),
    Bad(Option<String>, &'static str),
    /// Tagged BAD followed by BYE; the connection cannot be resynchronized.
    Fatal(Option<String>, &'static str),
}

impl CommandDecoder {
    fn push(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self.skip_line && self.discard_literal.is_none() {
            // Discard up to and including the next LF without buffering.
            if let Some(position) = bytes.iter().position(|byte| *byte == b'\n') {
                self.skip_line = false;
                let remainder = &bytes[position + 1..];
                if !remainder.is_empty() {
                    self.buf.extend_from_slice(remainder);
                }
            }
            return;
        }
        self.buf.extend_from_slice(bytes);
    }

    fn enter_sasl(&mut self) {
        self.sasl = true;
        self.reset_command();
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.start = 0;
        self.reset_command();
        self.sasl = false;
        self.skip_line = false;
        self.discard_literal = None;
    }

    fn reset_command(&mut self) {
        self.tokens.clear();
        self.tag = None;
        self.literal = None;
        self.literal_count = 0;
        self.command_bytes = 0;
        self.nul_literal = false;
    }

    fn compact(&mut self) {
        if self.start == 0 {
            return;
        }
        if self.start >= self.buf.len() {
            self.buf.clear();
            self.start = 0;
        } else if self.start > 4096 || self.start * 2 > self.buf.len() {
            self.buf.drain(..self.start);
            self.start = 0;
        }
    }

    fn available(&self) -> usize {
        self.buf.len().saturating_sub(self.start)
    }

    fn next(&mut self, limits: &ImapLimits) -> Option<DecodeEvent> {
        loop {
            if self.sasl {
                match self.take_line(limits.max_command_line_bytes) {
                    LineRead::Complete(line) => {
                        self.sasl = false;
                        self.reset_command();
                        return Some(DecodeEvent::Sasl(line));
                    }
                    LineRead::Incomplete => return None,
                    LineRead::TooLong { skip } => {
                        self.sasl = false;
                        if skip {
                            self.skip_line = true;
                            self.clear_buffered_line();
                        }
                        return Some(DecodeEvent::Bad(None, "Command line too long"));
                    }
                    LineRead::BareLf => {
                        self.sasl = false;
                        return Some(DecodeEvent::Bad(None, "Expected CRLF"));
                    }
                }
            }

            if let Some(remaining) = self.discard_literal {
                let available = self.available();
                let take = available.min(usize::try_from(remaining).unwrap_or(usize::MAX));
                self.start += take;
                let remaining = remaining - u64::try_from(take).unwrap_or(u64::MAX);
                if remaining == 0 {
                    self.discard_literal = None;
                    self.skip_line = true;
                } else {
                    self.discard_literal = Some(remaining);
                }
                self.compact();
                if self.discard_literal.is_some() {
                    return None;
                }
                continue;
            }

            if self.skip_line {
                if let Some(position) = self.buf[self.start..]
                    .iter()
                    .position(|byte| *byte == b'\n')
                {
                    let skipped = &self.buf[self.start..self.start + position];
                    let skipped = skipped.strip_suffix(b"\r").unwrap_or(skipped);
                    let chained = matches!(trailing_literal(skipped), Some(Ok(m)) if m.non_sync);
                    self.start += position + 1;
                    self.skip_line = false;
                    self.compact();
                    if chained {
                        return Some(DecodeEvent::Fatal(None, "Invalid literal"));
                    }
                    continue;
                }
                self.buf.clear();
                self.start = 0;
                return None;
            }

            if self.literal.is_some() {
                let available = self.available();
                let literal = self.literal.as_mut().expect("literal state checked above");
                let take = available.min(literal.remaining);
                literal
                    .data
                    .extend_from_slice(&self.buf[self.start..self.start + take]);
                self.start += take;
                literal.remaining -= take;
                if literal.remaining > 0 {
                    self.compact();
                    return None;
                }
                let literal = self.literal.take().expect("literal state checked above");
                self.nul_literal |= !literal.binary && literal.data.contains(&0);
                self.push_token(Token::String(literal.data));
                self.compact();
                continue;
            }

            let line = match self.take_line(limits.max_command_line_bytes) {
                LineRead::Complete(line) => line,
                LineRead::Incomplete => return None,
                LineRead::TooLong { skip } => {
                    let tag = self.tag.clone();
                    self.reset_command();
                    if skip {
                        self.skip_line = true;
                        self.clear_buffered_line();
                    }
                    return Some(DecodeEvent::Bad(tag, "Command line too long"));
                }
                LineRead::BareLf => {
                    let tag = self.tag.clone();
                    self.reset_command();
                    return Some(DecodeEvent::Bad(tag, "Expected CRLF"));
                }
            };

            if self.tag.is_none() {
                self.tag = tag_hint_from_line(&line);
            }
            let raw_marker = trailing_literal(&line);
            self.command_bytes = self.command_bytes.saturating_add(line.len() + 2);
            if self.command_bytes > limits.max_command_bytes {
                if let Some(Ok(marker)) = raw_marker
                    && marker.non_sync
                {
                    return Some(self.refuse_literal(marker, limits, "Command too large"));
                }
                let tag = self.tag.clone();
                self.reset_command();
                return Some(DecodeEvent::Bad(tag, "Command too large"));
            }

            let marker = match raw_marker {
                None => None,
                Some(Ok(marker)) => Some(marker),
                Some(Err(())) => {
                    let tag = self.tag.clone();
                    self.reset_command();
                    return Some(DecodeEvent::Bad(tag, "Invalid literal size"));
                }
            };

            let token_source = match marker {
                Some(marker) => &line[..marker.start],
                None => &line[..],
            };
            let segment_tokens = match tokenize_line(token_source) {
                Ok(tokens) => tokens,
                Err(reason) => {
                    if let Some(marker) = marker.filter(|m| m.non_sync) {
                        return Some(self.refuse_literal(marker, limits, reason));
                    }
                    let tag = self.tag.clone();
                    self.reset_command();
                    return Some(DecodeEvent::Bad(tag, reason));
                }
            };
            for token in segment_tokens {
                self.push_token(token);
            }

            let Some(marker) = marker else {
                let tag = self.tag.clone();
                let tokens = std::mem::take(&mut self.tokens);
                let nul = self.nul_literal;
                self.reset_command();
                if tokens.is_empty() {
                    return Some(DecodeEvent::Bad(tag, "Empty command"));
                }
                // RFC 9051 4.3: CHAR8 excludes NUL; binary data needs ~{n}.
                if nul {
                    return Some(DecodeEvent::Bad(tag, "NUL needs a literal8 (~{n})"));
                }
                return Some(DecodeEvent::Command(RawCommand { tag, tokens }));
            };

            self.literal_count = self.literal_count.saturating_add(1);
            if self.literal_count > limits.max_literals_per_command {
                return Some(self.refuse_literal(marker, limits, "Too many literals"));
            }
            let total = self
                .command_bytes
                .saturating_add(usize::try_from(marker.size).unwrap_or(usize::MAX));
            if total > limits.max_command_bytes
                || marker.size > u64::try_from(limits.max_literal_bytes).unwrap_or(u64::MAX)
            {
                return Some(self.refuse_literal(marker, limits, "Literal too large"));
            }
            let size = usize::try_from(marker.size).unwrap_or(usize::MAX);
            self.command_bytes = total;
            self.literal = Some(LiteralState {
                remaining: size,
                data: Vec::with_capacity(size.min(8192)),
                binary: line[marker.start] == b'~',
            });
            if !marker.non_sync {
                return Some(DecodeEvent::Continuation);
            }
        }
    }

    /// Refuse a literal before reading it. A synchronizing client sends no
    /// payload without our `+` (RFC 3501 §7.5), so nothing is discarded; a
    /// non-synchronizing payload is already in flight and is skipped if it
    /// fits the command budget, otherwise the connection is closed.
    fn refuse_literal(
        &mut self,
        marker: LiteralMarker,
        limits: &ImapLimits,
        reason: &'static str,
    ) -> DecodeEvent {
        let tag = self.tag.clone();
        self.reset_command();
        if !marker.non_sync {
            return DecodeEvent::Bad(tag, reason);
        }
        if marker.size > u64::try_from(limits.max_command_bytes).unwrap_or(u64::MAX) {
            return DecodeEvent::Fatal(tag, reason);
        }
        self.discard_literal = Some(marker.size);
        self.skip_line = true;
        DecodeEvent::Bad(tag, reason)
    }

    fn push_token(&mut self, token: Token) {
        if self.tag.is_none()
            && self.tokens.is_empty()
            && let Token::Atom(atom) = &token
            && syntactic_tag(atom)
        {
            self.tag = Some(atom.clone());
        }
        self.tokens.push(token);
    }

    fn take_line(&mut self, max_line: usize) -> LineRead {
        let available = self.available();
        // memchr: a signed-in client may trickle a 1 MiB line, and each
        // arriving chunk rescans what is buffered.
        let Some(position) = memchr::memchr(b'\n', &self.buf[self.start..]) else {
            if available > max_line {
                return LineRead::TooLong { skip: true };
            }
            return LineRead::Incomplete;
        };
        let newline_index = self.start + position;
        let has_cr = newline_index > self.start && self.buf[newline_index - 1] == b'\r';
        let line_end = if has_cr {
            newline_index - 1
        } else {
            newline_index
        };
        let line = self.buf[self.start..line_end].to_vec();
        self.start = newline_index + 1;
        self.compact();
        if !has_cr {
            return LineRead::BareLf;
        }
        if line.len() > max_line {
            return LineRead::TooLong { skip: false };
        }
        LineRead::Complete(line)
    }

    /// Undecoded client bytes remain in the buffer.
    fn has_buffered(&self) -> bool {
        self.buf.len() > self.start
    }

    fn take_buffered(&mut self) -> Vec<u8> {
        let rest = self.buf[self.start..].to_vec();
        self.buf.clear();
        self.start = 0;
        rest
    }

    fn clear_buffered_line(&mut self) {
        self.buf.clear();
        self.start = 0;
    }
}

enum LineRead {
    Complete(Vec<u8>),
    Incomplete,
    /// `skip` is true when the overlong line was not consumed (no LF yet).
    TooLong {
        skip: bool,
    },
    BareLf,
}

#[derive(Clone, Copy)]
struct LiteralMarker {
    start: usize,
    size: u64,
    non_sync: bool,
}

/// Return the trailing `{n}`/`{n+}` marker if it is outside quoted strings and
/// forms a complete trailing token.
fn trailing_literal(line: &[u8]) -> Option<Result<LiteralMarker, ()>> {
    if line.last() != Some(&b'}') {
        return None;
    }
    let mut in_quote = false;
    let mut escaped = false;
    let mut last_open = None;
    for (index, byte) in line.iter().enumerate() {
        if in_quote {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_quote = false;
            }
        } else if *byte == b'"' {
            in_quote = true;
        } else if *byte == b'{' {
            last_open = Some(index);
        }
    }
    if in_quote {
        return None;
    }
    let open = last_open?;
    // `~{n}` is a literal8 (RFC 3516 BINARY, RFC 6855 APPEND UTF8).
    let start = if open > 0 && line[open - 1] == b'~' {
        open - 1
    } else {
        open
    };
    if start > 0 && !matches!(line[start - 1], b' ' | b'(') {
        return None;
    }
    let inner = &line[open + 1..line.len() - 1];
    let (digits, non_sync) = match inner.last() {
        Some(b'+') => (&inner[..inner.len() - 1], true),
        _ => (inner, false),
    };
    if digits.is_empty() || digits.len() > 10 || !digits.iter().all(|byte| byte.is_ascii_digit()) {
        return Some(Err(()));
    }
    let mut size = 0u64;
    for digit in digits {
        size = size
            .saturating_mul(10)
            .saturating_add(u64::from(*digit - b'0'));
    }
    Some(Ok(LiteralMarker {
        start,
        size,
        non_sync,
    }))
}

fn syntactic_tag(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value.bytes().all(|byte| {
            byte.is_ascii_graphic()
                && !matches!(byte, b'+' | b'(' | b')' | b'{' | b'"' | b'\\' | b'%' | b'*')
        })
}

fn tag_hint_from_line(line: &[u8]) -> Option<String> {
    let end = line.iter().position(|byte| *byte == b' ')?;
    if end == 0 || end > 1024 {
        return None;
    }
    let tag = std::str::from_utf8(&line[..end]).ok()?;
    syntactic_tag(tag).then(|| tag.to_owned())
}

fn tokenize_line(line: &[u8]) -> Result<Vec<Token>, &'static str> {
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < line.len() {
        match line[index] {
            b' ' => index += 1,
            b'\t' | b'\r' => return Err("Invalid character in command"),
            b'(' => {
                tokens.push(Token::LParen);
                index += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                index += 1;
            }
            b'"' => {
                index += 1;
                let mut value = Vec::new();
                let mut closed = false;
                while index < line.len() {
                    match line[index] {
                        b'"' => {
                            closed = true;
                            index += 1;
                            break;
                        }
                        b'\\' => {
                            index += 1;
                            let Some(escaped) = line.get(index) else {
                                return Err("Unterminated quoted string");
                            };
                            match escaped {
                                b'\\' | b'"' => value.push(*escaped),
                                _ => return Err("Invalid quoted string escape"),
                            }
                            index += 1;
                        }
                        byte if byte < 0x20 || byte == 0x7f => {
                            return Err("Invalid character in quoted string");
                        }
                        byte => {
                            value.push(byte);
                            index += 1;
                        }
                    }
                }
                if !closed {
                    return Err("Unterminated quoted string");
                }
                tokens.push(Token::String(value));
            }
            b'{' => return Err("Invalid literal"),
            _ => {
                let mut atom = Vec::new();
                let mut in_bracket = false;
                while index < line.len() {
                    let byte = line[index];
                    if in_bracket {
                        if byte == b']' {
                            in_bracket = false;
                            atom.push(byte);
                            index += 1;
                        } else if byte < 0x20 || byte == 0x7f {
                            return Err("Invalid character in section");
                        } else {
                            atom.push(byte);
                            index += 1;
                        }
                    } else {
                        match byte {
                            b' ' | b'(' | b')' => break,
                            b'"' => return Err("Unexpected quote in atom"),
                            b'{' => return Err("Invalid literal"),
                            b'[' => {
                                in_bracket = true;
                                atom.push(byte);
                                index += 1;
                            }
                            0x20..=0x7e => {
                                atom.push(byte);
                                index += 1;
                            }
                            _ => return Err("Invalid atom character"),
                        }
                    }
                }
                if in_bracket {
                    return Err("Unterminated section");
                }
                let atom = std::str::from_utf8(&atom).map_err(|_| "Non-ASCII atom")?;
                tokens.push(Token::Atom(atom.to_owned()));
            }
        }
    }
    Ok(tokens)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Partial {
    start: usize,
    count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Section {
    Full,
    Header,
    Text,
    HeaderFields {
        fields: Vec<String>,
        invert: bool,
    },
    /// The MIME header of a numbered part (`BODY[2.MIME]`).
    Mime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FetchItem {
    Flags,
    Uid,
    Modseq,
    Rfc822Size,
    InternalDate,
    Envelope,
    /// `BODYSTRUCTURE` (extensible) or `BODY` (not).
    BodyStructure {
        extensible: bool,
    },
    /// `RFC822` (whole), `RFC822.HEADER` or `RFC822.TEXT`.
    Rfc822(Section),
    Body {
        peek: bool,
        /// Part path (`[2, 1]` for `BODY[2.1]`); empty for the message.
        part: Vec<u32>,
        section: Section,
        partial: Option<Partial>,
    },
    /// `BINARY[part]<partial>` / `BINARY.PEEK[...]` (decoded content) or
    /// `BINARY.SIZE[part]` (RFC 3516, RFC 9051).
    Binary {
        peek: bool,
        size: bool,
        part: Vec<u32>,
        partial: Option<Partial>,
    },
    /// `ANNOTATION (entries attribs)` (RFC 5257 4.3); `attribs` with their
    /// `.priv`/`.shared` suffix.
    Annotation {
        entries: Vec<String>,
        attribs: Vec<&'static str>,
    },
}

impl FetchItem {
    /// Whether the message content must be loaded.
    fn needs_body(&self) -> bool {
        matches!(
            self,
            FetchItem::Body { .. }
                | FetchItem::Binary { .. }
                | FetchItem::Rfc822(_)
                | FetchItem::Envelope
                | FetchItem::BodyStructure { .. }
        )
    }

    /// Whether the header block alone answers it (no full message read).
    fn header_only(&self) -> bool {
        match self {
            FetchItem::Envelope | FetchItem::Rfc822(Section::Header) => true,
            FetchItem::Body { part, section, .. } => {
                part.is_empty() && matches!(section, Section::Header | Section::HeaderFields { .. })
            }
            _ => false,
        }
    }

    /// Whether fetching it marks the message \Seen.
    fn sets_seen(&self) -> bool {
        matches!(
            self,
            FetchItem::Body { peek: false, .. }
                | FetchItem::Binary {
                    peek: false,
                    size: false,
                    ..
                }
                | FetchItem::Rfc822(Section::Full | Section::Text)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StatusItem {
    Messages,
    Recent,
    UidNext,
    UidValidity,
    Unseen,
    /// Total octets (RFC 8438).
    Size,
    /// Messages marked \Deleted, and their size in KiB (RFC 9208 4.1.4).
    Deleted,
    DeletedStorage,
    /// RFC 7162 (0 for a mailbox without mod-sequences).
    HighestModseq,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SearchKey {
    All,
    Flag {
        flag: String,
        present: bool,
    },
    Sequence(SequenceSet),
    Uid(SequenceSet),
    Header {
        field: String,
        needle: Vec<u8>,
    },
    /// BODY: the body section; TEXT: header and body.
    Body {
        needle: Vec<u8>,
        whole: bool,
    },
    /// BEFORE/ON/SINCE on INTERNALDATE (`sent: false`) or SENTBEFORE/SENTON/
    /// SENTSINCE on the Date header (`sent: true`), by day (RFC 3501 6.4.4).
    Date {
        sent: bool,
        order: std::cmp::Ordering,
        day: i64,
        inclusive: bool,
    },
    /// LARGER (`larger: true`) or SMALLER than this many bytes.
    Size {
        larger: bool,
        bytes: u64,
    },
    /// Never matches (RECENT/NEW: rmail keeps no \Recent state).
    Nothing,
    /// MODSEQ: mod-sequence at least this (RFC 7162 3.1.5).
    Modseq(u64),
    /// ANNOTATION (RFC 5257 4.8): a value of an entry matching `entry`
    /// (`shared` `None`: either) contains `needle`. Replaced by the UIDs it
    /// matches before a search runs ([`ImapSession::resolve_annotation_keys`]).
    Annotation {
        entry: String,
        shared: Option<bool>,
        needle: Vec<u8>,
    },
    Not(Box<SearchKey>),
    Or(Box<SearchKey>, Box<SearchKey>),
    And(Vec<SearchKey>),
}

#[derive(Debug, Clone)]
struct SequenceSet {
    ranges: Vec<SequenceRange>,
    /// The ranges resolved for one `*` value, sorted and merged, so a check
    /// is a binary search: commands may carry 100,000 ranges and be matched
    /// against every message of a large folder.
    resolved: std::cell::RefCell<Option<ResolvedRanges>>,
    /// `$` (RFC 5182 SEARCHRES): replaced by the saved search result before
    /// the command runs; until then `ranges` is empty.
    saved: bool,
}

/// The `*` value the ranges were resolved for, and the merged intervals.
type ResolvedRanges = (u32, Vec<(u32, u32)>);

impl PartialEq for SequenceSet {
    fn eq(&self, other: &Self) -> bool {
        self.ranges == other.ranges
    }
}

impl Eq for SequenceSet {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SequenceRange {
    from: SequenceValue,
    to: SequenceValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SequenceValue {
    Number(u32),
    Star,
}

impl SequenceSet {
    /// The `$` marker, resolved later by the session.
    fn saved() -> Self {
        Self {
            ranges: Vec::new(),
            resolved: std::cell::RefCell::new(None),
            saved: true,
        }
    }

    /// Ascending `numbers` as ranges; empty matches nothing.
    fn from_sorted(numbers: &[u32]) -> Self {
        let mut ranges: Vec<SequenceRange> = Vec::new();
        for &number in numbers {
            match ranges.last_mut() {
                Some(SequenceRange {
                    to: SequenceValue::Number(last),
                    ..
                }) if last.checked_add(1) == Some(number) => *last = number,
                _ => ranges.push(SequenceRange {
                    from: SequenceValue::Number(number),
                    to: SequenceValue::Number(number),
                }),
            }
        }
        Self {
            ranges,
            resolved: std::cell::RefCell::new(None),
            saved: false,
        }
    }

    fn includes(&self, value: u32, star: u32) -> bool {
        let mut cache = self.resolved.borrow_mut();
        if cache.as_ref().is_none_or(|(cached, _)| *cached != star) {
            let mut intervals: Vec<(u32, u32)> = self
                .ranges
                .iter()
                .map(|range| {
                    let (from, to) = (range.from.resolve(star), range.to.resolve(star));
                    if from <= to { (from, to) } else { (to, from) }
                })
                .collect();
            intervals.sort_unstable();
            let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
            for (low, high) in intervals {
                match merged.last_mut() {
                    Some(last) if low <= last.1.saturating_add(1) => last.1 = last.1.max(high),
                    _ => merged.push((low, high)),
                }
            }
            *cache = Some((star, merged));
        }
        let merged = &cache.as_ref().expect("filled above").1;
        let at = merged.partition_point(|&(low, _)| low <= value);
        at > 0 && value <= merged[at - 1].1
    }
}

impl SequenceValue {
    fn resolve(self, star: u32) -> u32 {
        match self {
            Self::Number(value) => value,
            Self::Star => star,
        }
    }
}

struct Secret(Vec<u8>);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Debug)]
enum Command {
    Capability,
    StartTls,
    Noop,
    Append {
        mailbox: String,
        flags: Vec<String>,
        date: Option<std::time::SystemTime>,
        /// `ANNOTATION (...)` (RFC 5257 4.7).
        annotations: Vec<crate::imap_annotate::AnnotationWrite>,
        message: Vec<u8>,
        /// `UTF8 (~{n})` data (RFC 6855 4).
        utf8: bool,
    },
    Idle,
    Unselect,
    /// CANCELUPDATE of these SEARCH RETURN (UPDATE) tags (RFC 5267 4.3.5).
    CancelUpdate(Vec<String>),
    /// COMPRESS mechanism (RFC 4978).
    Compress(String),
    /// NOTIFY SET (`Some`) or NOTIFY NONE (RFC 5465).
    Notify(Option<NotifySet>),
    Namespace,
    Id,
    Enable(Vec<String>),
    Logout,
    Login {
        username: String,
        password: Secret,
    },
    Authenticate {
        mechanism: String,
        initial_response: Option<Vec<u8>>,
    },
    List {
        reference: String,
        patterns: Vec<String>,
        subscribed: bool,
        options: ListOptions,
    },
    Select {
        mailbox: String,
        read_only: bool,
        /// `(CONDSTORE)` parameter (RFC 7162).
        condstore: bool,
        qresync: Option<Qresync>,
        /// `(ANNOTATE)`: report annotation changes unsolicited (RFC 5257 4.4).
        annotate: bool,
    },
    Status {
        mailbox: String,
        items: Vec<StatusItem>,
    },
    Fetch {
        uid: bool,
        set: SequenceSet,
        items: Vec<FetchItem>,
        /// `(CHANGEDSINCE n [VANISHED])` modifiers (RFC 7162).
        changed_since: Option<u64>,
        vanished: bool,
    },
    Store {
        uid: bool,
        set: SequenceSet,
        update: FlagUpdate,
        silent: bool,
        /// `(UNCHANGEDSINCE n)` modifier (RFC 7162).
        unchanged_since: Option<u64>,
    },
    /// `STORE set ANNOTATION (...)` (RFC 5257 4.5; implicitly silent).
    StoreAnnotation {
        uid: bool,
        set: SequenceSet,
        writes: Vec<crate::imap_annotate::AnnotationWrite>,
    },
    Expunge {
        uid_set: Option<SequenceSet>,
    },
    Close,
    Search {
        uid: bool,
        criteria: SearchKey,
        /// `RETURN (...)` options (ESEARCH, RFC 4731/9051).
        ret: Option<SearchReturn>,
    },
    /// SORT (`true` in a key = REVERSE) or THREAD (RFC 5256).
    Sort {
        uid: bool,
        keys: Vec<(crate::imap_sort::SortKey, bool)>,
        /// `(entry, shared)` of each `SortKey::Annotation` index.
        annotations: Vec<(String, bool)>,
        /// ESORT `RETURN (...)` (RFC 5267 3).
        ret: Option<SearchReturn>,
        criteria: SearchKey,
    },
    Thread {
        uid: bool,
        references: bool,
        criteria: SearchKey,
    },
    /// GETQUOTAROOT (`Some(mailbox)`) or GETQUOTA (`None`, `root`).
    GetQuota {
        mailbox: Option<String>,
        root: String,
    },
    SetQuota,
    /// ACL read side (RFC 4314): MYRIGHTS, GETACL, LISTRIGHTS; SETACL and
    /// DELETEACL (`change`) are refused.
    Acl {
        verb: &'static str,
        mailbox: String,
        identifier: Option<String>,
        change: bool,
    },
    /// GETMETADATA (RFC 5464); `mailbox` "" is the server. `depth` 2 is
    /// infinity.
    GetMetadata {
        mailbox: String,
        entries: Vec<String>,
        max_size: Option<u64>,
        depth: u8,
    },
    SetMetadata {
        mailbox: String,
        changes: Vec<(String, Option<Vec<u8>>)>,
    },
    Copy {
        uid: bool,
        set: SequenceSet,
        mailbox: String,
        remove: bool,
    },
    Create {
        mailbox: String,
    },
    Delete {
        mailbox: String,
    },
    Rename {
        from: String,
        to: String,
    },
    Subscribe {
        mailbox: String,
        subscribed: bool,
    },
}

struct CommandRequest {
    tag: String,
    command: Command,
}

/// SEARCH `RETURN (MIN MAX ALL COUNT SAVE UPDATE CONTEXT PARTIAL m:n)`;
/// `RETURN ()` means ALL.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SearchReturn {
    min: bool,
    max: bool,
    all: bool,
    count: bool,
    save: bool,
    /// Keep the result current with ADDTO/REMOVEFROM (RFC 5267 4.3).
    update: bool,
    /// Positions `m:n` (1-based) of the result to return (RFC 5267 4.4).
    partial: Option<(u32, u32)>,
}

/// A SEARCH RETURN (UPDATE) result kept current until CANCELUPDATE or the
/// mailbox is no longer selected (RFC 5267 4.3).
struct SearchContext {
    tag: String,
    uid: bool,
    /// Message numbers already turned into UIDs (4.3: they are taken when
    /// the command is received).
    criteria: SearchKey,
    /// UIDs in the result.
    results: BTreeSet<u32>,
    /// SORT RETURN (UPDATE) (CONTEXT=SORT): the result in sort order.
    sort: Option<SortContext>,
}

/// The order of a sorted context and its results as sort items (`number`
/// and `sequence` both the UID, so expunges do not change ties).
struct SortContext {
    keys: Vec<(crate::imap_sort::SortKey, bool)>,
    annotations: Vec<(String, bool)>,
    items: Vec<crate::imap_sort::SortItem>,
}

/// `NOTIFY SET [STATUS] (filter events)...` (RFC 5465 8).
#[derive(Debug, Clone)]
struct NotifySet {
    status: bool,
    groups: Vec<(NotifyFilter, NotifyEvents)>,
    /// An event this server does not support was named (`NO [BADEVENT]`).
    unsupported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NotifyFilter {
    Selected {
        delayed: bool,
    },
    Personal,
    /// Mailboxes delivery can file into (RFC 5465 6.3), see
    /// [`ImapSession::delivery_targets`].
    Inboxes,
    Subscribed,
    Subtree(Vec<String>),
    Mailboxes(Vec<String>),
}

#[derive(Debug, Clone, Default)]
struct NotifyEvents {
    message_new: bool,
    expunge: bool,
    flags: bool,
    mailbox_name: bool,
    subscription: bool,
    mailbox_metadata: bool,
    server_metadata: bool,
    /// AnnotationChange (RFC 5465 5.1, RFC 5257).
    annotation: bool,
    /// MessageNew fetch attributes for the selected mailbox (peeking).
    fetch: Vec<FetchItem>,
}

impl NotifyEvents {
    fn message(&self) -> bool {
        self.message_new || self.expunge || self.flags
    }
}

/// LIST-EXTENDED (RFC 5258) selection and return options.
#[derive(Debug, Default)]
struct ListOptions {
    select_subscribed: bool,
    recursive: bool,
    select_special: bool,
    return_subscribed: bool,
    /// RETURN (STATUS (...)), RFC 5819.
    status: Option<Vec<StatusItem>>,
    /// Patterns are stored names compared literally (no wildcards): the
    /// LIST reply of one known mailbox.
    exact: bool,
    /// RFC 5258 extended syntax (selection options, a pattern list or
    /// RETURN): an empty pattern matches nothing instead of asking for the
    /// delimiter.
    extended: bool,
}

/// `SELECT mailbox (QRESYNC (uidvalidity modseq [known-uids]))`; the
/// optional sequence match data is validated and not needed (VANISHED may
/// list more UIDs than strictly expunged, RFC 7162 3.2.5.2).
#[derive(Debug)]
struct Qresync {
    uid_validity: u32,
    modseq: u64,
    known: Option<SequenceSet>,
}

#[derive(Debug, Clone, Copy)]
struct ParseError {
    message: &'static str,
    bad_charset: bool,
}

impl ParseError {
    fn invalid(message: &'static str) -> Self {
        Self {
            message,
            bad_charset: false,
        }
    }
}

/// `utf8`: UTF8=ACCEPT or IMAP4rev2 is enabled, so mailbox names arrive in
/// UTF-8 and are converted to the stored modified UTF-7.
fn parse_command(
    mut raw: RawCommand,
    limits: &ImapLimits,
    utf8: bool,
) -> Result<CommandRequest, ParseError> {
    let first = raw
        .tokens
        .first()
        .ok_or_else(|| ParseError::invalid("Empty command"))?;
    let Token::Atom(tag) = first else {
        return Err(ParseError::invalid("Invalid tag"));
    };
    if tag.len() > limits.max_tag_bytes || !syntactic_tag(tag) {
        return Err(ParseError::invalid("Invalid tag"));
    }
    let tag = tag.clone();
    let mut append_msg_pos = None;
    let mut cursor = Cursor::new(&raw.tokens[1..], limits);
    cursor.utf8 = utf8;
    let verb = cursor.atom()?.to_ascii_uppercase();
    let command = match verb.as_str() {
        "CAPABILITY" => Command::Capability,
        "NOOP" => Command::Noop,
        "LOGOUT" => Command::Logout,
        "LOGIN" => {
            let username_bytes = cursor.astring()?;
            let username = String::from_utf8(username_bytes)
                .map_err(|_| ParseError::invalid("Invalid UTF-8 in username"))?;
            if username.is_empty() || username.len() > limits.max_mailbox_name_bytes {
                return Err(ParseError::invalid("Invalid username"));
            }
            let password = cursor.astring()?;
            Command::Login {
                username,
                password: Secret(password),
            }
        }
        "AUTHENTICATE" => {
            let mechanism = cursor.atom()?.to_ascii_uppercase();
            let initial_response = match cursor.peek() {
                Some(Token::String(value)) => {
                    let value = value.clone();
                    cursor.next();
                    Some(value)
                }
                // RFC 3501 sends the optional initial response as an unquoted
                // base64 token.
                Some(Token::Atom(value)) => {
                    let value = value.as_bytes().to_vec();
                    cursor.next();
                    Some(value)
                }
                None => None,
                Some(_) => return Err(ParseError::invalid("Invalid arguments")),
            };
            Command::Authenticate {
                mechanism,
                initial_response,
            }
        }
        "LIST" | "LSUB" => {
            let subscribed = verb == "LSUB";
            let mut options = ListOptions::default();
            // RFC 5258 selection options.
            if !subscribed && matches!(cursor.peek(), Some(Token::LParen)) {
                options.extended = true;
                cursor.next();
                while !cursor.peek_rparen() {
                    match cursor.atom()?.to_ascii_uppercase().as_str() {
                        "SUBSCRIBED" => options.select_subscribed = true,
                        "RECURSIVEMATCH" => options.recursive = true,
                        "SPECIAL-USE" => options.select_special = true,
                        "REMOTE" => {}
                        _ => return Err(ParseError::invalid("Invalid LIST selection option")),
                    }
                }
                cursor.next();
                if options.recursive && !options.select_subscribed {
                    return Err(ParseError::invalid("RECURSIVEMATCH needs SUBSCRIBED"));
                }
            }
            let reference = cursor.list_pattern()?;
            let mut patterns = Vec::new();
            if !subscribed && matches!(cursor.peek(), Some(Token::LParen)) {
                options.extended = true;
                cursor.next();
                while !cursor.peek_rparen() {
                    patterns.push(cursor.list_pattern()?);
                    if patterns.len() > limits.max_status_items {
                        return Err(ParseError::invalid("Too many patterns"));
                    }
                }
                cursor.next();
            } else {
                patterns.push(cursor.list_pattern()?);
            }
            // An empty pattern is valid: LIST "" "" asks for the delimiter.
            if patterns.is_empty() {
                return Err(ParseError::invalid("Invalid mailbox pattern"));
            }
            if !subscribed
                && matches!(cursor.peek(), Some(Token::Atom(a)) if a.eq_ignore_ascii_case("RETURN"))
            {
                options.extended = true;
                cursor.next();
                cursor.expect_lparen()?;
                while !cursor.peek_rparen() {
                    match cursor.atom()?.to_ascii_uppercase().as_str() {
                        "SUBSCRIBED" => options.return_subscribed = true,
                        // Roles are always sent (RFC 6154 SPECIAL-USE return).
                        "CHILDREN" | "SPECIAL-USE" => {}
                        // RFC 5819 LIST-STATUS.
                        "STATUS" => options.status = Some(cursor.status_items()?),
                        _ => return Err(ParseError::invalid("Invalid LIST return option")),
                    }
                }
                cursor.next();
            }
            Command::List {
                reference,
                patterns,
                subscribed,
                options,
            }
        }
        "SELECT" | "EXAMINE" => {
            let read_only = verb == "EXAMINE";
            let mailbox = cursor.mailbox_name()?;
            let (condstore, qresync, annotate) = cursor.select_parameters()?;
            Command::Select {
                mailbox,
                read_only,
                condstore,
                qresync,
                annotate,
            }
        }
        "STATUS" => {
            let mailbox = cursor.mailbox_name()?;
            let items = cursor.status_items()?;
            Command::Status { mailbox, items }
        }
        "FETCH" => cursor.fetch(false)?,
        "STORE" => cursor.store(false)?,
        "EXPUNGE" => Command::Expunge { uid_set: None },
        "COPY" | "MOVE" => Command::Copy {
            uid: false,
            set: cursor.sequence_set()?,
            mailbox: cursor.mailbox_name()?,
            remove: verb == "MOVE",
        },
        "CLOSE" => Command::Close,
        "CREATE" => Command::Create {
            mailbox: cursor.mailbox_name()?,
        },
        "DELETE" => Command::Delete {
            mailbox: cursor.mailbox_name()?,
        },
        "RENAME" => Command::Rename {
            from: cursor.mailbox_name()?,
            to: cursor.mailbox_name()?,
        },
        "SUBSCRIBE" | "UNSUBSCRIBE" => Command::Subscribe {
            mailbox: cursor.mailbox_name()?,
            subscribed: verb == "SUBSCRIBE",
        },
        "SEARCH" => cursor.search(false)?,
        "UID" => {
            let sub = cursor.atom()?.to_ascii_uppercase();
            match sub.as_str() {
                "FETCH" => cursor.fetch(true)?,
                "STORE" => cursor.store(true)?,
                "SEARCH" => cursor.search(true)?,
                "EXPUNGE" => {
                    let set = cursor.sequence_set()?;
                    Command::Expunge { uid_set: Some(set) }
                }
                "COPY" | "MOVE" => Command::Copy {
                    uid: true,
                    set: cursor.sequence_set()?,
                    mailbox: cursor.mailbox_name()?,
                    remove: sub == "MOVE",
                },
                "SORT" => cursor.sort(true)?,
                "THREAD" => cursor.thread(true)?,
                _ => return Err(ParseError::invalid("Unsupported UID command")),
            }
        }
        "STARTTLS" => Command::StartTls,
        "APPEND" => {
            let mailbox = cursor.mailbox_name()?;
            let flags = if matches!(cursor.peek(), Some(Token::LParen)) {
                cursor.parse_flags()?
            } else {
                Vec::new()
            };
            // An optional date-time (quoted) precedes the message literal
            // or `UTF8 (literal8)`.
            let mut date = None;
            if matches!(cursor.peek(), Some(Token::String(_)))
                && matches!(
                    cursor.tokens.get(cursor.position + 1),
                    Some(Token::String(_) | Token::Atom(_))
                )
                && let Some(Token::String(value)) = cursor.next()
            {
                date = Some(
                    std::str::from_utf8(value)
                        .ok()
                        .and_then(parse_internal_date)
                        .ok_or_else(|| ParseError::invalid("Invalid date-time"))?,
                );
            }
            let mut annotations = Vec::new();
            if matches!(cursor.peek(), Some(Token::Atom(a)) if a.eq_ignore_ascii_case("ANNOTATION"))
            {
                cursor.next();
                annotations = cursor.annotation_writes()?;
            }
            let utf8 =
                matches!(cursor.peek(), Some(Token::Atom(a)) if a.eq_ignore_ascii_case("UTF8"));
            if utf8 {
                cursor.next();
                cursor.expect_lparen()?;
            }
            let msg_index = cursor.position + 1;
            let message = match cursor.next() {
                Some(Token::String(bytes)) if !bytes.is_empty() => {
                    append_msg_pos = Some(msg_index);
                    Vec::new()
                }
                _ => return Err(ParseError::invalid("APPEND needs a message literal")),
            };
            if utf8 && !matches!(cursor.next(), Some(Token::RParen)) {
                return Err(ParseError::invalid("Invalid UTF8 data"));
            }
            Command::Append {
                mailbox,
                flags,
                date,
                annotations,
                message,
                utf8,
            }
        }
        "CHECK" => Command::Noop,
        "IDLE" => Command::Idle,
        "UNSELECT" => Command::Unselect,
        "CANCELUPDATE" => {
            let mut tags = Vec::new();
            while cursor.peek().is_some() {
                tags.push(String::from_utf8_lossy(&cursor.astring()?).into_owned());
            }
            if tags.is_empty() {
                return Err(ParseError::invalid("Missing search tag"));
            }
            Command::CancelUpdate(tags)
        }
        "COMPRESS" => Command::Compress(cursor.atom()?.to_ascii_uppercase()),
        "NOTIFY" => cursor.notify()?,
        "NAMESPACE" => Command::Namespace,
        // Client details are accepted and ignored.
        "ID" => {
            while cursor.next().is_some() {}
            Command::Id
        }
        "ENABLE" => {
            let mut wanted = Vec::new();
            while cursor.peek().is_some() {
                wanted.push(cursor.atom()?.to_ascii_uppercase());
                if wanted.len() > limits.max_status_items {
                    return Err(ParseError::invalid("Too many extensions"));
                }
            }
            if wanted.is_empty() {
                return Err(ParseError::invalid("Missing extension"));
            }
            Command::Enable(wanted)
        }
        "GETQUOTAROOT" => Command::GetQuota {
            mailbox: Some(cursor.mailbox_name()?),
            root: String::new(),
        },
        "GETQUOTA" => Command::GetQuota {
            mailbox: None,
            root: cursor.mailbox_name()?,
        },
        "SETQUOTA" => {
            // Quotas are the operator's; the arguments are only validated.
            cursor.mailbox_name()?;
            cursor.expect_lparen()?;
            while !cursor.peek_rparen() {
                cursor.atom()?;
            }
            cursor.next();
            Command::SetQuota
        }
        "MYRIGHTS" | "GETACL" | "LISTRIGHTS" | "SETACL" | "DELETEACL" => {
            let mailbox = cursor.mailbox_name()?;
            let identifier = match verb.as_str() {
                "MYRIGHTS" | "GETACL" => None,
                _ => Some(
                    String::from_utf8(cursor.astring()?)
                        .map_err(|_| ParseError::invalid("Invalid identifier"))?,
                ),
            };
            if verb == "SETACL" {
                cursor.astring()?;
            }
            let (verb, change) = match verb.as_str() {
                "MYRIGHTS" => ("MYRIGHTS", false),
                "GETACL" => ("GETACL", false),
                "LISTRIGHTS" => ("LISTRIGHTS", false),
                "SETACL" => ("SETACL", true),
                _ => ("DELETEACL", true),
            };
            Command::Acl {
                verb,
                mailbox,
                identifier,
                change,
            }
        }
        "GETMETADATA" => cursor.get_metadata()?,
        "SETMETADATA" => cursor.set_metadata()?,
        "SORT" => cursor.sort(false)?,
        "THREAD" => cursor.thread(false)?,
        _ => return Err(ParseError::invalid("Unknown command")),
    };
    cursor.expect_end()?;
    let mut command = command;
    if let (Command::Append { message, .. }, Some(pos)) = (&mut command, append_msg_pos)
        && let Some(Token::String(bytes)) = raw.tokens.get_mut(pos)
    {
        *message = std::mem::take(bytes);
    }
    Ok(CommandRequest { tag, command })
}

struct Cursor<'a> {
    tokens: &'a [Token],
    position: usize,
    limits: &'a ImapLimits,
    /// Mailbox names are UTF-8 (UTF8=ACCEPT / IMAP4rev2).
    utf8: bool,
}

impl<'a> Cursor<'a> {
    fn new(tokens: &'a [Token], limits: &'a ImapLimits) -> Self {
        Self {
            tokens,
            position: 0,
            limits,
            utf8: false,
        }
    }

    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.position)
    }

    fn next(&mut self) -> Option<&'a Token> {
        let token = self.tokens.get(self.position)?;
        self.position += 1;
        Some(token)
    }

    fn peek_rparen(&self) -> bool {
        matches!(self.peek(), Some(Token::RParen))
    }

    fn atom(&mut self) -> Result<&'a str, ParseError> {
        match self.next() {
            Some(Token::Atom(atom)) => Ok(atom),
            _ => Err(ParseError::invalid("Invalid arguments")),
        }
    }

    fn astring(&mut self) -> Result<Vec<u8>, ParseError> {
        match self.next() {
            Some(Token::Atom(atom)) => Ok(atom.as_bytes().to_vec()),
            Some(Token::String(value)) => Ok(value.clone()),
            _ => Err(ParseError::invalid("Invalid arguments")),
        }
    }

    /// SEARCH text operand, capped so a literal cannot become a huge needle.
    fn search_string(&mut self) -> Result<Vec<u8>, ParseError> {
        let value = self.astring()?;
        if value.len() > MAX_SEARCH_STRING_BYTES {
            return Err(ParseError::invalid("Search string too long"));
        }
        Ok(value)
    }

    fn mailbox_name(&mut self) -> Result<String, ParseError> {
        let name = self.list_pattern()?;
        if !self.utf8 {
            return Ok(name);
        }
        // Canonical modified UTF-7; the session falls back to the literal
        // name for a folder stored that way (see `ImapSession::stored_name`).
        let stored = crate::imap_utf7::encode(&name);
        if stored.len() > self.limits.max_mailbox_name_bytes {
            return Err(ParseError::invalid("Invalid mailbox name"));
        }
        Ok(stored)
    }

    /// A mailbox name as sent: LIST/LSUB patterns stay UTF-8 in a UTF-8
    /// session and are matched against decoded names.
    fn list_pattern(&mut self) -> Result<String, ParseError> {
        let value = self.astring()?;
        let name = String::from_utf8(value)
            .map_err(|_| ParseError::invalid("Invalid UTF-8 in mailbox name"))?;
        if name.len() > self.limits.max_mailbox_name_bytes
            || name
                .bytes()
                .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
        {
            return Err(ParseError::invalid("Invalid mailbox name"));
        }
        if !self.utf8 {
            return Ok(name);
        }
        // RFC 6855 3: no control, DEL, line or paragraph separator characters.
        if name
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        {
            return Err(ParseError::invalid("Invalid mailbox name"));
        }
        Ok(name)
    }

    fn expect_lparen(&mut self) -> Result<(), ParseError> {
        match self.next() {
            Some(Token::LParen) => Ok(()),
            _ => Err(ParseError::invalid("Invalid arguments")),
        }
    }

    fn expect_end(&self) -> Result<(), ParseError> {
        if self.position == self.tokens.len() {
            Ok(())
        } else {
            Err(ParseError::invalid("Invalid arguments"))
        }
    }

    fn sequence_set(&mut self) -> Result<SequenceSet, ParseError> {
        match self.atom()? {
            "$" => Ok(SequenceSet::saved()),
            atom => parse_sequence_set(atom, self.limits.max_sequence_ranges),
        }
    }

    /// `SEARCH [RETURN (...)] [CHARSET x] criteria`.
    fn search(&mut self, uid: bool) -> Result<Command, ParseError> {
        let ret = self.search_return()?;
        // CHARSET UTF-8/US-ASCII stays accepted after ENABLE (RFC 9051
        // 6.4.4); others get NO [BADCHARSET].
        let criteria = self.search_criteria()?;
        Ok(Command::Search { uid, criteria, ret })
    }

    /// `RETURN (...)` of SEARCH (ESEARCH) or SORT (ESORT, RFC 5267 3).
    fn search_return(&mut self) -> Result<Option<SearchReturn>, ParseError> {
        let mut ret = None;
        if matches!(self.peek(), Some(Token::Atom(a)) if a.eq_ignore_ascii_case("RETURN")) {
            self.next();
            self.expect_lparen()?;
            let mut options = SearchReturn::default();
            while !self.peek_rparen() {
                match self.atom()?.to_ascii_uppercase().as_str() {
                    "MIN" => options.min = true,
                    "MAX" => options.max = true,
                    "ALL" => options.all = true,
                    "COUNT" => options.count = true,
                    "SAVE" => options.save = true,
                    "UPDATE" => options.update = true,
                    // A hint (RFC 5267 4.2); results are not cached.
                    "CONTEXT" => {}
                    "PARTIAL" if options.partial.is_none() => {
                        let range = self.atom()?;
                        let (low, high) = range
                            .split_once(':')
                            .and_then(|(low, high)| Some((low.parse().ok()?, high.parse().ok()?)))
                            .filter(|(low, high): &(u32, u32)| *low > 0 && *high > 0)
                            .ok_or_else(|| ParseError::invalid("Invalid PARTIAL range"))?;
                        options.partial = Some((low.min(high), low.max(high)));
                    }
                    _ => return Err(ParseError::invalid("Unknown SEARCH return option")),
                }
            }
            self.next();
            if options.all && options.partial.is_some() {
                return Err(ParseError::invalid("PARTIAL and ALL exclude each other"));
            }
            if options == SearchReturn::default() {
                options.all = true;
            }
            ret = Some(options);
        }
        Ok(ret)
    }

    /// `NOTIFY NONE` or `NOTIFY SET [STATUS] (filter events)...`.
    fn notify(&mut self) -> Result<Command, ParseError> {
        match self.atom()?.to_ascii_uppercase().as_str() {
            "NONE" => return Ok(Command::Notify(None)),
            "SET" => {}
            _ => return Err(ParseError::invalid("Expected NOTIFY SET or NONE")),
        }
        let mut set = NotifySet {
            status: false,
            groups: Vec::new(),
            unsupported: false,
        };
        if matches!(self.peek(), Some(Token::Atom(a)) if a.eq_ignore_ascii_case("STATUS")) {
            self.next();
            set.status = true;
        }
        while self.peek().is_some() {
            self.expect_lparen()?;
            let filter = match self.atom()?.to_ascii_uppercase().as_str() {
                "SELECTED" => NotifyFilter::Selected { delayed: false },
                "SELECTED-DELAYED" => NotifyFilter::Selected { delayed: true },
                "INBOXES" => NotifyFilter::Inboxes,
                "PERSONAL" => NotifyFilter::Personal,
                "SUBSCRIBED" => NotifyFilter::Subscribed,
                which @ ("SUBTREE" | "MAILBOXES") => {
                    let mut names = Vec::new();
                    if matches!(self.peek(), Some(Token::LParen)) {
                        self.next();
                        while !self.peek_rparen() {
                            names.push(self.mailbox_name()?);
                            if names.len() > MAX_NOTIFY_MAILBOXES {
                                return Err(ParseError::invalid("Too many mailboxes"));
                            }
                        }
                        self.next();
                    } else {
                        names.push(self.mailbox_name()?);
                    }
                    if names.is_empty() {
                        return Err(ParseError::invalid("Missing mailbox"));
                    }
                    if which == "SUBTREE" {
                        NotifyFilter::Subtree(names)
                    } else {
                        NotifyFilter::Mailboxes(names)
                    }
                }
                _ => return Err(ParseError::invalid("Invalid NOTIFY mailbox filter")),
            };
            let selected = matches!(filter, NotifyFilter::Selected { .. });
            let mut events = NotifyEvents::default();
            if matches!(self.peek(), Some(Token::Atom(a)) if a.eq_ignore_ascii_case("NONE")) {
                self.next();
            } else {
                self.expect_lparen()?;
                while !self.peek_rparen() {
                    let name = self.atom()?.to_ascii_uppercase();
                    match name.as_str() {
                        "MESSAGENEW" => {
                            events.message_new = true;
                            if matches!(self.peek(), Some(Token::LParen)) {
                                if !selected {
                                    return Err(ParseError::invalid(
                                        "Fetch attributes need SELECTED",
                                    ));
                                }
                                events.fetch = self.fetch_items()?;
                                // Notifications never mark mail read.
                                for item in &mut events.fetch {
                                    match item {
                                        FetchItem::Body { peek, .. }
                                        | FetchItem::Binary { peek, .. } => *peek = true,
                                        FetchItem::Rfc822(section) => {
                                            *item = FetchItem::Body {
                                                peek: true,
                                                part: Vec::new(),
                                                section: section.clone(),
                                                partial: None,
                                            };
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        "MESSAGEEXPUNGE" => events.expunge = true,
                        "FLAGCHANGE" => events.flags = true,
                        "MAILBOXNAME" => events.mailbox_name = true,
                        "SUBSCRIPTIONCHANGE" => events.subscription = true,
                        "MAILBOXMETADATACHANGE" => events.mailbox_metadata = true,
                        "SERVERMETADATACHANGE" => events.server_metadata = true,
                        "ANNOTATIONCHANGE" => events.annotation = true,
                        // Future events.
                        _ => set.unsupported = true,
                    }
                }
                self.next();
            }
            // RFC 5465 5: MessageNew and MessageExpunge come together, and
            // FlagChange and AnnotationChange need both.
            if events.message_new != events.expunge
                || ((events.flags || events.annotation) && !events.message_new)
            {
                return Err(ParseError::invalid(
                    "MessageNew, MessageExpunge and FlagChange/AnnotationChange must be combined",
                ));
            }
            let other = events.mailbox_name
                || events.subscription
                || events.mailbox_metadata
                || events.server_metadata;
            if selected && other {
                return Err(ParseError::invalid("SELECTED takes message events only"));
            }
            if selected
                && set
                    .groups
                    .iter()
                    .any(|(f, _)| matches!(f, NotifyFilter::Selected { .. }))
            {
                return Err(ParseError::invalid("Only one SELECTED filter"));
            }
            match self.next() {
                Some(Token::RParen) => {}
                _ => return Err(ParseError::invalid("Invalid NOTIFY event group")),
            }
            set.groups.push((filter, events));
            if set.groups.len() > self.limits.max_status_items {
                return Err(ParseError::invalid("Too many NOTIFY event groups"));
            }
        }
        if set.groups.is_empty() {
            return Err(ParseError::invalid("Missing NOTIFY event group"));
        }
        Ok(Command::Notify(Some(set)))
    }

    fn fetch_items(&mut self) -> Result<Vec<FetchItem>, ParseError> {
        let mut items = Vec::new();
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            while !self.peek_rparen() {
                let atom = self.atom()?;
                self.fetch_item(atom, &mut items)?;
                if self.peek().is_none() {
                    return Err(ParseError::invalid("Unterminated fetch item list"));
                }
            }
            self.next();
            if items.is_empty() {
                return Err(ParseError::invalid("Empty fetch item list"));
            }
        } else {
            let atom = self.atom()?;
            self.fetch_item(atom, &mut items)?;
        }
        Ok(items)
    }

    /// One fetch item; `ANNOTATION (entries attribs)` (RFC 5257 4.3) takes
    /// its argument list from the following tokens.
    fn fetch_item(&mut self, atom: &str, items: &mut Vec<FetchItem>) -> Result<(), ParseError> {
        if !atom.eq_ignore_ascii_case("ANNOTATION") {
            return self.expand_fetch_item(atom, items);
        }
        self.expect_lparen()?;
        let entries = self.annotation_list(|cursor| {
            let entry = String::from_utf8(cursor.astring()?)
                .ok()
                .filter(|entry| valid_entry_pattern(entry))
                .ok_or_else(|| ParseError::invalid("Invalid annotation entry"))?;
            Ok(vec![entry])
        })?;
        let mut attribs = self.annotation_list(|cursor| {
            Ok(match cursor.astring()?.as_slice() {
                b"value" => vec![ANNOTATION_VALUE_PRIV, ANNOTATION_VALUE_SHARED],
                b"value.priv" => vec![ANNOTATION_VALUE_PRIV],
                b"value.shared" => vec![ANNOTATION_VALUE_SHARED],
                b"size" => vec![ANNOTATION_SIZE_PRIV, ANNOTATION_SIZE_SHARED],
                b"size.priv" => vec![ANNOTATION_SIZE_PRIV],
                b"size.shared" => vec![ANNOTATION_SIZE_SHARED],
                _ => return Err(ParseError::invalid("Unknown annotation attribute")),
            })
        })?;
        attribs.dedup();
        if !matches!(self.next(), Some(Token::RParen)) {
            return Err(ParseError::invalid("Invalid ANNOTATION fetch item"));
        }
        items.push(FetchItem::Annotation { entries, attribs });
        if items.len() > self.limits.max_fetch_items {
            return Err(ParseError::invalid("Too many fetch items"));
        }
        Ok(())
    }

    /// `one` or `(one one ...)`, each expanded by `one`, at most
    /// `max_flags` values.
    fn annotation_list<T>(
        &mut self,
        mut one: impl FnMut(&mut Self) -> Result<Vec<T>, ParseError>,
    ) -> Result<Vec<T>, ParseError> {
        let mut values = Vec::new();
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            while !self.peek_rparen() {
                values.extend(one(self)?);
                if values.len() > self.limits.max_flags || self.peek().is_none() {
                    return Err(ParseError::invalid("Invalid annotation list"));
                }
            }
            self.next();
        } else {
            values.extend(one(self)?);
        }
        if values.is_empty() {
            return Err(ParseError::invalid("Empty annotation list"));
        }
        Ok(values)
    }

    /// `(entry (attrib value ...) ...)` of STORE and APPEND (RFC 5257
    /// 4.5/4.7): only `value.priv`/`value.shared`; `NIL` removes.
    fn annotation_writes(
        &mut self,
    ) -> Result<Vec<crate::imap_annotate::AnnotationWrite>, ParseError> {
        self.expect_lparen()?;
        let mut writes = Vec::new();
        while !self.peek_rparen() {
            let entry = String::from_utf8(self.astring()?)
                .ok()
                .filter(|entry| crate::imap_annotate::valid_entry(entry))
                .ok_or_else(|| ParseError::invalid("Invalid annotation entry"))?;
            self.expect_lparen()?;
            while !self.peek_rparen() {
                let shared = match self.astring()?.as_slice() {
                    b"value.priv" => false,
                    b"value.shared" => true,
                    _ => {
                        return Err(ParseError::invalid(
                            "Only value.priv and value.shared can be stored",
                        ));
                    }
                };
                let value = match self.next() {
                    Some(Token::Atom(atom)) if atom.eq_ignore_ascii_case("NIL") => None,
                    Some(Token::String(value)) => Some(value.clone()),
                    _ => return Err(ParseError::invalid("Invalid annotation value")),
                };
                writes.push(crate::imap_annotate::AnnotationWrite {
                    entry: entry.clone(),
                    shared,
                    value,
                });
                if writes.len() > self.limits.max_flags {
                    return Err(ParseError::invalid("Too many annotations"));
                }
            }
            self.next();
        }
        self.next();
        if writes.is_empty() {
            return Err(ParseError::invalid("Missing annotation"));
        }
        Ok(writes)
    }

    fn expand_fetch_item(&self, atom: &str, items: &mut Vec<FetchItem>) -> Result<(), ParseError> {
        let upper = atom.to_ascii_uppercase();
        match upper.as_str() {
            "FLAGS" => items.push(FetchItem::Flags),
            "UID" => items.push(FetchItem::Uid),
            "MODSEQ" => items.push(FetchItem::Modseq),
            "RFC822.SIZE" => items.push(FetchItem::Rfc822Size),
            "INTERNALDATE" => items.push(FetchItem::InternalDate),
            "FAST" => {
                items.push(FetchItem::Flags);
                items.push(FetchItem::InternalDate);
                items.push(FetchItem::Rfc822Size);
            }
            "ALL" | "FULL" => {
                items.push(FetchItem::Flags);
                items.push(FetchItem::InternalDate);
                items.push(FetchItem::Rfc822Size);
                items.push(FetchItem::Envelope);
                if upper == "FULL" {
                    items.push(FetchItem::BodyStructure { extensible: false });
                }
            }
            "ENVELOPE" => items.push(FetchItem::Envelope),
            "BODY" => items.push(FetchItem::BodyStructure { extensible: false }),
            "BODYSTRUCTURE" => items.push(FetchItem::BodyStructure { extensible: true }),
            "RFC822" => items.push(FetchItem::Rfc822(Section::Full)),
            "RFC822.HEADER" => items.push(FetchItem::Rfc822(Section::Header)),
            "RFC822.TEXT" => items.push(FetchItem::Rfc822(Section::Text)),
            _ if upper.starts_with("BODY[") || upper.starts_with("BODY.PEEK[") => {
                items.push(parse_body_fetch_item(atom, self.limits)?);
            }
            _ if upper.starts_with("BINARY") => {
                items.push(parse_binary_fetch_item(atom, self.limits)?);
            }
            _ => return Err(ParseError::invalid("Unsupported fetch item")),
        }
        if items.len() > self.limits.max_fetch_items {
            return Err(ParseError::invalid("Too many fetch items"));
        }
        Ok(())
    }

    fn store_update(&mut self) -> Result<(FlagUpdate, bool), ParseError> {
        let item = self.atom()?.to_ascii_uppercase();
        let (mode, silent) = match item.as_str() {
            "FLAGS" => (StoreMode::Replace, false),
            "FLAGS.SILENT" => (StoreMode::Replace, true),
            "+FLAGS" => (StoreMode::Add, false),
            "+FLAGS.SILENT" => (StoreMode::Add, true),
            "-FLAGS" => (StoreMode::Remove, false),
            "-FLAGS.SILENT" => (StoreMode::Remove, true),
            _ => return Err(ParseError::invalid("Unsupported STORE item")),
        };
        let flags = self.parse_flags()?;
        Ok((FlagUpdate { mode, flags }, silent))
    }

    fn search_criteria(&mut self) -> Result<SearchKey, ParseError> {
        if self.peek().is_some_and(
            |token| matches!(token, Token::Atom(atom) if atom.eq_ignore_ascii_case("CHARSET")),
        ) {
            self.next();
            self.charset()?;
        }
        self.search_rest()
    }

    /// A search charset: US-ASCII or UTF-8, anything else `[BADCHARSET]`.
    fn charset(&mut self) -> Result<(), ParseError> {
        let value = self.astring()?;
        let value = String::from_utf8(value).map_err(|_| ParseError::invalid("Invalid charset"))?;
        if !value.eq_ignore_ascii_case("US-ASCII") && !value.eq_ignore_ascii_case("UTF-8") {
            return Err(ParseError {
                message: "Unsupported charset",
                bad_charset: true,
            });
        }
        Ok(())
    }

    /// A mod-sequence value (63-bit; zero only where `zero` allows it).
    fn modseq_value(&mut self, zero: bool) -> Result<u64, ParseError> {
        let atom = self.atom()?;
        match atom.parse::<u64>() {
            Ok(value)
                if atom.bytes().all(|b| b.is_ascii_digit())
                    && value <= i64::MAX as u64
                    && (zero || value > 0) =>
            {
                Ok(value)
            }
            _ => Err(ParseError::invalid("Invalid mod-sequence")),
        }
    }

    /// `FETCH set items [(CHANGEDSINCE n [VANISHED])]`.
    fn fetch(&mut self, uid: bool) -> Result<Command, ParseError> {
        let set = self.sequence_set()?;
        let items = self.fetch_items()?;
        let (mut changed_since, mut vanished) = (None, false);
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            while !self.peek_rparen() {
                match self.atom()?.to_ascii_uppercase().as_str() {
                    "CHANGEDSINCE" if changed_since.is_none() => {
                        changed_since = Some(self.modseq_value(false)?);
                    }
                    "VANISHED" if !vanished && uid => vanished = true,
                    _ => return Err(ParseError::invalid("Invalid FETCH modifier")),
                }
            }
            self.next();
            if vanished && changed_since.is_none() {
                return Err(ParseError::invalid("VANISHED needs CHANGEDSINCE"));
            }
        }
        Ok(Command::Fetch {
            uid,
            set,
            items,
            changed_since,
            vanished,
        })
    }

    /// `STORE set [(UNCHANGEDSINCE n)] item flags`.
    fn store(&mut self, uid: bool) -> Result<Command, ParseError> {
        let set = self.sequence_set()?;
        let mut unchanged_since = None;
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            if !self.atom()?.eq_ignore_ascii_case("UNCHANGEDSINCE") {
                return Err(ParseError::invalid("Invalid STORE modifier"));
            }
            unchanged_since = Some(self.modseq_value(true)?);
            if !matches!(self.next(), Some(Token::RParen)) {
                return Err(ParseError::invalid("Invalid STORE modifier"));
            }
        }
        if matches!(self.peek(), Some(Token::Atom(a)) if a.eq_ignore_ascii_case("ANNOTATION")) {
            self.next();
            if unchanged_since.is_some() {
                return Err(ParseError::invalid("UNCHANGEDSINCE applies to flags only"));
            }
            return Ok(Command::StoreAnnotation {
                uid,
                set,
                writes: self.annotation_writes()?,
            });
        }
        let (update, silent) = self.store_update()?;
        Ok(Command::Store {
            uid,
            set,
            update,
            silent,
            unchanged_since,
        })
    }

    /// SELECT/EXAMINE `(CONDSTORE)` or `(QRESYNC (...))` parameters.
    /// Also `ANNOTATE` (RFC 5257 4.2).
    fn select_parameters(&mut self) -> Result<(bool, Option<Qresync>, bool), ParseError> {
        let (mut condstore, mut qresync, mut annotate) = (false, None, false);
        if !matches!(self.peek(), Some(Token::LParen)) {
            return Ok((condstore, qresync, annotate));
        }
        self.next();
        while !self.peek_rparen() {
            match self.atom()?.to_ascii_uppercase().as_str() {
                "CONDSTORE" if !condstore => condstore = true,
                "ANNOTATE" if !annotate => annotate = true,
                "QRESYNC" if qresync.is_none() => {
                    self.expect_lparen()?;
                    let uid_validity = self
                        .atom()?
                        .parse::<u32>()
                        .ok()
                        .filter(|v| *v > 0)
                        .ok_or_else(|| ParseError::invalid("Invalid UIDVALIDITY"))?;
                    let modseq = self.modseq_value(false)?;
                    let mut known = None;
                    if let Some(Token::Atom(_)) = self.peek() {
                        known = Some(self.sequence_set()?);
                    }
                    if matches!(self.peek(), Some(Token::LParen)) {
                        self.next();
                        self.sequence_set()?;
                        self.sequence_set()?;
                        if !matches!(self.next(), Some(Token::RParen)) {
                            return Err(ParseError::invalid("Invalid sequence match data"));
                        }
                    }
                    if !matches!(self.next(), Some(Token::RParen)) {
                        return Err(ParseError::invalid("Invalid QRESYNC parameter"));
                    }
                    qresync = Some(Qresync {
                        uid_validity,
                        modseq,
                        known,
                    });
                }
                _ => return Err(ParseError::invalid("Invalid SELECT parameter")),
            }
        }
        self.next();
        Ok((condstore, qresync, annotate))
    }

    /// `(MESSAGES UNSEEN ...)` STATUS items.
    fn status_items(&mut self) -> Result<Vec<StatusItem>, ParseError> {
        self.expect_lparen()?;
        let mut items = Vec::new();
        while !self.peek_rparen() {
            let item = match self.atom()?.to_ascii_uppercase().as_str() {
                "MESSAGES" => StatusItem::Messages,
                "RECENT" => StatusItem::Recent,
                "UIDNEXT" => StatusItem::UidNext,
                "UIDVALIDITY" => StatusItem::UidValidity,
                "UNSEEN" => StatusItem::Unseen,
                "SIZE" => StatusItem::Size,
                "DELETED" => StatusItem::Deleted,
                "DELETED-STORAGE" => StatusItem::DeletedStorage,
                "HIGHESTMODSEQ" => StatusItem::HighestModseq,
                _ => return Err(ParseError::invalid("Unsupported status item")),
            };
            if items.contains(&item) {
                return Err(ParseError::invalid("Duplicate status item"));
            }
            items.push(item);
            if items.len() > self.limits.max_status_items {
                return Err(ParseError::invalid("Too many status items"));
            }
            if self.peek().is_none() {
                return Err(ParseError::invalid("Invalid arguments"));
            }
        }
        self.next();
        if items.is_empty() {
            return Err(ParseError::invalid("Invalid arguments"));
        }
        Ok(items)
    }

    /// A METADATA entry name (RFC 5464 3.2); GETMETADATA also accepts the
    /// `/private` and `/shared` roots (RFC 5464 4.2).
    fn metadata_entry(&mut self, allow_root: bool) -> Result<String, ParseError> {
        let name = String::from_utf8(self.astring()?)
            .map_err(|_| ParseError::invalid("Invalid entry name"))?;
        let is_root = allow_root
            && (name.eq_ignore_ascii_case("/private") || name.eq_ignore_ascii_case("/shared"));
        if !is_root && !crate::imap_metadata::valid_entry(&name) {
            return Err(ParseError::invalid("Invalid entry name"));
        }
        Ok(name.to_ascii_lowercase())
    }

    /// `GETMETADATA [(MAXSIZE n DEPTH d)] mailbox (entries)`.
    fn get_metadata(&mut self) -> Result<Command, ParseError> {
        let (mut max_size, mut depth) = (None, 0u8);
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            while !self.peek_rparen() {
                match self.atom()?.to_ascii_uppercase().as_str() {
                    "MAXSIZE" => {
                        max_size = Some(
                            self.atom()?
                                .parse()
                                .map_err(|_| ParseError::invalid("Invalid MAXSIZE"))?,
                        );
                    }
                    "DEPTH" => {
                        depth = match self.atom()?.to_ascii_lowercase().as_str() {
                            "0" => 0,
                            "1" => 1,
                            "infinity" => 2,
                            _ => return Err(ParseError::invalid("Invalid DEPTH")),
                        };
                    }
                    _ => return Err(ParseError::invalid("Invalid GETMETADATA option")),
                }
            }
            self.next();
        }
        let mailbox = self.mailbox_name()?;
        let mut entries = Vec::new();
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            while !self.peek_rparen() {
                entries.push(self.metadata_entry(true)?);
                if entries.len() > crate::imap_metadata::MAX_ENTRIES {
                    return Err(ParseError::invalid("Too many entries"));
                }
            }
            self.next();
        } else {
            entries.push(self.metadata_entry(true)?);
        }
        if entries.is_empty() {
            return Err(ParseError::invalid("Missing entry"));
        }
        Ok(Command::GetMetadata {
            mailbox,
            entries,
            max_size,
            depth,
        })
    }

    /// `SETMETADATA mailbox (entry value|NIL ...)`.
    fn set_metadata(&mut self) -> Result<Command, ParseError> {
        let mailbox = self.mailbox_name()?;
        self.expect_lparen()?;
        let mut changes = Vec::new();
        while !self.peek_rparen() {
            let entry = self.metadata_entry(false)?;
            let value = match self.next() {
                Some(Token::Atom(atom)) if atom.eq_ignore_ascii_case("NIL") => None,
                Some(Token::String(value)) => Some(value.clone()),
                _ => return Err(ParseError::invalid("Invalid entry value")),
            };
            changes.push((entry, value));
            if changes.len() > crate::imap_metadata::MAX_ENTRIES {
                return Err(ParseError::invalid("Too many entries"));
            }
        }
        self.next();
        if changes.is_empty() {
            return Err(ParseError::invalid("Missing entry"));
        }
        Ok(Command::SetMetadata { mailbox, changes })
    }

    /// `SORT [RETURN (...)] (keys) charset criteria` (RFC 5256, ESORT and
    /// CONTEXT=SORT RFC 5267; the charset is mandatory).
    fn sort(&mut self, uid: bool) -> Result<Command, ParseError> {
        use crate::imap_sort::SortKey;
        let ret = self.search_return()?;
        self.expect_lparen()?;
        let mut keys = Vec::new();
        let mut annotations = Vec::new();
        while !self.peek_rparen() {
            let mut word = self.atom()?.to_ascii_uppercase();
            let reverse = word == "REVERSE";
            if reverse {
                word = self.atom()?.to_ascii_uppercase();
            }
            let key = match word.as_str() {
                "ARRIVAL" => SortKey::Arrival,
                "CC" => SortKey::Cc,
                "DATE" => SortKey::Date,
                "FROM" => SortKey::From,
                "SIZE" => SortKey::Size,
                "SUBJECT" => SortKey::Subject,
                "TO" => SortKey::To,
                // RFC 5257 4.9: one fully named entry, value.priv/.shared.
                "ANNOTATION" => {
                    let entry = String::from_utf8(self.astring()?)
                        .ok()
                        .filter(|entry| crate::imap_annotate::valid_entry(entry))
                        .ok_or_else(|| ParseError::invalid("Invalid annotation entry"))?;
                    // Entry and attribute names are case-sensitive (RFC 5257 3.2).
                    let shared = match self.astring()?.as_slice() {
                        b"value.priv" => false,
                        b"value.shared" => true,
                        _ => return Err(ParseError::invalid("Invalid annotation sort attribute")),
                    };
                    annotations.push((entry, shared));
                    SortKey::Annotation(annotations.len() - 1)
                }
                _ => return Err(ParseError::invalid("Unsupported sort key")),
            };
            keys.push((key, reverse));
            if keys.len() > self.limits.max_fetch_items {
                return Err(ParseError::invalid("Too many sort keys"));
            }
        }
        self.next();
        if keys.is_empty() {
            return Err(ParseError::invalid("Missing sort keys"));
        }
        self.charset()?;
        Ok(Command::Sort {
            uid,
            keys,
            annotations,
            ret,
            criteria: self.search_rest()?,
        })
    }

    /// `THREAD algorithm charset criteria`.
    fn thread(&mut self, uid: bool) -> Result<Command, ParseError> {
        let references = match self.atom()?.to_ascii_uppercase().as_str() {
            "REFERENCES" => true,
            "ORDEREDSUBJECT" => false,
            _ => return Err(ParseError::invalid("Unsupported threading algorithm")),
        };
        self.charset()?;
        Ok(Command::Thread {
            uid,
            references,
            criteria: self.search_rest()?,
        })
    }

    fn search_rest(&mut self) -> Result<SearchKey, ParseError> {
        let mut terms = 0usize;
        let key = self.search_list(0, &mut terms)?;
        if key.is_none() {
            return Err(ParseError::invalid("Missing search criteria"));
        }
        Ok(key.expect("checked above"))
    }

    fn search_list(
        &mut self,
        depth: usize,
        terms: &mut usize,
    ) -> Result<Option<SearchKey>, ParseError> {
        if depth > self.limits.max_search_depth {
            return Err(ParseError::invalid("Search criteria nested too deeply"));
        }
        let mut keys = Vec::new();
        loop {
            match self.peek() {
                None | Some(Token::RParen) => break,
                _ => keys.push(self.search_key(depth, terms)?),
            }
        }
        Ok(match keys.len() {
            0 => None,
            1 => keys.pop(),
            _ => Some(SearchKey::And(keys)),
        })
    }

    fn search_key(&mut self, depth: usize, terms: &mut usize) -> Result<SearchKey, ParseError> {
        if depth > self.limits.max_search_depth {
            return Err(ParseError::invalid("Search criteria nested too deeply"));
        }
        *terms = terms.saturating_add(1);
        if *terms > self.limits.max_search_terms {
            return Err(ParseError::invalid("Too many search terms"));
        }
        match self.peek() {
            Some(Token::LParen) => {
                self.next();
                let inner = self.search_list(depth + 1, terms)?;
                match self.next() {
                    Some(Token::RParen) => {}
                    _ => return Err(ParseError::invalid("Unbalanced search parenthesis")),
                }
                inner.ok_or_else(|| ParseError::invalid("Empty search group"))
            }
            Some(Token::String(_)) => Err(ParseError::invalid("Unsupported search key")),
            Some(Token::Atom(atom)) => {
                let upper = atom.to_ascii_uppercase();
                self.next();
                match upper.as_str() {
                    "ALL" => Ok(SearchKey::All),
                    "SEEN" | "UNSEEN" | "DELETED" | "UNDELETED" | "DRAFT" | "UNDRAFT"
                    | "FLAGGED" | "UNFLAGGED" | "ANSWERED" | "UNANSWERED" => {
                        let (flag, present) = match upper.as_str() {
                            "SEEN" | "DELETED" | "DRAFT" | "FLAGGED" | "ANSWERED" => (upper, true),
                            _ => (upper[2..].to_owned(), false),
                        };
                        let flag = match flag.as_str() {
                            "SEEN" => "\\Seen",
                            "DELETED" => "\\Deleted",
                            "DRAFT" => "\\Draft",
                            "FLAGGED" => "\\Flagged",
                            "ANSWERED" => "\\Answered",
                            _ => return Err(ParseError::invalid("Unsupported search key")),
                        };
                        Ok(SearchKey::Flag {
                            flag: flag.to_owned(),
                            present,
                        })
                    }
                    "NOT" => {
                        let key = self.search_key(depth + 1, terms)?;
                        Ok(SearchKey::Not(Box::new(key)))
                    }
                    "OR" => {
                        let left = self.search_key(depth + 1, terms)?;
                        let right = self.search_key(depth + 1, terms)?;
                        Ok(SearchKey::Or(Box::new(left), Box::new(right)))
                    }
                    "UID" => {
                        let set = self.sequence_set()?;
                        Ok(SearchKey::Uid(set))
                    }
                    "HEADER" => {
                        let field = self.atom()?.to_owned();
                        validate_header_field(&field)?;
                        let needle = self.search_string()?;
                        Ok(SearchKey::Header {
                            field: field.to_ascii_uppercase(),
                            needle,
                        })
                    }
                    "FROM" | "TO" | "CC" | "BCC" | "SUBJECT" => Ok(SearchKey::Header {
                        field: upper,
                        needle: self.search_string()?,
                    }),
                    "BODY" | "TEXT" => Ok(SearchKey::Body {
                        needle: self.search_string()?,
                        whole: upper == "TEXT",
                    }),
                    "BEFORE" | "ON" | "SINCE" | "SENTBEFORE" | "SENTON" | "SENTSINCE" => {
                        let value = String::from_utf8(self.astring()?)
                            .map_err(|_| ParseError::invalid("Invalid search date"))?;
                        let day = search_day(&value)
                            .ok_or_else(|| ParseError::invalid("Invalid search date"))?;
                        let sent = upper.starts_with("SENT");
                        let (order, inclusive) = match upper.trim_start_matches("SENT") {
                            "BEFORE" => (std::cmp::Ordering::Less, false),
                            "ON" => (std::cmp::Ordering::Equal, true),
                            _ => (std::cmp::Ordering::Greater, true),
                        };
                        Ok(SearchKey::Date {
                            sent,
                            order,
                            day,
                            inclusive,
                        })
                    }
                    "LARGER" | "SMALLER" => {
                        let bytes = self
                            .atom()?
                            .parse()
                            .map_err(|_| ParseError::invalid("Invalid search size"))?;
                        Ok(SearchKey::Size {
                            larger: upper == "LARGER",
                            bytes,
                        })
                    }
                    "KEYWORD" | "UNKEYWORD" => {
                        let flag = self.atom()?.to_owned();
                        Ok(SearchKey::Flag {
                            flag,
                            present: upper == "KEYWORD",
                        })
                    }
                    "OLD" => Ok(SearchKey::All),
                    "NEW" | "RECENT" => Ok(SearchKey::Nothing),
                    // RFC 5257 4.8: `ANNOTATION entry-match att-search value`.
                    "ANNOTATION" => {
                        let entry = String::from_utf8(self.astring()?)
                            .ok()
                            .filter(|entry| valid_entry_pattern(entry))
                            .ok_or_else(|| ParseError::invalid("Invalid annotation entry"))?;
                        let shared = match self.astring()?.as_slice() {
                            b"value" => None,
                            b"value.priv" => Some(false),
                            b"value.shared" => Some(true),
                            _ => {
                                return Err(ParseError::invalid(
                                    "Invalid annotation search attribute",
                                ));
                            }
                        };
                        Ok(SearchKey::Annotation {
                            entry,
                            shared,
                            needle: self.search_string()?,
                        })
                    }
                    "MODSEQ" => {
                        // An entry name and type may precede the value; one
                        // mod-sequence per message covers every entry.
                        if let Some(Token::String(_)) = self.peek() {
                            self.next();
                            match self.atom()?.to_ascii_lowercase().as_str() {
                                "priv" | "shared" | "all" => {}
                                _ => return Err(ParseError::invalid("Invalid entry type")),
                            }
                        }
                        Ok(SearchKey::Modseq(self.modseq_value(true)?))
                    }
                    "$" => Ok(SearchKey::Sequence(SequenceSet::saved())),
                    _ => {
                        if looks_like_sequence_set(atom) {
                            Ok(SearchKey::Sequence(parse_sequence_set(
                                atom,
                                self.limits.max_sequence_ranges,
                            )?))
                        } else {
                            Err(ParseError::invalid("Unsupported search key"))
                        }
                    }
                }
            }
            _ => Err(ParseError::invalid("Invalid search criteria")),
        }
    }
}

/// Day number of an IMAP search date (`1-Feb-1994`), an INTERNALDATE date
/// part (`07-Feb-2024`) or an RFC 5322 Date (`Wed, 7 Feb 2024 12:00 +0000`);
/// time and zone are ignored, as RFC 3501 asks.
pub(crate) fn search_day(value: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let value = value.trim().trim_matches('"');
    let value = value.split_once(',').map_or(value, |(_, rest)| rest);
    let mut parts = value
        .split(|c: char| c == '-' || c.is_whitespace())
        .filter(|p| !p.is_empty());
    let day: i64 = parts.next()?.parse().ok()?;
    let month = parts.next()?.to_ascii_lowercase();
    let month = MONTHS.iter().position(|m| month.starts_with(m))? as i64 + 1;
    let year: i64 = parts.next()?.parse().ok()?;
    let year = if (0..=49).contains(&year) {
        year + 2000
    } else if (50..=99).contains(&year) {
        year + 1900
    } else {
        year
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=month_days).contains(&day) || !(1..=9999).contains(&year) {
        return None;
    }
    // Days from civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    Some(era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy)
}

/// `dd-Mon-yyyy hh:mm:ss +zzzz` (IMAP date-time, the day may be
/// space-padded) as a point in time.
pub(crate) fn parse_internal_date(value: &str) -> Option<std::time::SystemTime> {
    let (date, rest) = value.trim().split_once(' ')?;
    let (time, zone) = rest.trim().split_once(' ')?;
    let day = search_day(date)? - 719_468; // days since 1970-01-01
    let parts: Vec<i64> = time
        .split(':')
        .map(|p| {
            (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .then(|| p.parse().ok())
                .flatten()
        })
        .collect::<Option<_>>()?;
    let [h, m, s] = parts[..] else { return None };
    let sign = match zone.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let zone: i64 = zone
        .get(1..)
        .filter(|z| z.len() == 4 && z.bytes().all(|b| b.is_ascii_digit()))?
        .parse()
        .ok()?;
    if h > 23 || m > 59 || s > 60 || zone % 100 > 59 {
        return None;
    }
    let seconds =
        day * 86_400 + h * 3600 + m * 60 + s - sign * ((zone / 100) * 3600 + (zone % 100) * 60);
    u64::try_from(seconds)
        .ok()
        .map(|s| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s))
}

fn looks_like_sequence_set(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'*' | b':' | b','))
        && value
            .bytes()
            .any(|byte| byte.is_ascii_digit() || byte == b'*')
}

fn parse_sequence_set(value: &str, max_ranges: usize) -> Result<SequenceSet, ParseError> {
    if value.is_empty() {
        return Err(ParseError::invalid("Invalid sequence set"));
    }
    let mut ranges = Vec::new();
    for part in value.split(',') {
        if part.is_empty() || ranges.len() >= max_ranges {
            return Err(ParseError::invalid("Invalid sequence set"));
        }
        let mut bounds = part.split(':');
        let from = parse_sequence_value(bounds.next().unwrap_or_default())?;
        let to = match bounds.next() {
            Some(value) => parse_sequence_value(value)?,
            None => from,
        };
        if bounds.next().is_some() {
            return Err(ParseError::invalid("Invalid sequence set"));
        }
        ranges.push(SequenceRange { from, to });
    }
    Ok(SequenceSet {
        ranges,
        resolved: std::cell::RefCell::new(None),
        saved: false,
    })
}

fn parse_sequence_value(value: &str) -> Result<SequenceValue, ParseError> {
    if value == "*" {
        return Ok(SequenceValue::Star);
    }
    if value.is_empty() || value.len() > 10 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ParseError::invalid("Invalid sequence number"));
    }
    let number = value
        .parse::<u32>()
        .map_err(|_| ParseError::invalid("Invalid sequence number"))?;
    if number == 0 {
        return Err(ParseError::invalid("Invalid sequence number"));
    }
    Ok(SequenceValue::Number(number))
}

impl<'a> Cursor<'a> {
    fn parse_flags(&mut self) -> Result<Vec<String>, ParseError> {
        self.expect_lparen()?;
        let mut flags = Vec::new();
        while !self.peek_rparen() {
            let atom = self.atom()?;
            let flag = canonical_flag(atom, self.limits)?;
            if !flags
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&flag))
            {
                flags.push(flag);
            }
            if flags.len() > self.limits.max_flags {
                return Err(ParseError::invalid("Too many flags"));
            }
            if self.peek().is_none() {
                return Err(ParseError::invalid("Unterminated flag list"));
            }
        }
        self.next();
        Ok(flags)
    }
}

fn canonical_flag(value: &str, limits: &ImapLimits) -> Result<String, ParseError> {
    if value.is_empty() || value.len() > limits.max_flag_bytes {
        return Err(ParseError::invalid("Invalid flag"));
    }
    if let Some(system) = value.strip_prefix('\\') {
        let canonical = match system.to_ascii_lowercase().as_str() {
            "answered" => "\\Answered",
            "flagged" => "\\Flagged",
            "deleted" => "\\Deleted",
            "seen" => "\\Seen",
            "draft" => "\\Draft",
            // \Recent is server-managed and cannot be stored by a client.
            "recent" => return Err(ParseError::invalid("Invalid flag")),
            _ => return Err(ParseError::invalid("Invalid flag")),
        };
        return Ok(canonical.to_owned());
    }
    // The store's own rule: a keyword it would not keep must not get an OK.
    if !crate::maildir_mailbox::valid_keyword(value) {
        return Err(ParseError::invalid("Invalid flag"));
    }
    Ok(value.to_owned())
}

fn parse_body_fetch_item(atom: &str, limits: &ImapLimits) -> Result<FetchItem, ParseError> {
    let (peek, rest) = if let Some(rest) = strip_prefix_ci(atom, "BODY.PEEK") {
        (true, rest)
    } else if let Some(rest) = strip_prefix_ci(atom, "BODY") {
        (false, rest)
    } else {
        return Err(ParseError::invalid("Unsupported fetch item"));
    };
    let rest = rest
        .strip_prefix('[')
        .ok_or_else(|| ParseError::invalid("Invalid fetch section"))?;
    let close = rest
        .find(']')
        .ok_or_else(|| ParseError::invalid("Invalid fetch section"))?;
    let inside = &rest[..close];
    let after = &rest[close + 1..];
    let partial = if after.is_empty() {
        None
    } else {
        Some(parse_partial(after, limits)?)
    };
    let (part, section) = parse_part_section(inside, limits)?;
    Ok(FetchItem::Body {
        peek,
        part,
        section,
        partial,
    })
}

/// `BINARY[1.2]<0.100>`, `BINARY.PEEK[...]`, `BINARY.SIZE[...]`: only part
/// numbers may name the section (RFC 3516 4.1).
fn parse_binary_fetch_item(atom: &str, limits: &ImapLimits) -> Result<FetchItem, ParseError> {
    let (peek, size, rest) = if let Some(rest) = strip_prefix_ci(atom, "BINARY.PEEK[") {
        (true, false, rest)
    } else if let Some(rest) = strip_prefix_ci(atom, "BINARY.SIZE[") {
        (true, true, rest)
    } else if let Some(rest) = strip_prefix_ci(atom, "BINARY[") {
        (false, false, rest)
    } else {
        return Err(ParseError::invalid("Unsupported fetch item"));
    };
    let (inside, after) = rest
        .split_once(']')
        .ok_or_else(|| ParseError::invalid("Invalid fetch section"))?;
    let partial = match after {
        "" => None,
        _ if size => return Err(ParseError::invalid("Invalid fetch section")),
        after => Some(parse_partial(after, limits)?),
    };
    let (part, section) = parse_part_section(inside, limits)?;
    if section != Section::Full {
        return Err(ParseError::invalid("Invalid BINARY section"));
    }
    Ok(FetchItem::Binary {
        peek,
        size,
        part,
        partial,
    })
}

fn strip_prefix_ci<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &value[prefix.len()..])
}

fn parse_partial(value: &str, limits: &ImapLimits) -> Result<Partial, ParseError> {
    let inner = value
        .strip_prefix('<')
        .and_then(|value| value.strip_suffix('>'))
        .ok_or_else(|| ParseError::invalid("Invalid partial fetch"))?;
    let (start, count) = inner
        .split_once('.')
        .ok_or_else(|| ParseError::invalid("Invalid partial fetch"))?;
    if start.is_empty()
        || count.is_empty()
        || start.len() > 10
        || count.len() > 10
        || !start.bytes().all(|byte| byte.is_ascii_digit())
        || !count.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(ParseError::invalid("Invalid partial fetch"));
    }
    let start = start
        .parse::<usize>()
        .map_err(|_| ParseError::invalid("Invalid partial fetch"))?;
    let count = count
        .parse::<usize>()
        .map_err(|_| ParseError::invalid("Invalid partial fetch"))?;
    if count > limits.max_literal_bytes {
        return Err(ParseError::invalid("Partial fetch too large"));
    }
    Ok(Partial { start, count })
}

/// `2.1.HEADER` -> (`[2, 1]`, Header); `3` -> (`[3]`, Full); `TEXT` -> (`[]`, Text).
fn parse_part_section(
    inside: &str,
    limits: &ImapLimits,
) -> Result<(Vec<u32>, Section), ParseError> {
    let mut rest = inside.trim();
    let mut part = Vec::new();
    loop {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            break;
        }
        let number = rest[..digits]
            .parse::<u32>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| ParseError::invalid("Invalid body part number"))?;
        part.push(number);
        if part.len() > 16 {
            return Err(ParseError::invalid("Body part path too deep"));
        }
        rest = &rest[digits..];
        match rest.strip_prefix('.') {
            Some(after) => rest = after,
            None if rest.is_empty() => return Ok((part, Section::Full)),
            None => return Err(ParseError::invalid("Invalid fetch section")),
        }
    }
    if !part.is_empty() && rest.eq_ignore_ascii_case("MIME") {
        return Ok((part, Section::Mime));
    }
    if !part.is_empty() && rest.is_empty() {
        return Err(ParseError::invalid("Invalid fetch section"));
    }
    Ok((part, parse_section(rest, limits)?))
}

fn parse_section(inside: &str, limits: &ImapLimits) -> Result<Section, ParseError> {
    let inside = inside.trim();
    if inside.is_empty() {
        return Ok(Section::Full);
    }
    let upper = inside.to_ascii_uppercase();
    if upper == "HEADER" {
        return Ok(Section::Header);
    }
    if upper == "TEXT" {
        return Ok(Section::Text);
    }
    for (prefix, invert) in [("HEADER.FIELDS.NOT", true), ("HEADER.FIELDS", false)] {
        if let Some(rest) = strip_prefix_ci(inside, prefix) {
            let rest = rest.trim();
            let fields = rest
                .strip_prefix('(')
                .and_then(|value| value.strip_suffix(')'))
                .ok_or_else(|| ParseError::invalid("Invalid header field list"))?;
            let mut fields_out = Vec::new();
            for field in parse_header_field_list(fields)? {
                validate_header_field(&field)?;
                let field = field.to_ascii_uppercase();
                if !fields_out
                    .iter()
                    .any(|existing: &String| existing.eq_ignore_ascii_case(&field))
                {
                    fields_out.push(field);
                }
                if fields_out.len() > limits.max_header_fields {
                    return Err(ParseError::invalid("Too many header fields"));
                }
            }
            if fields_out.is_empty() {
                return Err(ParseError::invalid("Empty header field list"));
            }
            return Ok(Section::HeaderFields {
                fields: fields_out,
                invert,
            });
        }
    }
    Err(ParseError::invalid("Unsupported fetch section"))
}

fn parse_header_field_list(raw: &str) -> Result<Vec<String>, ParseError> {
    let mut fields = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            i += 1;
            let mut value = Vec::new();
            let mut closed = false;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => {
                        i += 1;
                        closed = true;
                        break;
                    }
                    b'\\' => {
                        i += 1;
                        let Some(&escaped) = bytes.get(i) else {
                            return Err(ParseError::invalid("Invalid header field"));
                        };
                        if !matches!(escaped, b'"' | b'\\') {
                            return Err(ParseError::invalid("Invalid header field"));
                        }
                        value.push(escaped);
                        i += 1;
                    }
                    b => {
                        value.push(b);
                        i += 1;
                    }
                }
            }
            if !closed {
                return Err(ParseError::invalid("Invalid header field"));
            }
            let s = String::from_utf8(value)
                .map_err(|_| ParseError::invalid("Invalid header field"))?;
            fields.push(s);
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            fields.push(raw[start..i].to_owned());
        }
    }
    Ok(fields)
}

fn validate_header_field(field: &str) -> Result<(), ParseError> {
    if field.is_empty()
        || field.len() > 64
        || !field
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b':' | b'(' | b')' | b'"'))
    {
        return Err(ParseError::invalid("Invalid header field"));
    }
    Ok(())
}

fn header_lines(header: &[u8]) -> impl Iterator<Item = &[u8]> {
    header
        .split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
}

fn header_field_name(line: &[u8]) -> Option<&str> {
    let colon = line.iter().position(|byte| *byte == b':')?;
    let name = &line[..colon];
    if name.is_empty()
        || !name
            .iter()
            .all(|byte| byte.is_ascii_graphic() && *byte != b':')
    {
        return None;
    }
    std::str::from_utf8(name).ok()
}

fn extract_header_fields(header: &[u8], fields: &[String], invert: bool) -> Vec<u8> {
    let mut output = Vec::new();
    let mut selected = false;
    for line in header_lines(header) {
        if line.is_empty() {
            continue;
        }
        let continuation = line
            .first()
            .is_some_and(|byte| *byte == b' ' || *byte == b'\t');
        if !continuation {
            selected = match header_field_name(line) {
                Some(name) => {
                    let listed = fields.iter().any(|field| field.eq_ignore_ascii_case(name));
                    if invert { !listed } else { listed }
                }
                None => false,
            };
        }
        if selected {
            output.extend_from_slice(line);
            output.extend_from_slice(b"\r\n");
        }
    }
    output
}

fn same_mailbox(a: &str, b: &str) -> bool {
    a == b || (a.eq_ignore_ascii_case("INBOX") && b.eq_ignore_ascii_case("INBOX"))
}

fn canonical_inbox(name: String) -> String {
    if name.eq_ignore_ascii_case("INBOX") {
        "INBOX".to_owned()
    } else {
        name
    }
}

#[derive(Debug)]
struct SelectedMailbox {
    name: String,
    read_only: bool,
    /// The UIDVALIDITY announced at SELECT/EXAMINE.
    uid_validity: u32,
    /// UIDs and flags the client last saw, in message-number order.
    known: Vec<(u32, Vec<String>)>,
    /// [`Mailbox::change_token`] when `known` was last brought up to date.
    change_token: Option<Vec<std::time::SystemTime>>,
    /// Selected with `(ANNOTATE)`: other sessions' annotation changes are
    /// reported (RFC 5257 4.4).
    annotate: bool,
}

/// What a command needs of [`SelectedMailbox`] while it borrows the session.
struct SelectedRef {
    name: String,
    read_only: bool,
}

struct PendingAuthentication {
    tag: String,
}

/// One bounded protocol session. Bytes in, complete responses out.
pub struct ImapSession<M: Mailbox, A: Authenticator> {
    limits: ImapLimits,
    decoder: CommandDecoder,
    mailbox: M,
    authenticator: A,
    state: SessionState,
    selected: Option<SelectedMailbox>,
    /// The selected mailbox was found recreated; the BYE is still to be sent.
    recreated: bool,
    /// Tag of a running IDLE; input then only ends it with DONE.
    idling: Option<String>,
    idle_line: Vec<u8>,
    pending_auth: Option<PendingAuthentication>,
    auth_failures: u32,
    user: Option<String>,
    /// `user@domain` as the passdb verified it: the learning-cap key.
    account: Option<String>,
    secure: bool,
    require_tls: bool,
    starttls_available: bool,
    starttls_pending: bool,
    defer_auth: bool,
    deferred_login: Option<DeferredLogin>,
    /// A deferred login awaits its passdb result; later input stays buffered.
    auth_in_flight: bool,
    /// receive() stopped decoding pipelined commands at the response budget;
    /// the listener writes what it has and calls receive(&[]) to resume.
    output_paused: bool,
    /// A FETCH that reached the response budget continues from here on the
    /// next receive(&[]), after the listener wrote what it had.
    pending_fetch: Option<PendingFetch>,
    stats: Option<std::sync::Arc<crate::dovecot_stats::DovecotStats>>,
    learner: Option<crate::spam_learn::Learner>,
    /// The last folder listing, reused while the folder's change token is
    /// unchanged: a 43k-message folder took ~0.5 s to list on every command.
    snapshot_cache: std::sync::Mutex<Option<SnapshotCache>>,
    /// A CONDSTORE enabling command was issued: FETCH responses carry MODSEQ.
    condstore: bool,
    /// ENABLE QRESYNC: VANISHED replaces EXPUNGE.
    qresync: bool,
    /// ENABLE IMAP4rev2 (RFC 9051): ESEARCH, LIST on SELECT, no RECENT.
    rev2: bool,
    /// ENABLE UTF8=ACCEPT or IMAP4rev2: mailbox names are UTF-8 on the wire.
    utf8: bool,
    /// SEARCHRES (RFC 5182): UIDs of the last SEARCH RETURN (SAVE).
    saved_search: Vec<u32>,
    /// COMPRESS DEFLATE answered OK; the listener starts compressing.
    compress_pending: bool,
    compressed: bool,
    /// NOTIFY SET in effect (RFC 5465).
    notify: Option<NotifyState>,
    /// The delivery Sieve scripts, for the NOTIFY INBOXES filter.
    sieve: Option<std::sync::Arc<crate::sieve_store::SieveLibrary>>,
    /// SEARCH/SORT RETURN (UPDATE) results kept current (CONTEXT=SEARCH,
    /// CONTEXT=SORT).
    contexts: Vec<SearchContext>,
    /// Annotation change counters last seen, while annotation changes are
    /// reported (SELECT (ANNOTATE), NOTIFY AnnotationChange).
    annotation_seen: Option<crate::imap_annotate::Versions>,
    annotation_watermark: Option<(i64, i64)>,
    /// Set by the listener on disconnect/timeout to abort running SEARCH loops.
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

type MetadataCacheEntry = (Option<std::time::SystemTime>, BTreeMap<String, Vec<u8>>);

/// A NOTIFY SET and what the client was last told, to report differences.
struct NotifyState {
    set: NotifySet,
    /// Mailbox names in the scope of MailboxName groups, with the
    /// UIDVALIDITY taken when each entered it (to tell a rename by another
    /// session from a delete and a create: OLDNAME, RFC 5465 5.4).
    names: BTreeMap<String, Option<u32>>,
    subscriptions: BTreeSet<String>,
    /// Last STATUS line sent (or baseline) per watched mailbox, with the
    /// change token it was taken at.
    status: BTreeMap<String, (Option<Vec<std::time::SystemTime>>, Vec<u8>)>,
    /// Annotations per mailbox (`None`: server) for the metadata events,
    /// gated by file modification timestamp.
    metadata: BTreeMap<Option<String>, MetadataCacheEntry>,
}

struct SnapshotCache {
    mailbox: String,
    token: Vec<std::time::SystemTime>,
    snapshot: std::sync::Arc<MailboxSnapshot>,
}

/// One login waiting for an asynchronous passdb decision.
pub struct DeferredLogin {
    tag: String,
    username: String,
    password: zeroize::Zeroizing<Vec<u8>>,
    completion: &'static str,
}

impl DeferredLogin {
    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &[u8] {
        &self.password
    }
}

impl std::fmt::Debug for DeferredLogin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeferredLogin")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Result supplied by the listener after an asynchronous passdb lookup.
pub enum DeferredLoginResult {
    Approved(AuthenticatedUser),
    Rejected,
    Unavailable,
    /// Valid login, but the user has too many connections from this IP.
    TooManyConnections,
}

impl<M: Mailbox, A: Authenticator> ImapSession<M, A> {
    pub fn new(mailbox: M, authenticator: A, limits: ImapLimits) -> Result<Self, ImapError> {
        limits.validate()?;
        Ok(Self {
            limits,
            decoder: CommandDecoder::default(),
            mailbox,
            authenticator,
            state: SessionState::NotAuthenticated,
            selected: None,
            recreated: false,
            idling: None,
            idle_line: Vec::new(),
            pending_auth: None,
            auth_failures: 0,
            user: None,
            account: None,
            secure: false,
            require_tls: false,
            starttls_available: false,
            starttls_pending: false,
            defer_auth: false,
            deferred_login: None,
            auth_in_flight: false,
            output_paused: false,
            pending_fetch: None,
            stats: None,
            learner: None,
            sieve: None,
            contexts: Vec::new(),
            annotation_seen: None,
            annotation_watermark: None,
            cancel: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            snapshot_cache: std::sync::Mutex::new(None),
            condstore: false,
            qresync: false,
            rev2: false,
            utf8: false,
            saved_search: Vec::new(),
            compress_pending: false,
            compressed: false,
            notify: None,
        })
    }

    /// Flag shared with the session listener so disconnects cancel in-flight SEARCH.
    pub fn cancel_flag(&self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        self.cancel.clone()
    }

    /// Train the spam filter when the user moves mail into or out of Junk.
    /// The Sieve scripts delivery runs, so NOTIFY INBOXES knows which
    /// folders mail is filed into.
    pub fn with_sieve(
        mut self,
        sieve: Option<std::sync::Arc<crate::sieve_store::SieveLibrary>>,
    ) -> Self {
        self.sieve = sieve;
        self
    }

    pub fn with_learner(mut self, learner: Option<crate::spam_learn::Learner>) -> Self {
        self.learner = learner;
        self
    }

    /// Attach the shared service statistics.
    pub fn with_stats(mut self, stats: std::sync::Arc<crate::dovecot_stats::DovecotStats>) -> Self {
        self.stats = Some(stats);
        self
    }

    fn record_login(&self, outcome: crate::dovecot_stats::AuthOutcome) {
        if let Some(stats) = &self.stats {
            stats.record_login(crate::dovecot_stats::Service::Imap, outcome);
        }
    }

    /// Let the listener authenticate asynchronously. LOGIN/AUTHENTICATE stop
    /// after validation and surface a [`DeferredLogin`] instead of calling the
    /// in-process authenticator.
    pub fn with_deferred_auth(mut self, deferred: bool) -> Self {
        self.defer_auth = deferred;
        self
    }

    /// True once the connection is inside TLS.
    pub fn is_secure(&self) -> bool {
        self.secure
    }

    /// Apply the connection's transport policy. `secure` is true once the
    /// connection is inside TLS; with `require_tls`, LOGIN and AUTHENTICATE
    /// are refused outside TLS with `NO [PRIVACYREQUIRED]`.
    pub fn with_tls_policy(mut self, secure: bool, require_tls: bool) -> Self {
        self.secure = secure;
        self.require_tls = require_tls;
        self
    }

    /// Advertise STARTTLS on a plaintext connection.
    pub fn with_starttls(mut self, available: bool) -> Self {
        self.starttls_available = available;
        self
    }

    /// True once the session emitted a successful STARTTLS reply and must be
    /// handed back to the listener for the handshake. Any bytes after the
    /// command in the same read are discarded.
    pub fn take_starttls(&mut self) -> bool {
        std::mem::take(&mut self.starttls_pending)
    }

    /// Mark the upgraded transport secure after a completed handshake.
    pub fn tls_established(&mut self) {
        self.secure = true;
        self.starttls_available = false;
        self.starttls_pending = false;
    }

    /// True once after a successful COMPRESS DEFLATE: everything the
    /// listener reads and writes from now on is raw deflate (RFC 4978).
    /// Pipelined bytes after the command were discarded (the client must
    /// wait for the reply).
    pub fn take_compress(&mut self) -> bool {
        std::mem::take(&mut self.compress_pending)
    }

    /// True once when receive() paused at the response budget with pipelined
    /// input left; call receive(&[]) after writing to continue.
    pub fn take_output_paused(&mut self) -> bool {
        std::mem::take(&mut self.output_paused)
    }

    /// Take the login that is waiting for an asynchronous passdb decision.
    pub fn take_deferred_login(&mut self) -> Option<DeferredLogin> {
        self.deferred_login.take()
    }

    /// Bind a per-login home override before the mailbox is activated.
    pub fn set_home_override(
        &mut self,
        user: &AuthenticatedUser,
        home: Option<&std::path::Path>,
    ) -> Result<(), MailboxError> {
        self.mailbox.set_home_override(user, home)
    }

    /// Mailboxes shared with the user, before the mailbox is activated.
    pub fn set_shared_mailboxes(&mut self, addresses: Vec<String>) {
        self.mailbox.set_shared(addresses);
    }

    /// Apply the listener's passdb decision to the taken pending login, then
    /// resume commands pipelined behind it. The resumed input may surface the
    /// next deferred login.
    pub fn complete_deferred_login(
        &mut self,
        pending: DeferredLogin,
        result: DeferredLoginResult,
    ) -> Vec<Vec<u8>> {
        let mut responses = self.apply_deferred_login(pending, result);
        self.auth_in_flight = false;
        responses.extend(self.receive(&[]));
        responses
    }

    fn apply_deferred_login(
        &mut self,
        pending: DeferredLogin,
        result: DeferredLoginResult,
    ) -> Vec<Vec<u8>> {
        self.deferred_login = None;
        if self.state != SessionState::NotAuthenticated {
            return vec![tagged_bad(&pending.tag, "Invalid authentication state")];
        }
        match result {
            DeferredLoginResult::Approved(user) => {
                if self.mailbox.activate(&user).is_err() {
                    self.record_login(crate::dovecot_stats::AuthOutcome::Unavailable);
                    self.auth_failures = self.auth_failures.saturating_add(1);
                    return vec![tagged_no(
                        &pending.tag,
                        "[UNAVAILABLE] Mailbox is unavailable",
                    )];
                }
                self.record_login(crate::dovecot_stats::AuthOutcome::Success);
                self.account = Some(account_name(&user));
                self.user = Some(user.username);
                self.state = SessionState::Authenticated;
                vec![tagged_ok(
                    &pending.tag,
                    &format!("{} completed", pending.completion),
                )]
            }
            DeferredLoginResult::Rejected => {
                self.record_login(crate::dovecot_stats::AuthOutcome::Failure);
                self.authentication_failure(&pending.tag)
            }
            DeferredLoginResult::Unavailable => {
                self.record_login(crate::dovecot_stats::AuthOutcome::Unavailable);
                self.auth_failures = self.auth_failures.saturating_add(1);
                vec![tagged_no(
                    &pending.tag,
                    "[UNAVAILABLE] Authentication temporarily unavailable",
                )]
            }
            DeferredLoginResult::TooManyConnections => {
                self.record_login(crate::dovecot_stats::AuthOutcome::Unavailable);
                vec![tagged_no(
                    &pending.tag,
                    "[LIMIT] Too many connections for this user from your address",
                )]
            }
        }
    }

    fn cleartext_auth_refused(&self) -> bool {
        self.require_tls && !self.secure
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    pub fn authenticated_user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    /// Initial server greeting. A listener should write this before feeding
    /// client bytes into [`Self::receive`].
    pub fn greeting(&self) -> Vec<u8> {
        format!(
            "* OK [CAPABILITY {}] rmail IMAP4rev1 ready\r\n",
            self.capabilities()
        )
        .into_bytes()
    }

    /// The CAPABILITY list for the current state. Storage extensions are
    /// offered only when the backend implements them.
    fn capabilities(&self) -> String {
        let mut out = String::from("IMAP4rev1 IMAP4rev2");
        if self.starttls_available && !self.secure {
            out.push_str(" STARTTLS");
        }
        if self.state == SessionState::NotAuthenticated {
            if !self.cleartext_auth_refused() {
                out.push_str(" AUTH=PLAIN SASL-IR");
            }
            // Pre-login literals stay bounded (PRE_AUTH_LITERAL_BYTES).
            out.push_str(" LITERAL+");
            return out;
        }
        out.push(' ');
        out.push_str(AUTHENTICATED_CAPABILITIES);
        if !self.compressed {
            out.push_str(" COMPRESS=DEFLATE");
        }
        let extensions = self.mailbox.extensions();
        if extensions.quota {
            out.push_str(" QUOTA QUOTA=RES-STORAGE");
        }
        if extensions.condstore {
            out.push_str(" CONDSTORE QRESYNC");
        }
        if extensions.metadata {
            out.push_str(" METADATA");
        }
        if extensions.annotate {
            out.push_str(" ANNOTATE-EXPERIMENT-1");
        }
        if extensions.acl {
            out.push_str(" ACL RIGHTS=texk");
        }
        out
    }

    /// Feed arbitrary chunks of client bytes and receive complete response
    /// units. Each element is one CRLF-terminated response (CAPABILITY/FETCH
    /// literals make a unit longer than one line).
    pub fn receive(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        if self.state == SessionState::Logout {
            return Vec::new();
        }
        let mut responses = Vec::new();
        let mut chunk = std::borrow::Cow::Borrowed(bytes);
        'receive: loop {
            let mut bytes = &chunk[..];
            if let Some(tag) = self.idling.clone() {
                // During IDLE only "DONE" is valid; it ends the command.
                let Some(end) = bytes.iter().position(|b| *b == b'\n') else {
                    if self.idle_line.len() + bytes.len() > 1024 {
                        self.idling = None;
                        self.idle_line.clear();
                        responses.push(tagged_bad(&tag, "Expected DONE"));
                        return responses;
                    }
                    self.idle_line.extend_from_slice(bytes);
                    return responses;
                };
                self.idle_line.extend_from_slice(&bytes[..end]);
                let line = std::mem::take(&mut self.idle_line);
                self.idling = None;
                let done = String::from_utf8_lossy(&line)
                    .trim()
                    .eq_ignore_ascii_case("DONE");
                responses.extend(self.mailbox_updates());
                if self.recreated {
                    responses.push(self.bye_recreated());
                    return responses;
                }
                responses.push(if done {
                    tagged_ok(&tag, "IDLE terminated")
                } else {
                    tagged_bad(&tag, "Expected DONE")
                });
                bytes = &bytes[end + 1..];
            }
            self.decoder.push(bytes);
            if let Some(pending) = self.pending_fetch.take() {
                let out = self.fetch_from(pending);
                if self.recreated {
                    responses.push(self.bye_recreated());
                    return responses;
                }
                responses.extend(out);
                if self.pending_fetch.is_some() {
                    self.output_paused = true;
                    return responses;
                }
            }
            let (mut used, mut counted) = (0usize, 0usize);
            loop {
                if self.auth_in_flight {
                    break;
                }
                // Pipelined commands must not pile up more than one command's
                // response budget in memory before the listener writes it out.
                used += responses[counted..].iter().map(Vec::len).sum::<usize>();
                counted = responses.len();
                if used >= self.limits.max_response_bytes {
                    self.output_paused = self.decoder.has_buffered();
                    break;
                }
                let mut limits = self.limits;
                if self.state == SessionState::NotAuthenticated {
                    // Before login only LOGIN/AUTHENTICATE literals make sense:
                    // an anonymous peer gets no message-sized buffer.
                    limits.max_literal_bytes = limits.max_literal_bytes.min(PRE_AUTH_LITERAL_BYTES);
                    // Long UID sets are for signed-in clients only.
                    limits.max_command_line_bytes =
                        limits.max_command_line_bytes.min(PRE_AUTH_LINE_BYTES);
                    // A larger command is refused outright (connection closed)
                    // instead of being read and discarded byte by byte.
                    limits.max_command_bytes = limits
                        .max_command_bytes
                        .min(PRE_AUTH_LITERAL_BYTES + limits.max_command_line_bytes);
                }
                let Some(event) = self.decoder.next(&limits) else {
                    break;
                };
                match event {
                    DecodeEvent::Command(raw) => {
                        let out = self.dispatch(raw);
                        if self.recreated {
                            responses.push(self.bye_recreated());
                            break;
                        }
                        responses.extend(out);
                        if self.idling.is_some() {
                            // Process any pipelined DONE iteratively instead of hanging or recursing.
                            if self.decoder.has_buffered() {
                                chunk = std::borrow::Cow::Owned(self.decoder.take_buffered());
                                continue 'receive;
                            }
                            break;
                        }
                        if self.pending_fetch.is_some() {
                            // The rest of this FETCH goes before any later command.
                            self.output_paused = true;
                            break;
                        }
                        if self.starttls_pending || self.compress_pending {
                            // STARTTLS ends cleartext parsing, COMPRESS plain
                            // parsing; discard pipelined bytes and let the
                            // listener switch the transport.
                            self.decoder.clear();
                            break;
                        }
                        if self.pending_auth.is_some() {
                            self.decoder.enter_sasl();
                        }
                        if self.state == SessionState::Logout {
                            self.decoder.clear();
                            break;
                        }
                    }
                    DecodeEvent::Continuation => {
                        responses.push(b"+ Ready for literal data\r\n".to_vec());
                    }
                    DecodeEvent::Sasl(line) => {
                        responses.extend(self.handle_sasl_line(&line));
                        if self.state == SessionState::Logout {
                            self.decoder.clear();
                            break;
                        }
                    }
                    DecodeEvent::Bad(tag, reason) => {
                        let pending = self.pending_auth.take();
                        let tag =
                            tag.or_else(|| pending.as_ref().map(|pending| pending.tag.clone()));
                        if pending.is_some() {
                            self.auth_failures = self.auth_failures.saturating_add(1);
                        }
                        let tag = tag.unwrap_or_else(|| "*".to_owned());
                        responses.push(tagged_bad(&tag, reason));
                    }
                    DecodeEvent::Fatal(tag, reason) => {
                        responses.push(tagged_bad(tag.as_deref().unwrap_or("*"), reason));
                        responses.push(untagged("BYE Literal exceeds limit"));
                        self.state = SessionState::Logout;
                        self.decoder.clear();
                        break;
                    }
                }
            }
            break;
        }
        responses
    }

    fn dispatch(&mut self, raw: RawCommand) -> Vec<Vec<u8>> {
        let tag_hint = raw.tag.clone();
        match parse_command(raw, &self.limits, self.utf8) {
            Ok(request) => self.execute(request),
            Err(error) => {
                let tag = tag_hint
                    .as_deref()
                    .filter(|tag| tag.len() <= self.limits.max_tag_bytes && syntactic_tag(tag))
                    .unwrap_or("*");
                if error.bad_charset {
                    vec![tagged_no(
                        tag,
                        "[BADCHARSET (US-ASCII UTF-8)] Unsupported charset",
                    )]
                } else {
                    vec![tagged_bad(tag, error.message)]
                }
            }
        }
    }

    fn execute(&mut self, request: CommandRequest) -> Vec<Vec<u8>> {
        let tag = request.tag;
        let mut command = request.command;
        self.resolve_saved(&mut command);
        self.resolve_names(&mut command);
        match command {
            Command::Capability => vec![
                untagged(&format!("CAPABILITY {}", self.capabilities())),
                tagged_ok(&tag, "CAPABILITY completed"),
            ],
            Command::StartTls => {
                if self.secure
                    || self.state != SessionState::NotAuthenticated
                    || self.pending_auth.is_some()
                {
                    return vec![tagged_bad(&tag, "STARTTLS not permitted now")];
                }
                if !self.starttls_available {
                    return vec![tagged_no(&tag, "[UNAVAILABLE] STARTTLS not available")];
                }
                self.starttls_pending = true;
                vec![tagged_ok(&tag, "Begin TLS negotiation now")]
            }
            Command::Noop => {
                let mut out = self.mailbox_updates();
                out.push(tagged_ok(&tag, "NOOP completed"));
                out
            }
            Command::Append {
                mailbox,
                flags,
                date,
                annotations,
                message,
                utf8,
            } => {
                if utf8 && !self.utf8 {
                    return vec![tagged_bad(&tag, "UTF8=ACCEPT is not enabled")];
                }
                if !annotations.is_empty() && !self.mailbox.extensions().annotate {
                    return vec![tagged_bad(&tag, "ANNOTATE is not supported")];
                }
                // BINARY (RFC 3516 4.4): binary bodies are stored as sent
                // (non-BINARY FETCH sends them base64-encoded, see
                // imap_mime::textual); a NUL in a header has no carrier.
                if crate::imap_mime::unencodable_nul(&message) {
                    return vec![tagged_no(
                        &tag,
                        "[UNKNOWN-CTE] NUL is only allowed in a binary body part",
                    )];
                }
                let target = mailbox.clone();
                let out = self.handle_append(tag, mailbox, flags, date, &annotations, message);
                self.notify_refresh_status(&target);
                out
            }
            Command::Unselect => {
                if self.state != SessionState::Selected {
                    return vec![bad_state(&tag)];
                }
                self.deselect();
                vec![tagged_ok(&tag, "UNSELECT completed")]
            }
            Command::CancelUpdate(tags) => {
                if !matches!(
                    self.state,
                    SessionState::Authenticated | SessionState::Selected
                ) {
                    return vec![bad_state(&tag)];
                }
                self.contexts.retain(|context| !tags.contains(&context.tag));
                vec![tagged_ok(&tag, "CANCELUPDATE completed")]
            }
            Command::Compress(mechanism) => {
                if !matches!(
                    self.state,
                    SessionState::Authenticated | SessionState::Selected
                ) {
                    return vec![bad_state(&tag)];
                }
                if self.compressed {
                    return vec![tagged_bad(&tag, "COMPRESS is already active")];
                }
                if mechanism != "DEFLATE" {
                    return vec![tagged_bad(&tag, "Unsupported compression mechanism")];
                }
                self.compressed = true;
                self.compress_pending = true;
                vec![tagged_ok(&tag, "DEFLATE active")]
            }
            Command::Notify(set) => {
                if !matches!(
                    self.state,
                    SessionState::Authenticated | SessionState::Selected
                ) {
                    return vec![bad_state(&tag)];
                }
                self.handle_notify(tag, set)
            }
            Command::Idle => {
                if !matches!(
                    self.state,
                    SessionState::Authenticated | SessionState::Selected
                ) {
                    return vec![bad_state(&tag)];
                }
                let mut out = self.mailbox_updates();
                out.push(b"+ idling\r\n".to_vec());
                self.idling = Some(tag);
                out
            }
            Command::Namespace => {
                if self.state == SessionState::NotAuthenticated {
                    return vec![bad_state(&tag)];
                }
                let separator = self.mailbox.delimiter();
                let delimiter = quote_string(&separator.to_string());
                // Mailboxes shared with the user are "other users" (RFC 2342).
                let other = match self.mailbox.shared_namespace() {
                    Some(prefix) => format!(
                        "(({} {delimiter}))",
                        quote_string(&format!("{prefix}{separator}"))
                    ),
                    None => "NIL".to_owned(),
                };
                vec![
                    untagged(&format!("NAMESPACE ((\"\" {delimiter})) {other} NIL")),
                    tagged_ok(&tag, "NAMESPACE completed"),
                ]
            }
            Command::Id => vec![
                untagged("ID (\"name\" \"rmail\")"),
                tagged_ok(&tag, "ID completed"),
            ],
            Command::Enable(wanted) => {
                if self.state != SessionState::Authenticated {
                    return vec![bad_state(&tag)];
                }
                let condstore = self.mailbox.extensions().condstore;
                let mut enabled = String::from("ENABLED");
                let mut seen: Vec<String> = Vec::new();
                let mut out = Vec::new();
                for name in wanted {
                    match name.as_str() {
                        "CONDSTORE" | "QRESYNC" if condstore => {
                            out.extend(self.enable_condstore());
                            if name == "QRESYNC" {
                                self.qresync = true;
                            }
                        }
                        "IMAP4REV2" => {
                            self.rev2 = true;
                            self.utf8 = true;
                        }
                        "UTF8=ACCEPT" => self.utf8 = true,
                        // Unknown or unsupported extensions are not enabled.
                        _ => continue,
                    }
                    if !seen.contains(&name) {
                        enabled.push(' ');
                        enabled.push_str(&name);
                        seen.push(name);
                    }
                }
                out.push(untagged(&enabled));
                out.push(tagged_ok(&tag, "ENABLE completed"));
                out
            }
            Command::Logout => {
                self.state = SessionState::Logout;
                self.selected = None;
                self.pending_auth = None;
                self.user = None;
                vec![
                    untagged("BYE Logging out"),
                    tagged_ok(&tag, "LOGOUT completed"),
                ]
            }
            Command::Login { username, password } => {
                if self.state != SessionState::NotAuthenticated {
                    return vec![bad_state(&tag)];
                }
                if self.cleartext_auth_refused() {
                    return vec![tagged_no(&tag, "[PRIVACYREQUIRED] TLS required")];
                }
                self.finish_login(&tag, &username, password.0.as_slice(), "LOGIN")
            }
            Command::Authenticate {
                mechanism,
                initial_response,
            } => {
                if self.state != SessionState::NotAuthenticated {
                    return vec![bad_state(&tag)];
                }
                if self.cleartext_auth_refused() {
                    return vec![tagged_no(&tag, "[PRIVACYREQUIRED] TLS required")];
                }
                if !mechanism.eq_ignore_ascii_case("PLAIN") {
                    return vec![tagged_no(
                        &tag,
                        "[UNAVAILABLE] Unsupported authentication mechanism",
                    )];
                }
                match initial_response {
                    Some(response) => self.finish_plain(&tag, &response, "AUTHENTICATE"),
                    None => {
                        self.pending_auth = Some(PendingAuthentication { tag });
                        vec![b"+ \r\n".to_vec()]
                    }
                }
            }
            Command::List {
                reference,
                patterns,
                subscribed,
                options,
            } => {
                if !matches!(
                    self.state,
                    SessionState::Authenticated | SessionState::Selected
                ) {
                    return vec![bad_state(&tag)];
                }
                self.handle_list(tag, reference, patterns, subscribed, options)
            }
            Command::Select {
                mailbox,
                read_only,
                condstore,
                qresync,
                annotate,
            } => {
                if annotate && !self.mailbox.extensions().annotate {
                    return vec![tagged_bad(&tag, "ANNOTATE is not supported")];
                }
                if !matches!(
                    self.state,
                    SessionState::Authenticated | SessionState::Selected
                ) {
                    return vec![bad_state(&tag)];
                }
                if (condstore || qresync.is_some()) && !self.mailbox.extensions().condstore {
                    return vec![tagged_bad(&tag, "CONDSTORE is not supported")];
                }
                // RFC 7162 3.2.5: QRESYNC parameters need ENABLE QRESYNC first.
                if qresync.is_some() && !self.qresync {
                    return vec![tagged_bad(&tag, "QRESYNC is not enabled")];
                }
                if condstore {
                    // The SELECT response carries HIGHESTMODSEQ itself.
                    self.condstore = true;
                }
                // A shared mailbox opens read-only, as with EXAMINE.
                let read_only = read_only || self.mailbox.read_only(&mailbox);
                let ok = format!("{tag} OK");
                let out = self.handle_select(tag, mailbox, read_only, qresync);
                if out
                    .last()
                    .is_some_and(|line| line.starts_with(ok.as_bytes()))
                {
                    if let Some(selected) = self.selected.as_mut() {
                        selected.annotate = annotate;
                    }
                    self.annotation_rebaseline();
                }
                out
            }
            Command::Status { mailbox, items } => {
                if !matches!(
                    self.state,
                    SessionState::Authenticated | SessionState::Selected
                ) {
                    return vec![bad_state(&tag)];
                }
                self.handle_status(tag, mailbox, items)
            }
            Command::Fetch {
                uid,
                set,
                items,
                changed_since,
                vanished,
            } => {
                if self.state != SessionState::Selected {
                    return vec![bad_state(&tag)];
                }
                let modseq = changed_since.is_some() || items.contains(&FetchItem::Modseq);
                if modseq && !self.mailbox.extensions().condstore {
                    return vec![tagged_bad(&tag, "CONDSTORE is not supported")];
                }
                if vanished && !self.qresync {
                    return vec![tagged_bad(&tag, "QRESYNC is not enabled")];
                }
                if !self.mailbox.extensions().annotate
                    && items
                        .iter()
                        .any(|item| matches!(item, FetchItem::Annotation { .. }))
                {
                    return vec![tagged_bad(&tag, "ANNOTATE is not supported")];
                }
                let mut out = if modseq {
                    self.enable_condstore()
                } else {
                    Vec::new()
                };
                out.extend(self.fetch_from(PendingFetch {
                    tag,
                    uid,
                    set,
                    items,
                    changed_since,
                    vanished,
                    after: 0,
                    oversize: false,
                    resumable: true,
                }));
                out
            }
            Command::Store {
                uid,
                set,
                update,
                silent,
                unchanged_since,
            } => {
                if self.state != SessionState::Selected {
                    return vec![bad_state(&tag)];
                }
                let mut out = Vec::new();
                if unchanged_since.is_some() {
                    if !self.mailbox.extensions().condstore {
                        return vec![tagged_bad(&tag, "CONDSTORE is not supported")];
                    }
                    out.extend(self.enable_condstore());
                }
                out.extend(self.handle_store(tag, uid, set, update, silent, unchanged_since));
                out
            }
            Command::StoreAnnotation { uid, set, writes } => {
                if self.state != SessionState::Selected {
                    return vec![bad_state(&tag)];
                }
                if !self.mailbox.extensions().annotate {
                    return vec![tagged_bad(&tag, "ANNOTATE is not supported")];
                }
                self.handle_store_annotation(tag, uid, set, writes)
            }
            Command::Expunge { uid_set } => {
                if self.state != SessionState::Selected {
                    return vec![bad_state(&tag)];
                }
                self.handle_expunge(tag, uid_set)
            }
            Command::Close => {
                if self.state != SessionState::Selected {
                    return vec![bad_state(&tag)];
                }
                self.handle_close(tag)
            }
            Command::Search { uid, criteria, ret } => {
                if self.state != SessionState::Selected {
                    return vec![bad_state(&tag)];
                }
                if uses_annotation(&criteria) && !self.mailbox.extensions().annotate {
                    return vec![tagged_bad(&tag, "ANNOTATE is not supported")];
                }
                self.handle_search(tag, uid, &criteria, ret)
            }
            Command::Sort {
                uid,
                keys,
                annotations,
                ret,
                criteria,
            } => {
                if self.state != SessionState::Selected {
                    return vec![bad_state(&tag)];
                }
                if (!annotations.is_empty() || uses_annotation(&criteria))
                    && !self.mailbox.extensions().annotate
                {
                    return vec![tagged_bad(&tag, "ANNOTATE is not supported")];
                }
                let order = SortOrder::Keys { keys, annotations };
                self.handle_sort(tag, uid, &criteria, order, ret)
            }
            Command::Thread {
                uid,
                references,
                criteria,
            } => {
                if self.state != SessionState::Selected {
                    return vec![bad_state(&tag)];
                }
                self.handle_sort(tag, uid, &criteria, SortOrder::Thread { references }, None)
            }
            Command::GetQuota { mailbox, root } => {
                if !matches!(
                    self.state,
                    SessionState::Authenticated | SessionState::Selected
                ) {
                    return vec![bad_state(&tag)];
                }
                self.handle_get_quota(tag, mailbox, root)
            }
            Command::SetQuota => {
                if !matches!(
                    self.state,
                    SessionState::Authenticated | SessionState::Selected
                ) {
                    return vec![bad_state(&tag)];
                }
                vec![tagged_no(
                    &tag,
                    "[NOPERM] Quotas are set by the administrator",
                )]
            }
            Command::Acl {
                verb,
                mailbox,
                identifier,
                change,
            } => {
                if !matches!(
                    self.state,
                    SessionState::Authenticated | SessionState::Selected
                ) {
                    return vec![bad_state(&tag)];
                }
                self.handle_acl(&tag, verb, &mailbox, identifier, change)
            }
            Command::GetMetadata {
                mailbox,
                entries,
                max_size,
                depth,
            } => {
                if !matches!(
                    self.state,
                    SessionState::Authenticated | SessionState::Selected
                ) {
                    return vec![bad_state(&tag)];
                }
                self.handle_get_metadata(tag, mailbox, entries, max_size, depth)
            }
            Command::SetMetadata { mailbox, changes } => {
                if !matches!(
                    self.state,
                    SessionState::Authenticated | SessionState::Selected
                ) {
                    return vec![bad_state(&tag)];
                }
                if !self.mailbox.extensions().metadata {
                    return vec![tagged_bad(&tag, "Unknown command")];
                }
                if changes.iter().any(|(_, value)| {
                    value
                        .as_ref()
                        .is_some_and(|v| v.len() > crate::imap_metadata::MAX_VALUE_BYTES)
                }) {
                    return vec![tagged_no(
                        &tag,
                        &format!(
                            "[METADATA MAXSIZE {}] Value too large",
                            crate::imap_metadata::MAX_VALUE_BYTES
                        ),
                    )];
                }
                let target = (!mailbox.is_empty()).then_some(mailbox.as_str());
                match self.mailbox.set_metadata(target, &changes) {
                    Ok(()) => {
                        if self.notify.is_some()
                            && let Ok(now) = self.mailbox.metadata(target)
                        {
                            let stamp = self.mailbox.metadata_stamp(target);
                            if let Some(state) = self.notify.as_mut() {
                                state
                                    .metadata
                                    .insert(target.map(str::to_owned), (stamp, now));
                            }
                        }
                        vec![tagged_ok(&tag, "SETMETADATA completed")]
                    }
                    Err(MailboxError::Limit) => {
                        vec![tagged_no(&tag, "[METADATA TOOMANY] Too many entries")]
                    }
                    Err(error) => vec![tagged_no(&tag, mailbox_error_text(error))],
                }
            }
            Command::Copy {
                uid,
                set,
                mailbox,
                remove,
            } => {
                if self.state != SessionState::Selected {
                    return vec![bad_state(&tag)];
                }
                let target = mailbox.clone();
                let out = self.handle_copy(tag, uid, set, mailbox, remove);
                self.notify_refresh_status(&target);
                out
            }
            Command::Create { mailbox } => {
                self.mailbox_change(&tag, "CREATE", |m| m.create_mailbox(&mailbox))
            }
            Command::Delete { mailbox } => {
                let selected = self
                    .selected
                    .as_ref()
                    .is_some_and(|s| same_mailbox(&s.name, &mailbox));
                let out = self.mailbox_change(&tag, "DELETE", |m| m.delete_mailbox(&mailbox));
                let deleted = out
                    .last()
                    .is_some_and(|l| l.starts_with(format!("{tag} OK").as_bytes()));
                if deleted && selected && self.state == SessionState::Selected {
                    self.deselect();
                }
                out
            }
            Command::Rename { from, to } => {
                let mut out = self.mailbox_change(&tag, "RENAME", |m| m.rename_mailbox(&from, &to));
                let ok = out
                    .last()
                    .is_some_and(|l| l.starts_with(format!("{tag} OK").as_bytes()));
                if ok {
                    let delimiter = self.mailbox.delimiter();
                    let prefix = format!("{from}{delimiter}");
                    if let Some(selected) = self.selected.as_mut() {
                        if same_mailbox(&selected.name, &from) {
                            selected.name = canonical_inbox(to.clone());
                        } else if let Some(suffix) = selected.name.strip_prefix(&prefix) {
                            selected.name = format!("{to}{delimiter}{suffix}");
                        }
                    }
                    if let Ok(mut cache) = self.snapshot_cache.lock() {
                        *cache = None;
                    }
                }
                // RFC 9051 6.3.6: the new name's LIST with OLDNAME, so the
                // client can tie it to the name it sent (names may be trimmed).
                if self.rev2
                    && ok
                    && let Some(line) = self
                        .list_line(&to, false)
                        .or_else(|| self.list_line(to.trim(), false))
                {
                    let old = self.name_out(&from);
                    out.insert(out.len() - 1, with_oldname(line, &old));
                }
                out
            }
            Command::Subscribe {
                mailbox,
                subscribed,
            } => {
                let verb = if subscribed {
                    "SUBSCRIBE"
                } else {
                    "UNSUBSCRIBE"
                };
                self.mailbox_change(&tag, verb, |m| m.set_subscribed(&mailbox, subscribed))
            }
        }
    }

    fn finish_login(
        &mut self,
        tag: &str,
        username: &str,
        password: &[u8],
        completion: &'static str,
    ) -> Vec<Vec<u8>> {
        if self.defer_auth {
            self.deferred_login = Some(DeferredLogin {
                tag: tag.to_owned(),
                username: username.to_owned(),
                password: zeroize::Zeroizing::new(password.to_vec()),
                completion,
            });
            self.auth_in_flight = true;
            return Vec::new();
        }
        match self.authenticator.authenticate(username, password) {
            Ok(Some(identity)) => {
                let user = AuthenticatedUser {
                    username: identity.username,
                    domain: None,
                };
                if self.mailbox.activate(&user).is_err() {
                    self.record_login(crate::dovecot_stats::AuthOutcome::Unavailable);
                    self.auth_failures = self.auth_failures.saturating_add(1);
                    return vec![tagged_no(tag, "[UNAVAILABLE] Mailbox is unavailable")];
                }
                self.record_login(crate::dovecot_stats::AuthOutcome::Success);
                self.account = Some(account_name(&user));
                self.user = Some(user.username);
                self.state = SessionState::Authenticated;
                vec![tagged_ok(tag, &format!("{completion} completed"))]
            }
            Ok(None) => {
                self.record_login(crate::dovecot_stats::AuthOutcome::Failure);
                self.authentication_failure(tag)
            }
            Err(AuthError::Unavailable) => {
                self.record_login(crate::dovecot_stats::AuthOutcome::Unavailable);
                self.auth_failures = self.auth_failures.saturating_add(1);
                vec![tagged_no(
                    tag,
                    "[UNAVAILABLE] Authentication temporarily unavailable",
                )]
            }
        }
    }

    fn finish_plain(
        &mut self,
        tag: &str,
        response: &[u8],
        completion: &'static str,
    ) -> Vec<Vec<u8>> {
        let decoded = match decode_base64(response) {
            Ok(decoded) => decoded,
            Err(()) => {
                self.auth_failures = self.auth_failures.saturating_add(1);
                return vec![tagged_bad(tag, "Invalid authentication response")];
            }
        };
        let Some((username, password)) = plain_credentials(&decoded) else {
            return self.authentication_failure(tag);
        };
        self.finish_login(tag, &username, password, completion)
    }

    fn handle_sasl_line(&mut self, line: &[u8]) -> Vec<Vec<u8>> {
        let Some(pending) = self.pending_auth.take() else {
            return vec![untagged("BAD Unexpected authentication data")];
        };
        if self.state != SessionState::NotAuthenticated {
            return vec![tagged_bad(&pending.tag, "Invalid authentication state")];
        }
        if line == b"*" {
            return vec![tagged_bad(&pending.tag, "Authentication cancelled")];
        }
        self.finish_plain(&pending.tag, line, "AUTHENTICATE")
    }

    fn authentication_failure(&mut self, tag: &str) -> Vec<Vec<u8>> {
        self.auth_failures = self.auth_failures.saturating_add(1);
        if self.auth_failures >= self.limits.max_auth_failures {
            self.state = SessionState::Logout;
            return vec![
                untagged("BYE Too many failed authentication attempts"),
                tagged_no(tag, "[UNAVAILABLE] Too many failed authentication attempts"),
            ];
        }
        vec![tagged_no(
            tag,
            "[AUTHENTICATIONFAILED] Authentication failed",
        )]
    }

    /// CREATE/DELETE/RENAME/(UN)SUBSCRIBE: authenticated state, one change.
    fn mailbox_change(
        &mut self,
        tag: &str,
        verb: &str,
        change: impl FnOnce(&mut M) -> Result<(), MailboxError>,
    ) -> Vec<Vec<u8>> {
        if !matches!(
            self.state,
            SessionState::Authenticated | SessionState::Selected
        ) {
            return vec![bad_state(tag)];
        }
        let result = change(&mut self.mailbox);
        // RFC 5465 5: the client is not told about its own changes.
        self.notify_rebaseline_names();
        match result {
            Ok(()) => vec![tagged_ok(tag, &format!("{verb} completed"))],
            Err(MailboxError::ReadOnly) => {
                vec![tagged_no(tag, "[CANNOT] This mailbox cannot be changed")]
            }
            Err(error) => vec![tagged_no(tag, mailbox_error_text(error))],
        }
    }

    /// A copy of `message` with its content loaded.
    fn with_body(&self, mailbox: &str, message: &Message) -> Result<Message, MailboxError> {
        let mut full = message.clone();
        self.mailbox.load_body(mailbox, &mut full)?;
        Ok(full)
    }

    fn snapshot_for(
        &mut self,
        name: &str,
        tag: &str,
    ) -> Result<std::sync::Arc<MailboxSnapshot>, Vec<Vec<u8>>> {
        match self.listing(name, self.mailbox.change_token(name)) {
            Ok(Some(snapshot)) => {
                if let Some(bye) = self.uid_validity_changed(snapshot.uid_validity) {
                    Err(bye)
                } else if snapshot.messages.len() > self.limits.max_messages {
                    Err(vec![tagged_no(
                        tag,
                        "[LIMIT] Mailbox has too many messages",
                    )])
                } else {
                    Ok(snapshot)
                }
            }
            Ok(None) => Err(vec![tagged_no(tag, "[NONEXISTENT] Mailbox does not exist")]),
            Err(error) => Err(vec![tagged_no(tag, mailbox_error_text(error))]),
        }
    }

    /// The selected mailbox was deleted and recreated under the session:
    /// its UIDs no longer name the messages the client knows, so the
    /// session ends (as Dovecot does) instead of acting on other messages.
    fn uid_validity_changed(&mut self, uid_validity: u32) -> Option<Vec<Vec<u8>>> {
        if self
            .selected
            .as_ref()
            .is_none_or(|selected| selected.uid_validity == uid_validity)
        {
            return None;
        }
        self.selected = None;
        self.state = SessionState::Logout;
        self.recreated = true;
        Some(Vec::new())
    }

    /// The BYE for [`Self::uid_validity_changed`]: it replaces the output of
    /// the command or poll that noticed it, and no further input is read.
    fn bye_recreated(&mut self) -> Vec<u8> {
        self.recreated = false;
        self.decoder.clear();
        self.pending_fetch = None;
        self.idling = None;
        BYE_RECREATED.to_vec()
    }

    /// Name and read-only state of the selected mailbox, without copying
    /// what the client knows of its messages.
    fn selected_ref(&self) -> Option<SelectedRef> {
        self.selected.as_ref().map(|selected| SelectedRef {
            name: selected.name.clone(),
            read_only: selected.read_only,
        })
    }

    /// The folder's snapshot, reused while `token` (taken by the caller
    /// before listing) matches the cached one. A `None` token, as right
    /// after a change or for backends without one, always lists afresh.
    fn listing(
        &self,
        mailbox: &str,
        token: Option<Vec<std::time::SystemTime>>,
    ) -> Result<Option<std::sync::Arc<MailboxSnapshot>>, MailboxError> {
        if let Some(token) = &token
            && let Ok(cache) = self.snapshot_cache.lock()
            && let Some(cached) = cache.as_ref()
            && cached.mailbox == mailbox
            && cached.token == *token
        {
            return Ok(Some(cached.snapshot.clone()));
        }
        let listed = self
            .mailbox
            .snapshot(mailbox)
            .map(|snapshot| snapshot.map(std::sync::Arc::new));
        if let (Some(token), Ok(Some(snapshot)), Ok(mut cache)) =
            (token, &listed, self.snapshot_cache.lock())
        {
            *cache = Some(SnapshotCache {
                mailbox: mailbox.to_owned(),
                token,
                snapshot: snapshot.clone(),
            });
        }
        listed
    }

    fn handle_list(
        &mut self,
        tag: String,
        reference: String,
        patterns: Vec<String>,
        subscribed: bool,
        options: ListOptions,
    ) -> Vec<Vec<u8>> {
        // RFC 3501 6.3.8 / RFC 9051 6.3.9: LIST "" "" returns the hierarchy
        // delimiter and the root name of the reference (Outlook sends it first).
        if !subscribed && !options.extended && patterns.len() == 1 && patterns[0].is_empty() {
            let delimiter = self.mailbox.delimiter();
            let root = match reference.find(delimiter) {
                Some(end) => &reference[..=end],
                None => "",
            };
            return vec![
                format!(
                    "* LIST (\\Noselect) {} {}\r\n",
                    quote_string(&delimiter.to_string()),
                    quote_string(root)
                )
                .into_bytes(),
                tagged_ok(&tag, "LIST completed"),
            ];
        }
        let wants_subscriptions =
            subscribed || options.select_subscribed || options.return_subscribed;
        let subscriptions = if wants_subscriptions {
            match self.mailbox.subscriptions() {
                Ok(names) => names,
                Err(error) => return vec![tagged_no(&tag, mailbox_error_text(error))],
            }
        } else {
            Vec::new()
        };
        let existing = if subscribed {
            Vec::new()
        } else {
            match self.mailbox.entries() {
                Ok(entries) => entries,
                Err(error) => return vec![tagged_no(&tag, mailbox_error_text(error))],
            }
        };
        let delimiter = self.mailbox.delimiter();
        let sub_set: HashSet<&str> = subscriptions.iter().map(String::as_str).collect();
        let existing_map: HashMap<&str, &MailboxEntry> =
            existing.iter().map(|e| (e.name.as_str(), e)).collect();
        let is_subscribed = |name: &str| sub_set.contains(name);
        // Parents shown only for a subscribed child (RFC 5258 CHILDINFO).
        let mut childinfo = HashSet::new();
        let names: Vec<MailboxEntry> = if subscribed || options.select_subscribed {
            let mut names: Vec<MailboxEntry> = subscriptions
                .iter()
                .map(|name| {
                    let found = existing_map.get(name.as_str()).copied();
                    let mut attributes = found.map(|e| e.attributes.clone()).unwrap_or_default();
                    if !subscribed && found.is_none() {
                        attributes.push("\\NonExistent".to_owned());
                    }
                    MailboxEntry {
                        name: name.clone(),
                        attributes,
                    }
                })
                .collect();
            if options.recursive {
                for entry in &existing {
                    let prefix = format!("{}{delimiter}", entry.name);
                    if !is_subscribed(&entry.name)
                        && subscriptions.iter().any(|s| s.starts_with(&prefix))
                    {
                        childinfo.insert(entry.name.clone());
                        names.push(entry.clone());
                    }
                }
            }
            names
        } else {
            existing.clone()
        };
        if names.len() > self.limits.max_mailboxes {
            return vec![tagged_no(&tag, "[LIMIT] Too many mailboxes")];
        }
        // An empty pattern outside basic LIST "" "" matches nothing (RFC 5258 3).
        let resolved: Vec<String> = patterns
            .iter()
            .filter(|pattern| !pattern.is_empty())
            .map(|pattern| resolve_list_pattern(&reference, pattern, delimiter))
            .collect();
        let mut all_names: Vec<String> = if subscribed {
            names.iter().map(|e| e.name.clone()).collect()
        } else {
            existing.iter().map(|e| e.name.clone()).collect()
        };
        all_names.sort_unstable();
        let mut entries: Vec<MailboxEntry> = names
            .into_iter()
            .filter(|entry| {
                if options.exact {
                    return patterns.iter().any(|name| {
                        *name == entry.name
                            || (name.eq_ignore_ascii_case("INBOX")
                                && entry.name.eq_ignore_ascii_case("INBOX"))
                    });
                }
                // A UTF-8 session's patterns are UTF-8 (wildcards and
                // non-ASCII mixed), so they match the names it is shown.
                let shown = self.name_out(&entry.name);
                resolved
                    .iter()
                    .any(|pattern| glob_matches(pattern, &shown, delimiter))
            })
            .collect();
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        let mark_subscribed = !subscribed && wants_subscriptions;
        let mut out = Vec::new();
        let mut used = 0usize;
        for mut entry in entries {
            if mark_subscribed && is_subscribed(&entry.name) {
                entry.attributes.push("\\Subscribed".to_owned());
            }
            // RFC 6154 roles by conventional folder name, and RFC 3348 children.
            let role = crate::user_mailbox::role(&entry.name).and_then(|role| role.special_use());
            // RFC 6154 5.1: the SPECIAL-USE selection lists role folders only.
            if options.select_special && role.is_none() {
                continue;
            }
            if let Some(role) = role.filter(|_| !subscribed)
                && !entry
                    .attributes
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(role))
            {
                entry.attributes.insert(0, role.to_owned());
            }
            let prefix = format!("{}{}", entry.name, delimiter);
            let idx = all_names.partition_point(|n| n.as_str() < prefix.as_str());
            let has_children = all_names.get(idx).is_some_and(|n| n.starts_with(&prefix));
            if !subscribed
                && !entry.attributes.iter().any(|a| {
                    a.eq_ignore_ascii_case("\\HasChildren")
                        || a.eq_ignore_ascii_case("\\HasNoChildren")
                        || a.eq_ignore_ascii_case("\\NonExistent")
                })
            {
                entry.attributes.push(
                    if has_children {
                        "\\HasChildren"
                    } else {
                        "\\HasNoChildren"
                    }
                    .to_owned(),
                );
            }
            let verb = if subscribed { "LSUB" } else { "LIST" };
            let extra = if childinfo.contains(&entry.name) {
                " (\"CHILDINFO\" (\"SUBSCRIBED\"))"
            } else {
                ""
            };
            let line = format!(
                "* {verb} ({}) {} {}{extra}\r\n",
                render_attributes(&entry.attributes),
                quote_string(&delimiter.to_string()),
                quote_string(&self.name_out(&entry.name))
            );
            if !push_bounded(
                &mut out,
                &mut used,
                self.limits.max_response_bytes,
                line.into_bytes(),
            ) {
                out.push(tagged_no(&tag, "[LIMIT] Response exceeds limit"));
                return out;
            }
            // RFC 5819: STATUS right after the LIST of a selectable mailbox.
            let selectable = !entry.attributes.iter().any(|a| {
                a.eq_ignore_ascii_case("\\Noselect") || a.eq_ignore_ascii_case("\\NonExistent")
            });
            if let Some(items) = options.status.as_ref().filter(|_| selectable) {
                let mut status = self.handle_status(tag.clone(), entry.name.clone(), items.clone());
                // Only the untagged data; a failed STATUS is left out.
                if status
                    .last()
                    .is_some_and(|last| last.starts_with(format!("{tag} OK").as_bytes()))
                {
                    status.pop();
                    for line in status {
                        if !push_bounded(&mut out, &mut used, self.limits.max_response_bytes, line)
                        {
                            out.push(tagged_no(&tag, "[LIMIT] Response exceeds limit"));
                            return out;
                        }
                    }
                }
            }
        }
        out.push(tagged_ok(
            &tag,
            if subscribed {
                "LSUB completed"
            } else {
                "LIST completed"
            },
        ));
        out
    }

    /// Whether an IDLE is running (the listener then polls for changes).
    pub fn is_idling(&self) -> bool {
        self.idling.is_some()
    }

    /// Whether the listener should call [`Self::idle_poll`] while waiting
    /// for input: during IDLE and while a NOTIFY SET is in effect.
    pub fn wants_poll(&self) -> bool {
        self.idling.is_some() || self.notify.is_some()
    }

    /// Changes to the selected mailbox while idling, or the events a NOTIFY
    /// SET asked for (RFC 5465 4: IDLE then sends exactly those).
    pub fn idle_poll(&mut self) -> Vec<Vec<u8>> {
        if self.state == SessionState::Logout {
            return Vec::new();
        }
        let out = self.poll_updates();
        if self.recreated {
            return vec![self.bye_recreated()];
        }
        out
    }

    fn poll_updates(&mut self) -> Vec<Vec<u8>> {
        if self.notify.is_some() {
            return self.notify_poll(self.idling.is_some());
        }
        if self.idling.is_none() {
            return Vec::new();
        }
        if let Some(selected) = &self.selected
            && selected.change_token.is_some()
            && self.mailbox.change_token(&selected.name) == selected.change_token
        {
            // Annotation writes do not touch the Maildir.
            return self.annotation_changes();
        }
        self.mailbox_updates()
    }

    fn handle_notify(&mut self, tag: String, set: Option<NotifySet>) -> Vec<Vec<u8>> {
        let Some(set) = set else {
            self.notify = None;
            self.annotation_rebaseline();
            return vec![tagged_ok(&tag, "NOTIFY completed")];
        };
        let metadata = self.mailbox.extensions().metadata;
        let wants_metadata = set
            .groups
            .iter()
            .any(|(_, e)| e.mailbox_metadata || e.server_metadata);
        let annotate = self.mailbox.extensions().annotate;
        let wants_annotations = set.groups.iter().any(|(_, e)| e.annotation);
        if set.unsupported || (wants_metadata && !metadata) || (wants_annotations && !annotate) {
            let mut events = NOTIFY_EVENTS.to_owned();
            if annotate {
                events.push_str(" AnnotationChange");
            }
            if metadata {
                events.push_str(" MailboxMetadataChange ServerMetadataChange");
            }
            return vec![tagged_no(
                &tag,
                &format!("[BADEVENT ({events})] Unsupported NOTIFY event"),
            )];
        }
        let status = set.status;
        // RFC 5465 3.1: NOTIFY SET implies a NOOP.
        let mut out = self.mailbox_updates();
        self.notify = Some(NotifyState {
            set,
            names: BTreeMap::new(),
            subscriptions: BTreeSet::new(),
            status: BTreeMap::new(),
            metadata: BTreeMap::new(),
        });
        self.annotation_rebaseline();
        let watched = self.notify_changes(false);
        if watched.len() > MAX_NOTIFY_MAILBOXES {
            self.notify = None;
            self.annotation_rebaseline();
            out.push(tagged_no(
                &tag,
                "[NOTIFICATIONOVERFLOW] Too many mailboxes to watch",
            ));
            return out;
        }
        if status && let Some(state) = &self.notify {
            let mut used = 0usize;
            for (_, line) in state.status.values() {
                if !push_bounded(
                    &mut out,
                    &mut used,
                    self.limits.max_response_bytes,
                    line.clone(),
                ) {
                    out.push(tagged_no(&tag, "[LIMIT] Response exceeds limit"));
                    return out;
                }
            }
        }
        out.push(tagged_ok(&tag, "NOTIFY completed"));
        out
    }

    /// The events a NOTIFY SET asked for, since the client was last told;
    /// `idle`: delayed selected-mailbox events may be sent too.
    fn notify_poll(&mut self, idle: bool) -> Vec<Vec<u8>> {
        let Some(state) = &self.notify else {
            return Vec::new();
        };
        let selected = state
            .set
            .groups
            .iter()
            .find_map(|(filter, events)| match filter {
                NotifyFilter::Selected { delayed } => Some((*delayed, events.clone())),
                _ => None,
            });
        let mut out = Vec::new();
        let mut annotations_done = false;
        if let Some((delayed, events)) = selected
            && events.message()
            && (idle || !delayed)
        {
            annotations_done = true;
            let before: HashSet<u32> = self
                .selected
                .iter()
                .flat_map(|s| s.known.iter().map(|(uid, _)| *uid))
                .collect();
            out.extend(self.mailbox_updates());
            let added: Vec<u32> = self
                .selected
                .iter()
                .flat_map(|s| s.known.iter().map(|(uid, _)| *uid))
                .filter(|uid| !before.contains(uid))
                .collect();
            if !events.fetch.is_empty() && !added.is_empty() {
                // RFC 5465 5.2: the MessageNew attributes of new messages.
                const TAG: &str = "rmail-notify";
                let fetched = self.handle_fetch(
                    TAG.to_owned(),
                    true,
                    SequenceSet::from_sorted(&added),
                    events.fetch.clone(),
                    None,
                    false,
                );
                out.extend(
                    fetched
                        .into_iter()
                        .filter(|line| !line.starts_with(format!("{TAG} ").as_bytes())),
                );
            }
        }
        if self.notify.is_some() {
            out.extend(self.notify_changes(true));
        }
        if !annotations_done {
            out.extend(self.annotation_changes());
        }
        if out.iter().map(Vec::len).sum::<usize>() > self.limits.max_response_bytes {
            // RFC 5465 5.8: give up and behave as after NOTIFY NONE.
            self.notify = None;
            self.annotation_rebaseline();
            return vec![untagged("OK [NOTIFICATIONOVERFLOW] Too many changes")];
        }
        out
    }

    /// Mailboxes delivery can put mail into (RFC 5465 6.3 INBOXES): INBOX,
    /// Junk (spam and blocked senders, also by mail flow rules) and every
    /// `fileinto` folder of the user's Sieve script. `None` when that cannot
    /// be known (no address to find the script by): INBOXES is then
    /// PERSONAL, as 6.3 requires. Read per poll, as scripts change.
    fn delivery_targets(&self) -> Option<BTreeSet<String>> {
        let mut targets: BTreeSet<String> = ["INBOX".to_owned(), "Junk".to_owned()].into();
        if let Some(library) = &self.sieve {
            let user = self.user.as_deref().filter(|user| user.contains('@'))?;
            if let Some(script) = library.current().get(user) {
                targets.extend(
                    crate::sieve_exec::fileinto_targets(script)
                        .into_iter()
                        .filter(|target| !target.eq_ignore_ascii_case("INBOX")),
                );
            }
        }
        Some(targets)
    }

    /// `delivery_targets` when a NOTIFY group uses INBOXES.
    fn notify_inboxes(&self, set: &NotifySet) -> Option<BTreeSet<String>> {
        set.groups
            .iter()
            .any(|(filter, _)| *filter == NotifyFilter::Inboxes)
            .then(|| self.delivery_targets())
            .flatten()
    }

    /// Whether `name` is in a NOTIFY filter's scope (names stored form);
    /// `inboxes` from [`Self::notify_inboxes`].
    fn notify_scope(
        &self,
        filter: &NotifyFilter,
        name: &str,
        subscriptions: &[String],
        inboxes: Option<&BTreeSet<String>>,
    ) -> bool {
        let delimiter = self.mailbox.delimiter();
        let same = |a: &str, b: &str| {
            a == b || (a.eq_ignore_ascii_case("INBOX") && b.eq_ignore_ascii_case("INBOX"))
        };
        let personal = || {
            !self.mailbox.shared_namespace().is_some_and(|prefix| {
                same(name, prefix) || name.starts_with(&format!("{prefix}{delimiter}"))
            })
        };
        match filter {
            NotifyFilter::Selected { .. } => false,
            NotifyFilter::Personal => personal(),
            NotifyFilter::Inboxes => {
                personal() && inboxes.is_none_or(|set| set.iter().any(|t| same(t, name)))
            }
            NotifyFilter::Subscribed => subscriptions.iter().any(|s| same(s, name)),
            NotifyFilter::Subtree(roots) => roots
                .iter()
                .any(|root| same(root, name) || name.starts_with(&format!("{root}{delimiter}"))),
            NotifyFilter::Mailboxes(names) => names.iter().any(|n| same(n, name)),
        }
    }

    /// Mailbox names and subscriptions in the scope of MailboxName and
    /// SubscriptionChange groups.
    fn notify_name_sets(
        &self,
        set: &NotifySet,
        entries: &[MailboxEntry],
        subscriptions: &[String],
        inboxes: Option<&BTreeSet<String>>,
    ) -> (BTreeSet<String>, BTreeSet<String>) {
        let names = entries
            .iter()
            .map(|entry| entry.name.clone())
            .filter(|name| {
                set.groups.iter().any(|(f, e)| {
                    e.mailbox_name && self.notify_scope(f, name, subscriptions, inboxes)
                })
            })
            .collect();
        let subscribed = subscriptions
            .iter()
            .filter(|name| {
                set.groups.iter().any(|(f, e)| {
                    e.subscription
                        && (matches!(f, NotifyFilter::Subscribed)
                            || self.notify_scope(f, name, subscriptions, inboxes))
                })
            })
            .cloned()
            .collect();
        (names, subscribed)
    }

    /// `names` with the UIDVALIDITY each had when it entered the watched
    /// set (read once per name: reading it may write a new uidlist).
    fn notify_identities(
        &self,
        names: BTreeSet<String>,
        known: &BTreeMap<String, Option<u32>>,
    ) -> BTreeMap<String, Option<u32>> {
        names
            .into_iter()
            .map(|name| {
                let validity = match known.get(&name) {
                    Some(validity) => *validity,
                    None => self.mailbox.uid_validity(&name).ok().flatten(),
                };
                (name, validity)
            })
            .collect()
    }

    /// After the client's own CREATE/DELETE/RENAME/(UN)SUBSCRIBE.
    fn notify_rebaseline_names(&mut self) {
        let Some(state) = &self.notify else {
            return;
        };
        let entries = self.mailbox.entries().unwrap_or_default();
        let subscriptions = self.mailbox.subscriptions().unwrap_or_default();
        let inboxes = self.notify_inboxes(&state.set);
        let (names, subscribed) =
            self.notify_name_sets(&state.set, &entries, &subscriptions, inboxes.as_ref());
        let names = self.notify_identities(names, &state.names);
        if let Some(state) = self.notify.as_mut() {
            state.names = names;
            state.subscriptions = subscribed;
        }
    }

    /// After the client's own APPEND/COPY/MOVE into `mailbox`.
    fn notify_refresh_status(&mut self, mailbox: &str) {
        let Some((key, flags)) = self.notify.as_ref().and_then(|state| {
            state
                .status
                .keys()
                .find(|name| same_mailbox(name, mailbox))
                .map(|name| (name.clone(), state.set.groups.iter().any(|(_, e)| e.flags)))
        }) else {
            return;
        };
        let token = self.mailbox.change_token(&key);
        if let Some(line) = self.notify_status_line(&key, flags)
            && let Some(state) = self.notify.as_mut()
        {
            state.status.insert(key, (token, line));
        }
    }

    /// `* STATUS` for a watched mailbox (RFC 5465 5.1-5.3).
    fn notify_status_line(&mut self, mailbox: &str, flags: bool) -> Option<Vec<u8>> {
        let mut items = vec![
            StatusItem::Messages,
            StatusItem::UidNext,
            StatusItem::UidValidity,
        ];
        if flags {
            items.push(StatusItem::Unseen);
        }
        // Only when the client already uses mod-sequences.
        if self.condstore && self.mailbox.extensions().condstore {
            items.push(StatusItem::HighestModseq);
        }
        self.handle_status("rmail-notify".to_owned(), mailbox.to_owned(), items)
            .into_iter()
            .find(|line| line.starts_with(b"* STATUS "))
    }

    /// Changes outside the selected mailbox; `report` false only takes the
    /// baseline. Returns the untagged responses, or with `report` false the
    /// watched mailboxes (to bound the NOTIFY SET).
    fn notify_changes(&mut self, report: bool) -> Vec<Vec<u8>> {
        let Some(mut state) = self.notify.take() else {
            return Vec::new();
        };
        let (Ok(entries), Ok(subscriptions)) =
            (self.mailbox.entries(), self.mailbox.subscriptions())
        else {
            self.notify = Some(state);
            return Vec::new();
        };
        let delimiter = quote_string(&self.mailbox.delimiter().to_string());
        let mut out = Vec::new();
        let inboxes = self.notify_inboxes(&state.set);
        let (names, subscribed) =
            self.notify_name_sets(&state.set, &entries, &subscriptions, inboxes.as_ref());
        let names = self.notify_identities(names, &state.names);
        if report {
            // RFC 5465 5.4: renamed, created, then deleted mailboxes.
            let (renamed, created, deleted) =
                renames(&state.names, &names, self.mailbox.delimiter());
            for (old, new) in renamed {
                if let Some(line) = self.list_line(&new, true) {
                    out.push(with_oldname(line, &self.name_out(&old)));
                }
            }
            for name in created {
                out.extend(self.list_line(&name, true));
            }
            for name in deleted {
                out.push(
                    format!(
                        "* LIST (\\NonExistent) {delimiter} {}\r\n",
                        quote_string(&self.name_out(&name))
                    )
                    .into_bytes(),
                );
            }
            // RFC 5465 5.5: the LIST reply tells the new subscription state.
            for name in subscribed.symmetric_difference(&state.subscriptions) {
                let line = self.list_line(name, true).unwrap_or_else(|| {
                    let attributes = if subscribed.contains(name) {
                        "\\Subscribed \\NonExistent"
                    } else {
                        "\\NonExistent"
                    };
                    format!(
                        "* LIST ({attributes}) {delimiter} {}\r\n",
                        quote_string(&self.name_out(name))
                    )
                    .into_bytes()
                });
                out.push(line);
            }
        }
        state.names = names;
        state.subscriptions = subscribed;

        // Message events: STATUS for other mailboxes that changed.
        let selected = self.selected.as_ref().map(|s| s.name.clone());
        let mut status = BTreeMap::new();
        let mut watched = Vec::new();
        for entry in &entries {
            let selectable = !entry.attributes.iter().any(|a| {
                a.eq_ignore_ascii_case("\\Noselect") || a.eq_ignore_ascii_case("\\NonExistent")
            });
            if !selectable
                || selected
                    .as_deref()
                    .is_some_and(|s| same_mailbox(s, &entry.name))
            {
                continue;
            }
            let groups: Vec<&NotifyEvents> = state
                .set
                .groups
                .iter()
                .filter(|(f, e)| {
                    e.message()
                        && self.notify_scope(f, &entry.name, &subscriptions, inboxes.as_ref())
                })
                .map(|(_, e)| e)
                .collect();
            if groups.is_empty() {
                continue;
            }
            watched.push(entry.name.clone());
            if watched.len() > MAX_NOTIFY_MAILBOXES {
                break;
            }
            let flags = groups.iter().any(|e| e.flags);
            let token = self.mailbox.change_token(&entry.name);
            let previous = state.status.remove(&entry.name);
            if let Some((old_token, line)) = &previous
                && token.is_some()
                && *old_token == token
            {
                status.insert(entry.name.clone(), (token, line.clone()));
                continue;
            }
            let Some(line) = self.notify_status_line(&entry.name, flags) else {
                continue;
            };
            if report && previous.is_some_and(|(_, old)| old != line) {
                out.push(line.clone());
            }
            status.insert(entry.name.clone(), (token, line));
        }
        state.status = status;

        // RFC 5465 5.6/5.7: annotation changes, by entry name (capped like
        // message watches and gated on file mtime).
        let mut targets: Vec<Option<String>> = Vec::new();
        if state.set.groups.iter().any(|(_, e)| e.server_metadata) {
            targets.push(None);
        }
        for entry in &entries {
            if targets.len() >= MAX_NOTIFY_MAILBOXES {
                break;
            }
            if state.set.groups.iter().any(|(f, e)| {
                e.mailbox_metadata
                    && self.notify_scope(f, &entry.name, &subscriptions, inboxes.as_ref())
            }) {
                targets.push(Some(entry.name.clone()));
            }
        }
        let mut metadata = BTreeMap::new();
        for target in targets {
            let stamp = self.mailbox.metadata_stamp(target.as_deref());
            let previous = state.metadata.remove(&target);
            if let Some((old_stamp, old_map)) = &previous
                && stamp.is_some()
                && *old_stamp == stamp
            {
                metadata.insert(target, (*old_stamp, old_map.clone()));
                continue;
            }
            let Ok(now) = self.mailbox.metadata(target.as_deref()) else {
                continue;
            };
            if report && let Some((_, before)) = &previous {
                let changed: Vec<&String> = before
                    .keys()
                    .chain(now.keys())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .filter(|key| before.get(*key) != now.get(*key))
                    .collect();
                if !changed.is_empty() {
                    let name = target
                        .as_deref()
                        .map(|n| self.name_out(n))
                        .unwrap_or_default();
                    let mut line = format!("* METADATA {}", quote_string(&name));
                    for key in changed {
                        line.push(' ');
                        line.push_str(&quote_string(key));
                    }
                    line.push_str("\r\n");
                    out.push(line.into_bytes());
                }
            }
            metadata.insert(target, (stamp, now));
        }
        state.metadata = metadata;
        self.notify = Some(state);
        if report {
            out
        } else {
            watched.into_iter().map(String::into_bytes).collect()
        }
    }

    /// Untagged EXPUNGE / FETCH (FLAGS) / EXISTS for what changed in the
    /// selected mailbox since the client last saw it, then annotation
    /// changes when those are watched.
    fn mailbox_updates(&mut self) -> Vec<Vec<u8>> {
        let mut out = self.message_updates();
        out.extend(self.annotation_changes());
        out
    }

    fn message_updates(&mut self) -> Vec<Vec<u8>> {
        let Some(selected) = self.selected.as_ref() else {
            return Vec::new();
        };
        // Taken before the snapshot, so a change during the scan is not missed.
        let token = self.mailbox.change_token(&selected.name);
        // Nothing changed since the client was last brought up to date.
        if token.is_some() && token == selected.change_token {
            return Vec::new();
        }
        let Ok(Some(snapshot)) = self.listing(&selected.name, token.clone()) else {
            return Vec::new();
        };
        if let Some(bye) = self.uid_validity_changed(snapshot.uid_validity) {
            return bye;
        }
        let Some(selected) = self.selected.as_ref() else {
            return Vec::new();
        };
        let current: std::collections::HashMap<u32, &Message> = snapshot
            .messages
            .iter()
            .map(|message| (message.uid, message))
            .collect();
        let (condstore, qresync) = (self.condstore, self.qresync);
        let missing: Vec<u32> = selected
            .known
            .iter()
            .map(|(uid, _)| *uid)
            .filter(|uid| !current.contains_key(uid))
            .collect();
        // A file being renamed by another session can be missed by the scan:
        // only what the backend no longer holds is expunged. The rest keeps
        // its last state (and number) until a later scan sees it again.
        let gone: HashSet<u32> = if missing.is_empty() {
            HashSet::new()
        } else {
            self.mailbox
                .expunged(&selected.name, selected.uid_validity, &missing)
                .map_or_else(|_| HashSet::new(), |gone| gone.into_iter().collect())
        };
        let missed = missing.len() > gone.len();
        // REMOVEFROM by message number precedes the EXPUNGE (RFC 5267 4.3.4).
        let mut out = self.context_removals(&gone);
        let Some(selected) = self.selected.as_mut() else {
            return Vec::new();
        };
        // With a missed file, the next poll must scan again.
        selected.change_token = if missed { None } else { token };
        let mut changed = HashSet::new();
        if qresync {
            // RFC 7162 3.2.10: VANISHED (by UID) instead of EXPUNGE.
            let mut gone: Vec<u32> = gone.iter().copied().collect();
            if !gone.is_empty() {
                gone.sort_unstable();
                out.push(untagged(&format!("VANISHED {}", uid_set(&gone))));
            }
        } else {
            // Expunges from the highest number down, so numbers stay valid.
            for index in (0..selected.known.len()).rev() {
                if gone.contains(&selected.known[index].0) {
                    out.push(untagged(&format!("{} EXPUNGE", index + 1)));
                }
            }
        }
        selected.known.retain(|(uid, _)| !gone.contains(uid));
        for (index, (uid, flags)) in selected.known.iter_mut().enumerate() {
            if let Some(now) = current.get(uid)
                && now.flags != *flags
            {
                changed.insert(*uid);
                *flags = now.flags.clone();
                let modseq = if condstore {
                    format!(" MODSEQ ({})", now.modseq)
                } else {
                    String::new()
                };
                out.push(untagged(&format!(
                    "{} FETCH (FLAGS ({}) UID {uid}{modseq})",
                    index + 1,
                    render_flags(flags)
                )));
            }
        }
        let before = selected.known.len();
        let known: std::collections::HashSet<u32> =
            selected.known.iter().map(|(uid, _)| *uid).collect();
        let mut added: Vec<(u32, Vec<String>)> = snapshot
            .messages
            .iter()
            .filter(|message| !known.contains(&message.uid))
            .map(|message| (message.uid, message.flags.clone()))
            .collect();
        added.sort_by_key(|(uid, _)| *uid);
        changed.extend(added.iter().map(|(uid, _)| *uid));
        selected.known.extend(added);
        if selected.known.len() != before {
            out.push(untagged(&format!("{} EXISTS", selected.known.len())));
        }
        // ADDTO after the EXISTS that numbers the new messages (4.3.3).
        let candidates = self.context_candidates(&changed, &current);
        out.extend(self.context_refresh(&candidates));
        out
    }

    /// `(number, message)` of the selected messages in `uids`.
    fn context_candidates(
        &self,
        uids: &HashSet<u32>,
        messages: &std::collections::HashMap<u32, &Message>,
    ) -> Vec<(u32, Message)> {
        if self.contexts.is_empty() || uids.is_empty() {
            return Vec::new();
        }
        self.selected
            .iter()
            .flat_map(|s| s.known.iter().enumerate())
            .filter(|(_, (uid, _))| uids.contains(uid))
            .filter_map(|(index, (uid, _))| {
                Some((
                    u32::try_from(index + 1).unwrap_or(u32::MAX),
                    (*messages.get(uid)?).clone(),
                ))
            })
            .collect()
    }

    /// Message number of each UID the client knows.
    fn known_numbers(&self) -> std::collections::HashMap<u32, u32> {
        self.selected
            .iter()
            .flat_map(|s| s.known.iter().enumerate())
            .map(|(index, (uid, _))| (*uid, u32::try_from(index + 1).unwrap_or(u32::MAX)))
            .collect()
    }

    /// REMOVEFROM for results about to be expunged, while their numbers are
    /// still valid (RFC 5267 4.3.4).
    fn context_removals(&mut self, gone: &HashSet<u32>) -> Vec<Vec<u8>> {
        if self.contexts.is_empty() || gone.is_empty() {
            return Vec::new();
        }
        let numbers = self.known_numbers();
        let mut out = Vec::new();
        for context in &mut self.contexts {
            let removed: Vec<u32> = context
                .results
                .iter()
                .filter(|uid| gone.contains(uid))
                .copied()
                .collect();
            for uid in &removed {
                context.results.remove(uid);
            }
            if let Some(sort) = context.sort.as_mut() {
                let by_uid = context.uid;
                let mut pairs = Vec::new();
                // Positions count the items kept so far, as if each removal
                // had already shifted the rest (one pass, not one per item).
                let mut kept = 0;
                sort.items.retain(|item| {
                    let uid = item.number;
                    if !gone.contains(&uid) {
                        kept += 1;
                        return true;
                    }
                    let number = if by_uid {
                        uid
                    } else {
                        numbers.get(&uid).copied().unwrap_or(uid)
                    };
                    pairs.push((kept + 1, number));
                    false
                });
                out.extend(sort_context_update(context, "REMOVEFROM", &pairs));
                continue;
            }
            out.extend(context_update(context, "REMOVEFROM", &removed, &numbers));
        }
        out
    }

    /// Re-test `candidates` (new or re-flagged messages, numbered as the
    /// client knows them) against each updating search: REMOVEFROM for
    /// results that no longer match, ADDTO for new matches. Only these are
    /// read, never the whole mailbox; a search reading more than the SEARCH
    /// budget stops updating (`NO [NOUPDATE]`).
    fn context_refresh(&mut self, candidates: &[(u32, Message)]) -> Vec<Vec<u8>> {
        if self.contexts.is_empty() || candidates.is_empty() {
            return Vec::new();
        }
        let Some(selected) = self.selected.as_ref() else {
            return Vec::new();
        };
        let count = u32::try_from(selected.known.len()).unwrap_or(u32::MAX);
        let max_uid = selected
            .known
            .iter()
            .map(|(uid, _)| *uid)
            .max()
            .unwrap_or(0);
        let numbers = self.known_numbers();
        let mut contexts = std::mem::take(&mut self.contexts);
        let mut out = Vec::new();
        let candidate_uids: Vec<u32> = candidates.iter().map(|(_, m)| m.uid).collect();
        contexts.retain_mut(|context| {
            let sorted = context.sort.as_ref();
            let load = search_load(&context.criteria)
                .max(sorted.map_or(SearchLoad::Nothing, |s| sort_load(&s.keys)));
            // ANNOTATION keys as the UIDs matching now (annotations change).
            let criteria = self.resolve_annotation_keys(&selected.name, &context.criteria);
            let values = match sorted {
                Some(sort) if !sort.annotations.is_empty() => self.sort_annotations(
                    Some(&selected.name),
                    &sort.annotations,
                    Some(&candidate_uids),
                ),
                _ => std::collections::HashMap::new(),
            };
            let mut budget = self.limits.max_search_bytes;
            let (mut added, mut removed) = (Vec::new(), Vec::new());
            // Sorted: (UID, its new sort item if it matches).
            let mut retest = Vec::new();
            for (sequence, message) in candidates {
                let mut copy;
                let message = if load == SearchLoad::Nothing {
                    message
                } else {
                    copy = message.clone();
                    let result = if load == SearchLoad::Body {
                        self.mailbox.load_body(&selected.name, &mut copy)
                    } else {
                        self.mailbox.load_header(&selected.name, &mut copy)
                    };
                    if result.is_err() {
                        continue;
                    }
                    let Some(left) = budget.checked_sub(copy.raw.len()) else {
                        out.push(untagged(&format!(
                            "NO [NOUPDATE {}] Search reads too much mail to update",
                            quote_string(&context.tag)
                        )));
                        return false;
                    };
                    budget = left;
                    &copy
                };
                let matches = search_matches(&criteria, message, *sequence, count, max_uid);
                if context.sort.is_some() {
                    let item = matches.then(|| {
                        let (header, _) = crate::mime::split(&message.raw);
                        let mut item = crate::imap_sort::SortItem::new(
                            message.uid,
                            message.uid,
                            header,
                            &message.internal_date,
                            message.size,
                        );
                        item.annotations = values.get(&message.uid).cloned().unwrap_or_default();
                        item
                    });
                    retest.push((message.uid, item));
                } else if matches && context.results.insert(message.uid) {
                    added.push(message.uid);
                } else if !matches && context.results.remove(&message.uid) {
                    removed.push(message.uid);
                }
            }
            if let Some(sort) = context.sort.as_mut() {
                let number = |uid: u32| {
                    if context.uid {
                        uid
                    } else {
                        numbers.get(&uid).copied().unwrap_or(uid)
                    }
                };
                let (removals, additions) = sort_context_moves(sort, retest, &mut context.results);
                let removals: Vec<(usize, u32)> = removals
                    .into_iter()
                    .map(|(p, uid)| (p, number(uid)))
                    .collect();
                let additions: Vec<(usize, u32)> = additions
                    .into_iter()
                    .map(|(p, uid)| (p, number(uid)))
                    .collect();
                out.extend(sort_context_update(context, "REMOVEFROM", &removals));
                out.extend(sort_context_update(context, "ADDTO", &additions));
                return true;
            }
            out.extend(context_update(context, "REMOVEFROM", &removed, &numbers));
            out.extend(context_update(context, "ADDTO", &added, &numbers));
            true
        });
        self.contexts = contexts;
        out
    }

    /// Message numbers in `key` as the UIDs they name now (RFC 5267 4.3).
    fn freeze_sequences(&self, key: &SearchKey) -> SearchKey {
        match key {
            SearchKey::Sequence(set) => {
                let known = self.selected.as_ref().map_or(&[][..], |s| &s.known[..]);
                let star = u32::try_from(known.len()).unwrap_or(u32::MAX);
                let uids: Vec<u32> = known
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| {
                        set.includes(u32::try_from(index + 1).unwrap_or(u32::MAX), star)
                    })
                    .map(|(_, (uid, _))| *uid)
                    .collect();
                SearchKey::Uid(SequenceSet::from_sorted(&uids))
            }
            SearchKey::Not(inner) => SearchKey::Not(Box::new(self.freeze_sequences(inner))),
            SearchKey::Or(left, right) => SearchKey::Or(
                Box::new(self.freeze_sequences(left)),
                Box::new(self.freeze_sequences(right)),
            ),
            SearchKey::And(keys) => {
                SearchKey::And(keys.iter().map(|key| self.freeze_sequences(key)).collect())
            }
            other => other.clone(),
        }
    }

    /// Messages of `snapshot` the client can address, numbered as it was told
    /// (`selected.known`), so another session's expunge cannot shift them.
    /// New messages are announced first with EXISTS (allowed during any
    /// command); expunged ones keep their number until `mailbox_updates`.
    fn addressable<'s>(
        &mut self,
        snapshot: &'s MailboxSnapshot,
        out: &mut Vec<Vec<u8>>,
    ) -> Vec<(u32, &'s Message)> {
        let Some(selected) = self.selected.as_mut() else {
            return Vec::new();
        };
        let known: HashSet<u32> = selected.known.iter().map(|(uid, _)| *uid).collect();
        let mut added: Vec<(u32, Vec<String>)> = snapshot
            .messages
            .iter()
            .filter(|message| !known.contains(&message.uid))
            .map(|message| (message.uid, message.flags.clone()))
            .collect();
        let new: HashSet<u32> = added.iter().map(|(uid, _)| *uid).collect();
        if !added.is_empty() {
            added.sort_by_key(|(uid, _)| *uid);
            selected.known.extend(added);
            out.push(untagged(&format!("{} EXISTS", selected.known.len())));
        }
        let by_uid: std::collections::HashMap<u32, &Message> = snapshot
            .messages
            .iter()
            .map(|message| (message.uid, message))
            .collect();
        let candidates = self.context_candidates(&new, &by_uid);
        out.extend(self.context_refresh(&candidates));
        let Some(selected) = self.selected.as_ref() else {
            return Vec::new();
        };
        selected
            .known
            .iter()
            .enumerate()
            .filter_map(|(index, (uid, _))| {
                Some((
                    u32::try_from(index + 1).unwrap_or(u32::MAX),
                    *by_uid.get(uid)?,
                ))
            })
            .collect()
    }

    /// `*` for a sequence set: the highest number the client was told, or
    /// the highest UID of `view`.
    fn star(&self, uid: bool, view: &[(u32, &Message)]) -> u32 {
        if uid {
            view.iter()
                .map(|(_, message)| message.uid)
                .max()
                .unwrap_or(0)
        } else {
            self.selected.as_ref().map_or(0, |selected| {
                u32::try_from(selected.known.len()).unwrap_or(u32::MAX)
            })
        }
    }

    /// Record flags the client was just sent, so NOOP does not repeat them.
    fn note_flags(&mut self, sequence: u32, uid: u32, flags: &[String]) {
        if let Some(entry) = self.selected.as_mut().and_then(|selected| {
            selected
                .known
                .get_mut(usize::try_from(sequence).ok()?.checked_sub(1)?)
        }) && entry.0 == uid
        {
            entry.1 = flags.to_vec();
        }
    }

    /// Drop expunged UIDs the client was just sent EXPUNGE for.
    fn forget_known(&mut self, uids: &HashSet<u32>) {
        if let Some(selected) = self.selected.as_mut() {
            selected.known.retain(|(uid, _)| !uids.contains(uid));
        }
    }

    fn handle_append(
        &mut self,
        tag: String,
        mailbox: String,
        flags: Vec<String>,
        date: Option<std::time::SystemTime>,
        annotations: &[crate::imap_annotate::AnnotationWrite],
        message: Vec<u8>,
    ) -> Vec<Vec<u8>> {
        if !matches!(
            self.state,
            SessionState::Authenticated | SessionState::Selected
        ) {
            return vec![bad_state(&tag)];
        }
        if message.len() > self.limits.max_message_bytes {
            return vec![tagged_no(&tag, "[LIMIT] Message too large")];
        }
        let _large_guard = if message.len() > LARGE_OP_THRESHOLD {
            match large_op_permits().try_acquire() {
                Ok(permit) => Some(permit),
                Err(_) => return vec![tagged_no(&tag, "[LIMIT] Server busy")],
            }
        } else {
            None
        };
        if let Some(refusal) = annotation_refusal(annotations) {
            return vec![tagged_no(&tag, refusal)];
        }
        let uid_validity = match self.mailbox.uid_validity(&mailbox) {
            Ok(Some(uid_validity)) => uid_validity,
            Ok(None) => return vec![tagged_no(&tag, "[TRYCREATE] Mailbox does not exist")],
            Err(error) => return vec![tagged_no(&tag, mailbox_error_text(error))],
        };
        match self.mailbox.append(&mailbox, &message, &flags) {
            Ok(uid) => {
                if let Some(date) = date {
                    // The message is stored; a date that cannot be set keeps the arrival time.
                    let _ = self.mailbox.set_internal_date(&mailbox, uid, date);
                }
                if !annotations.is_empty() {
                    if let Err(error) = self.mailbox.set_annotations(&mailbox, &[uid], annotations)
                    {
                        // APPEND is all or nothing: take the message back out.
                        let deleted = FlagUpdate {
                            mode: StoreMode::Add,
                            flags: vec!["\\Deleted".to_owned()],
                        };
                        let _ = self.mailbox.store_flags(&mailbox, uid, &deleted);
                        let _ = self.mailbox.expunge(&mailbox, &[uid]);
                        let text = match error {
                            MailboxError::Limit => "[ANNOTATE TOOMANY] Too many annotations",
                            error => mailbox_error_text(error),
                        };
                        return vec![tagged_no(&tag, text)];
                    }
                    self.annotation_rebaseline();
                }
                let mut out = Vec::new();
                if self
                    .selected
                    .as_ref()
                    .is_some_and(|selected| same_mailbox(&selected.name, &mailbox))
                {
                    out.extend(self.mailbox_updates());
                }
                out.push(tagged_ok(
                    &tag,
                    &format!("[APPENDUID {uid_validity} {uid}] APPEND completed"),
                ));
                out
            }
            Err(MailboxError::NotFound) => {
                vec![tagged_no(&tag, "[TRYCREATE] Mailbox does not exist")]
            }
            Err(error) => vec![tagged_no(&tag, mailbox_error_text(error))],
        }
    }

    /// Mark the session CONDSTORE-aware. The first time, with a mailbox
    /// selected, report its HIGHESTMODSEQ (RFC 7162 3.1).
    fn enable_condstore(&mut self) -> Vec<Vec<u8>> {
        if std::mem::replace(&mut self.condstore, true) {
            return Vec::new();
        }
        let Some(selected) = self.selected.as_ref() else {
            return Vec::new();
        };
        match self.mailbox.snapshot(&selected.name) {
            Ok(Some(snapshot)) => vec![untagged(&modseq_status(&snapshot))],
            _ => Vec::new(),
        }
    }

    fn handle_select(
        &mut self,
        tag: String,
        mailbox: String,
        read_only: bool,
        qresync: Option<Qresync>,
    ) -> Vec<Vec<u8>> {
        // RFC 7162 3.2.11 / RFC 9051 6.3.2: the end of the previous
        // mailbox's responses.
        let closed = (self.qresync || self.rev2) && self.selected.is_some();
        // RFC 3501 6.3.1: a failed SELECT leaves no mailbox selected, so a
        // later CLOSE cannot expunge the previous one.
        self.deselect();
        let failed = |text: &str| {
            let mut out = Vec::new();
            if closed {
                out.push(untagged("OK [CLOSED] Previous mailbox closed"));
            }
            out.push(tagged_no(&tag, text));
            out
        };
        let snapshot = match self.mailbox.snapshot(&mailbox) {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return failed("[NONEXISTENT] Mailbox does not exist"),
            Err(error) => return failed(mailbox_error_text(error)),
        };
        if snapshot.messages.len() > self.limits.max_messages {
            return failed("[LIMIT] Mailbox has too many messages");
        }
        let count = snapshot.messages.len();
        let uid_next = snapshot
            .messages
            .iter()
            .map(|message| message.uid)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(snapshot.uid_next);
        // The folder's keywords in use; `\*`: clients may create more.
        let mut keywords = BTreeSet::new();
        for message in &snapshot.messages {
            keywords.extend(message.flags.iter().filter(|flag| !flag.starts_with('\\')));
        }
        let mut flags = "\\Answered \\Flagged \\Deleted \\Seen \\Draft".to_owned();
        for keyword in keywords {
            flags.push(' ');
            flags.push_str(keyword);
        }
        let permanent = if read_only {
            String::new()
        } else {
            format!("{flags} \\*")
        };
        let status = if read_only { "READ-ONLY" } else { "READ-WRITE" };
        let command = if read_only { "EXAMINE" } else { "SELECT" };
        let mut lines = vec![
            untagged(&format!("FLAGS ({flags})")),
            untagged(&format!("{count} EXISTS")),
            untagged(&format!(
                "OK [UIDVALIDITY {}] UIDs valid",
                snapshot.uid_validity
            )),
            untagged(&format!("OK [UIDNEXT {uid_next}] Predicted next UID")),
            untagged(&format!(
                "OK [PERMANENTFLAGS ({permanent})] Permanent flags"
            )),
        ];
        if self.rev2 {
            // RFC 9051 6.3.2: the mailbox's LIST reply (RECENT is gone).
            lines.push(self.list_line(&mailbox, false).unwrap_or_else(|| {
                format!(
                    "* LIST () {} {}\r\n",
                    quote_string(&self.mailbox.delimiter().to_string()),
                    quote_string(&self.name_out(&mailbox))
                )
                .into_bytes()
            }));
        } else {
            lines.insert(2, untagged("0 RECENT"));
        }
        if closed {
            lines.insert(0, untagged("OK [CLOSED] Previous mailbox closed"));
        }
        if self.condstore {
            lines.push(untagged(&modseq_status(&snapshot)));
        }
        // RFC 5257 4.1: a read-only (shared) mailbox shows its values but
        // takes no writes.
        if self.mailbox.extensions().annotate {
            let level = if read_only || self.mailbox.read_only(&mailbox) {
                "READ-ONLY".to_owned()
            } else {
                crate::imap_annotate::MAX_VALUE_BYTES.to_string()
            };
            lines.push(untagged(&format!("OK [ANNOTATIONS {level}] Annotations")));
        }
        if let Some(qresync) = qresync
            .filter(|q| q.uid_validity == snapshot.uid_validity && snapshot.highest_modseq > 0)
        {
            // Same as UID FETCH known (FLAGS) (CHANGEDSINCE m VANISHED).
            let known = qresync.known.unwrap_or_else(|| SequenceSet {
                ranges: vec![SequenceRange {
                    from: SequenceValue::Number(1),
                    to: SequenceValue::Star,
                }],
                resolved: std::cell::RefCell::new(None),
                saved: false,
            });
            let max_uid = uid_next.saturating_sub(1);
            let mut used = lines.iter().map(Vec::len).sum::<usize>();
            let mut changes = Vec::new();
            if let Some(vanished) = vanished_since(&snapshot, &known, max_uid, qresync.modseq) {
                changes.push(untagged(&format!("VANISHED (EARLIER) {vanished}")));
            }
            for (index, message) in snapshot.messages.iter().enumerate() {
                if message.modseq > qresync.modseq && known.includes(message.uid, max_uid) {
                    changes.push(untagged(&format!(
                        "{} FETCH (UID {} FLAGS ({}) MODSEQ ({}))",
                        index + 1,
                        message.uid,
                        render_flags(&message.flags),
                        message.modseq
                    )));
                }
            }
            for line in changes {
                if !push_bounded(&mut lines, &mut used, self.limits.max_response_bytes, line) {
                    return failed("[LIMIT] Response exceeds limit");
                }
            }
        }
        lines.push(tagged_ok(&tag, &format!("[{status}] {command} completed")));
        let total: usize = lines.iter().map(Vec::len).sum();
        if total > self.limits.max_response_bytes {
            return failed("[LIMIT] Response exceeds limit");
        }
        self.selected = Some(SelectedMailbox {
            name: canonical_inbox(mailbox),
            read_only,
            uid_validity: snapshot.uid_validity,
            known: snapshot
                .messages
                .iter()
                .map(|message| (message.uid, message.flags.clone()))
                .collect(),
            change_token: None,
            annotate: false,
        });
        self.state = SessionState::Selected;
        lines
    }

    fn handle_status(
        &mut self,
        tag: String,
        mailbox: String,
        items: Vec<StatusItem>,
    ) -> Vec<Vec<u8>> {
        let mut prefix = Vec::new();
        if items.contains(&StatusItem::HighestModseq) {
            if !self.mailbox.extensions().condstore {
                return vec![tagged_bad(&tag, "CONDSTORE is not supported")];
            }
            prefix = self.enable_condstore();
        }
        // MESSAGES/UNSEEN come from file names alone; the rest need a listing.
        let needs_listing = items.iter().any(|item| {
            !matches!(
                item,
                StatusItem::Messages | StatusItem::Unseen | StatusItem::Recent
            )
        });
        let found = if needs_listing {
            self.mailbox.snapshot(&mailbox).map(|snapshot| {
                snapshot.map(|snapshot| {
                    let mut status = MailboxStatus {
                        total: snapshot.messages.len(),
                        uid_validity: snapshot.uid_validity,
                        uid_next: snapshot
                            .messages
                            .iter()
                            .map(|message| message.uid)
                            .max()
                            .unwrap_or(0)
                            .saturating_add(1)
                            .max(snapshot.uid_next),
                        highest_modseq: snapshot.highest_modseq,
                        ..MailboxStatus::default()
                    };
                    for message in &snapshot.messages {
                        status.size = status.size.saturating_add(message.size);
                        if !has_flag(&message.flags, "\\Seen") {
                            status.unseen += 1;
                        }
                        if has_flag(&message.flags, "\\Deleted") {
                            status.deleted += 1;
                            status.deleted_size = status.deleted_size.saturating_add(message.size);
                        }
                    }
                    status
                })
            })
        } else {
            self.mailbox.counts(&mailbox).map(|counts| {
                counts.map(|(total, unseen)| MailboxStatus {
                    total,
                    unseen,
                    ..MailboxStatus::default()
                })
            })
        };
        let status = match found {
            Ok(Some(found)) => found,
            Ok(None) => {
                return vec![tagged_no(&tag, "[NONEXISTENT] Mailbox does not exist")];
            }
            Err(error) => return vec![tagged_no(&tag, mailbox_error_text(error))],
        };
        if status.total > self.limits.max_messages {
            return vec![tagged_no(&tag, "[LIMIT] Mailbox has too many messages")];
        }
        let mut rendered = Vec::with_capacity(items.len());
        for item in items {
            rendered.push(match item {
                StatusItem::Messages => format!("MESSAGES {}", status.total),
                StatusItem::Recent => "RECENT 0".to_owned(),
                StatusItem::UidNext => format!("UIDNEXT {}", status.uid_next),
                StatusItem::UidValidity => format!("UIDVALIDITY {}", status.uid_validity),
                StatusItem::Unseen => format!("UNSEEN {}", status.unseen),
                StatusItem::Size => format!("SIZE {}", status.size),
                StatusItem::Deleted => format!("DELETED {}", status.deleted),
                // STORAGE units (1024 octets), rounded up.
                StatusItem::DeletedStorage => {
                    format!("DELETED-STORAGE {}", status.deleted_size.div_ceil(1024))
                }
                StatusItem::HighestModseq => format!("HIGHESTMODSEQ {}", status.highest_modseq),
            });
        }
        let line = format!(
            "* STATUS {} ({})\r\n",
            quote_string(&self.name_out(&mailbox)),
            rendered.join(" ")
        );
        if line.len() > self.limits.max_response_bytes {
            return vec![tagged_no(&tag, "[LIMIT] Response exceeds limit")];
        }
        let mut out = prefix;
        out.push(line.into_bytes());
        out.push(tagged_ok(&tag, "STATUS completed"));
        out
    }

    /// FETCH answered in one piece (NOTIFY's MessageNew attributes).
    fn handle_fetch(
        &mut self,
        tag: String,
        uid: bool,
        set: SequenceSet,
        items: Vec<FetchItem>,
        changed_since: Option<u64>,
        vanished: bool,
    ) -> Vec<Vec<u8>> {
        self.fetch_from(PendingFetch {
            tag,
            uid,
            set,
            items,
            changed_since,
            vanished,
            after: 0,
            oversize: false,
            resumable: false,
        })
    }

    /// FETCH from the message after `after` on. A resumable FETCH that
    /// reaches the response budget stops after a whole message and leaves
    /// `pending_fetch` set; the tagged reply comes with the last piece.
    fn fetch_from(&mut self, request: PendingFetch) -> Vec<Vec<u8>> {
        let PendingFetch {
            tag,
            uid,
            set,
            items,
            changed_since,
            vanished,
            after,
            oversize: earlier_oversize,
            resumable,
        } = request;
        let resume_items = items.clone();
        let Some(selected) = self.selected_ref() else {
            return vec![bad_state(&tag)];
        };
        let mut out = self.qresync_flush(uid);
        let snapshot = match self.snapshot_for(&selected.name, &tag) {
            Ok(snapshot) => snapshot,
            Err(responses) => {
                out.extend(responses);
                return out;
            }
        };
        let mut effective = items;
        if uid && !effective.iter().any(|item| matches!(item, FetchItem::Uid)) {
            effective.insert(0, FetchItem::Uid);
        }
        if changed_since.is_some() && !effective.contains(&FetchItem::Modseq) {
            effective.push(FetchItem::Modseq);
        }
        let view = self.addressable(&snapshot, &mut out);
        let star = self.star(uid, &view);
        let mut annotations: std::collections::HashMap<u32, Vec<crate::imap_annotate::Annotation>> =
            std::collections::HashMap::new();
        if effective
            .iter()
            .any(|item| matches!(item, FetchItem::Annotation { .. }))
        {
            let wanted: Vec<u32> = view
                .iter()
                .filter(|(sequence, m)| set.includes(if uid { m.uid } else { *sequence }, star))
                .map(|(_, m)| m.uid)
                .collect();
            // A long UID list costs more than reading the mailbox's few values.
            let uids = (wanted.len() <= 10_000).then_some(wanted.as_slice());
            match self.mailbox.annotations(&selected.name, uids) {
                Ok(found) => {
                    for value in found {
                        annotations.entry(value.uid).or_default().push(value);
                    }
                }
                Err(_) => {
                    out.push(tagged_no(&tag, "[CANNOT] No annotations in this mailbox"));
                    return out;
                }
            }
        }
        if let Some(since) = changed_since.filter(|_| vanished) {
            let max_uid = star.max(snapshot.uid_next.saturating_sub(1));
            if let Some(gone) = vanished_since(&snapshot, &set, max_uid, since) {
                out.push(untagged(&format!("VANISHED (EARLIER) {gone}")));
            }
        }
        let mut used = 0usize;
        let mut limited = false;
        let mut oversize = earlier_oversize;
        let mut seen_now: Vec<(u32, u32, Vec<String>)> = Vec::new();
        let mut last_key = None;
        let has_flags_item = effective
            .iter()
            .any(|item| matches!(item, FetchItem::Flags));
        for (sequence, message) in view {
            let key = if uid { message.uid } else { sequence };
            if key <= after
                || !set.includes(key, star)
                || changed_since.is_some_and(|n| message.modseq <= n)
            {
                continue;
            }
            let loaded;
            let mut full_body = false;
            let mut _large_guard = None;
            let message = if effective.iter().any(FetchItem::needs_body) {
                // Phones fetch headers of thousands of messages at once; for
                // those only the header block is read, not every message.
                let headers_only = effective
                    .iter()
                    .filter(|item| item.needs_body())
                    .all(FetchItem::header_only);
                // One oversize body is left out; the others are still sent.
                if !headers_only && message.size > self.limits.max_message_bytes as u64 {
                    oversize = true;
                    continue;
                }
                if !headers_only && message.size > LARGE_OP_THRESHOLD as u64 {
                    match large_op_permits().try_acquire() {
                        Ok(permit) => _large_guard = Some(permit),
                        Err(_) => {
                            out.push(tagged_no(&tag, "[LIMIT] Server busy"));
                            return out;
                        }
                    }
                }
                let loaded_message = if headers_only {
                    let mut copy = message.clone();
                    match self.mailbox.load_header(&selected.name, &mut copy) {
                        // Its header is sent rewritten if the body has NUL.
                        Ok(()) if crate::imap_mime::binary_message(&copy.raw) => {
                            full_body = true;
                            self.with_body(&selected.name, message)
                        }
                        result => result.map(|()| copy),
                    }
                } else {
                    full_body = true;
                    self.with_body(&selected.name, message)
                };
                match loaded_message {
                    Ok(full) => {
                        loaded = full;
                        &loaded
                    }
                    Err(MailboxError::Limit) => {
                        oversize = true;
                        continue;
                    }
                    Err(error) => {
                        out.push(tagged_no(&tag, mailbox_error_text(error)));
                        return out;
                    }
                }
            } else {
                message
            };
            // Every item but BINARY is sent from the NUL-free textual form
            // (RFC 9051 4.3); RFC822.SIZE is its length only when the full
            // body was loaded so header-only fetches keep the stored size.
            let textual = crate::imap_mime::textual(&message.raw).map(|raw| Message {
                size: if full_body {
                    raw.len() as u64
                } else {
                    message.size
                },
                raw,
                ..message.clone()
            });
            let shown = textual.as_ref().unwrap_or(message);
            let mut flags = message.flags.clone();
            let wants_unpeeked_body = effective.iter().any(FetchItem::sets_seen);
            let mark_seen =
                wants_unpeeked_body && !selected.read_only && !has_flag(&flags, "\\Seen");
            // Bound with \Seen included so the size check precedes the update.
            let mut bound_flags = flags.clone();
            if mark_seen {
                bound_flags.push("\\Seen".to_owned());
            }
            // Cache ANNOTATION, ENVELOPE, BODYSTRUCTURE, and numbered-part BODY
            // once for both the size check and final response rendering.
            let mut decoded = Vec::with_capacity(effective.len());
            let prefix = format!("* {sequence} FETCH (");
            let mut bound = prefix.len().saturating_add(2);
            for item in &effective {
                match item {
                    FetchItem::Annotation { entries, attribs } => {
                        let values = annotations.get(&message.uid).map_or(&[][..], Vec::as_slice);
                        let data = render_annotation(entries, attribs, values);
                        bound = bound.saturating_add(data.len().saturating_add(1));
                        decoded.push(Some(data));
                    }
                    FetchItem::Envelope | FetchItem::BodyStructure { .. } => {
                        let data = render_fetch_item(item, shown, &bound_flags);
                        bound = bound.saturating_add(data.len().saturating_add(1));
                        decoded.push(Some(data));
                    }
                    FetchItem::Body { part, .. } if !part.is_empty() => {
                        let data = render_fetch_item(item, shown, &bound_flags);
                        bound = bound.saturating_add(data.len().saturating_add(1));
                        decoded.push(Some(data));
                    }
                    FetchItem::Binary {
                        size,
                        part,
                        partial,
                        ..
                    } => {
                        let data = match (size, partial) {
                            (true, _) => 24,
                            (false, Some(partial)) => partial.count,
                            (false, None) => message.raw.len(),
                        };
                        bound = bound.saturating_add(48 + 11 * part.len() + data + 1);
                        decoded.push(None);
                    }
                    _ => {
                        bound = bound.saturating_add(
                            fetch_item_bound(item, shown, &bound_flags).saturating_add(1),
                        );
                        decoded.push(None);
                    }
                }
            }
            if mark_seen && !has_flags_item {
                let extra_flags = 8 + bound_flags.iter().map(|flag| flag.len() + 1).sum::<usize>();
                bound = bound.saturating_add(extra_flags);
            }
            if used.saturating_add(bound) > self.limits.max_response_bytes {
                if used == 0 {
                    oversize = true;
                    continue;
                }
                limited = true;
                break;
            }
            // BINARY items, rendered only now that the reply is known to fit
            // (so the rendered total is bounded by the response limit), with
            // one decoded part alive at a time.
            for (slot, item) in decoded.iter_mut().zip(&effective) {
                if let FetchItem::Binary {
                    size,
                    part,
                    partial,
                    ..
                } = item
                {
                    let Some(data) = binary_data(message, part) else {
                        out.push(tagged_no(&tag, "[UNKNOWN-CTE] Cannot decode this part"));
                        return out;
                    };
                    *slot = Some(render_binary(*size, part, *partial, data));
                }
            }
            last_key = Some(key);
            let mut marked_now = false;
            if mark_seen {
                let update = FlagUpdate {
                    mode: StoreMode::Add,
                    flags: vec!["\\Seen".to_owned()],
                };
                if let Ok(Some(updated)) =
                    self.mailbox
                        .store_flags_at(&selected.name, message, &update)
                {
                    flags = updated;
                    marked_now = true;
                    seen_now.push((sequence, message.uid, flags.clone()));
                }
            }
            let mut response = prefix.into_bytes();
            for (item_index, item) in effective.iter().enumerate() {
                if item_index > 0 {
                    response.push(b' ');
                }
                match decoded[item_index].take() {
                    Some(data) => response.extend_from_slice(&data),
                    None => response.extend_from_slice(&render_fetch_item(item, shown, &flags)),
                }
            }
            if marked_now && !has_flags_item {
                if !effective.is_empty() {
                    response.push(b' ');
                }
                response.extend_from_slice(&render_fetch_item(&FetchItem::Flags, shown, &flags));
            }
            response.extend_from_slice(b")\r\n");
            used = used.saturating_add(response.len());
            out.push(response);
        }
        if !seen_now.is_empty() {
            for (sequence, uid, flags) in &seen_now {
                self.note_flags(*sequence, *uid, flags);
            }
            if self.condstore {
                let pairs: Vec<(u32, u32)> =
                    seen_now.iter().map(|(seq, uid, _)| (*seq, *uid)).collect();
                // The implicit \Seen gave these a new mod-sequence (RFC 7162 3.2.4).
                out.extend(self.modseq_updates(&selected.name, &pairs));
            }
        }
        if let (true, true, Some(after)) = (limited, resumable, last_key) {
            // Outlook asks for dozens of whole messages at once: send them in
            // budget-sized pieces instead of refusing the rest.
            self.pending_fetch = Some(PendingFetch {
                tag,
                uid,
                set,
                items: resume_items,
                changed_since,
                vanished: false,
                after,
                oversize,
                resumable,
            });
        } else if limited {
            out.push(tagged_no(&tag, "[LIMIT] FETCH response exceeds limit"));
        } else if oversize {
            out.push(tagged_no(&tag, "[LIMIT] Message exceeds limit"));
        } else {
            out.push(tagged_ok(&tag, "FETCH completed"));
        }
        out
    }

    /// With QRESYNC, a UID command first reports pending expunges: FETCH
    /// MODSEQ values above an unreported expunge could otherwise let a
    /// client skip it on its next QRESYNC (RFC 7162 3.2).
    fn qresync_flush(&mut self, uid: bool) -> Vec<Vec<u8>> {
        if uid && self.qresync {
            self.mailbox_updates()
        } else {
            Vec::new()
        }
    }

    /// `* n FETCH (UID u FLAGS (...) MODSEQ (m))` for messages this session
    /// just changed, read back so the new mod-sequences are reported.
    fn modseq_updates(&mut self, mailbox: &str, changed: &[(u32, u32)]) -> Vec<Vec<u8>> {
        let Ok(Some(snapshot)) = self.mailbox.snapshot(mailbox) else {
            return Vec::new();
        };
        let by_uid: std::collections::HashMap<u32, &Message> =
            snapshot.messages.iter().map(|m| (m.uid, m)).collect();
        let mut out = Vec::new();
        let mut used = 0usize;
        for &(sequence, uid) in changed {
            let Some(message) = by_uid.get(&uid) else {
                continue;
            };
            self.note_flags(sequence, uid, &message.flags);
            let line = untagged(&format!(
                "{sequence} FETCH (UID {uid} FLAGS ({}) MODSEQ ({}))",
                render_flags(&message.flags),
                message.modseq
            ));
            if !push_bounded(&mut out, &mut used, self.limits.max_response_bytes, line) {
                break;
            }
        }
        out
    }

    fn handle_store(
        &mut self,
        tag: String,
        uid: bool,
        set: SequenceSet,
        update: FlagUpdate,
        silent: bool,
        unchanged_since: Option<u64>,
    ) -> Vec<Vec<u8>> {
        let Some(selected) = self.selected_ref() else {
            return vec![bad_state(&tag)];
        };
        if selected.read_only {
            return vec![tagged_no(&tag, "[READ-ONLY] Mailbox is read-only")];
        }
        let mut out = self.qresync_flush(uid);
        let snapshot = match self.snapshot_for(&selected.name, &tag) {
            Ok(snapshot) => snapshot,
            Err(responses) => {
                out.extend(responses);
                return out;
            }
        };
        let view = self.addressable(&snapshot, &mut out);
        let star = self.star(uid, &view);
        let mut used = 0usize;
        let mut modified = Vec::new();
        let mut changed = Vec::new();
        let mut restored = Vec::new();
        for (sequence, message) in view {
            let key = if uid { message.uid } else { sequence };
            if !set.includes(key, star) {
                continue;
            }
            // shortcut: checked against this command's listing; a writer that
            // renames the file between the check and the store is not seen.
            if unchanged_since.is_some_and(|n| message.modseq > n) {
                modified.push(key);
                continue;
            }
            match self
                .mailbox
                .store_flags_at(&selected.name, message, &update)
            {
                Ok(Some(flags)) => {
                    self.note_flags(sequence, message.uid, &flags);
                    if !self.contexts.is_empty() {
                        restored.push((
                            sequence,
                            Message {
                                flags: flags.clone(),
                                ..message.clone()
                            },
                        ));
                    }
                    if self.condstore {
                        // Reported below with the new mod-sequence.
                        changed.push((sequence, message.uid));
                    } else if !silent {
                        let line = if uid {
                            format!(
                                "* {sequence} FETCH (UID {} FLAGS ({}))\r\n",
                                message.uid,
                                render_flags(&flags)
                            )
                        } else {
                            format!("* {sequence} FETCH (FLAGS ({}))\r\n", render_flags(&flags))
                        };
                        if !push_bounded(
                            &mut out,
                            &mut used,
                            self.limits.max_response_bytes,
                            line.into_bytes(),
                        ) {
                            out.push(tagged_no(&tag, "[LIMIT] Response exceeds limit"));
                            return out;
                        }
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    out.push(tagged_no(&tag, mailbox_error_text(error)));
                    return out;
                }
            }
        }
        // RFC 7162 3.1.3: UNCHANGEDSINCE reports even with .SILENT.
        if !changed.is_empty() && (!silent || unchanged_since.is_some()) {
            out.extend(self.modseq_updates(&selected.name, &changed));
        }
        out.extend(self.context_refresh(&restored));
        if modified.is_empty() {
            out.push(tagged_ok(&tag, "STORE completed"));
        } else {
            modified.sort_unstable();
            out.push(tagged_ok(
                &tag,
                &format!("[MODIFIED {}] Conditional STORE failed", uid_set(&modified)),
            ));
        }
        out
    }

    /// `STORE set ANNOTATION (...)`: silent, all or nothing (RFC 5257 4.5).
    fn handle_store_annotation(
        &mut self,
        tag: String,
        uid: bool,
        set: SequenceSet,
        writes: Vec<crate::imap_annotate::AnnotationWrite>,
    ) -> Vec<Vec<u8>> {
        let Some(selected) = self.selected_ref() else {
            return vec![bad_state(&tag)];
        };
        if selected.read_only {
            return vec![tagged_no(&tag, "[READ-ONLY] Mailbox is read-only")];
        }
        if let Some(refusal) = annotation_refusal(&writes) {
            return vec![tagged_no(&tag, refusal)];
        }
        let mut out = self.qresync_flush(uid);
        let snapshot = match self.snapshot_for(&selected.name, &tag) {
            Ok(snapshot) => snapshot,
            Err(responses) => {
                out.extend(responses);
                return out;
            }
        };
        let view = self.addressable(&snapshot, &mut out);
        let star = self.star(uid, &view);
        let targets: Vec<(u32, Message)> = view
            .iter()
            .filter(|(sequence, m)| set.includes(if uid { m.uid } else { *sequence }, star))
            .map(|(sequence, m)| (*sequence, (*m).clone()))
            .collect();
        if !targets.is_empty() {
            let uids: Vec<u32> = targets.iter().map(|(_, m)| m.uid).collect();
            match self.mailbox.set_annotations(&selected.name, &uids, &writes) {
                Ok(()) => {}
                Err(MailboxError::Limit) => {
                    out.push(tagged_no(&tag, "[ANNOTATE TOOMANY] Too many annotations"));
                    return out;
                }
                Err(error) => {
                    out.push(tagged_no(&tag, mailbox_error_text(error)));
                    return out;
                }
            }
            // The client's own change is not reported back to it.
            self.annotation_rebaseline();
            // RFC 5257 4.5 / RFC 7162 3.1.3: the new mod-sequences.
            if self.condstore {
                let changed: Vec<(u32, u32)> = targets
                    .iter()
                    .map(|(sequence, message)| (*sequence, message.uid))
                    .collect();
                out.extend(self.modseq_updates(&selected.name, &changed));
            }
            if self.annotation_contexts() {
                out.extend(self.context_refresh(&targets));
            }
        }
        out.push(tagged_ok(&tag, "STORE completed"));
        out
    }

    /// Whether an updating SEARCH or SORT depends on annotations.
    fn annotation_contexts(&self) -> bool {
        self.contexts.iter().any(|context| {
            uses_annotation(&context.criteria)
                || context
                    .sort
                    .as_ref()
                    .is_some_and(|sort| !sort.annotations.is_empty())
        })
    }

    /// `key` with each ANNOTATION key replaced by the UIDs matching it now
    /// (substring of the value, case-insensitive; RFC 5257 4.8).
    fn resolve_annotation_keys<'k>(
        &self,
        mailbox: &str,
        key: &'k SearchKey,
    ) -> std::borrow::Cow<'k, SearchKey> {
        if !uses_annotation(key) {
            return std::borrow::Cow::Borrowed(key);
        }
        // Unreadable annotations match nothing.
        let values = self.mailbox.annotations(mailbox, None).unwrap_or_default();
        fn resolve(key: &SearchKey, values: &[crate::imap_annotate::Annotation]) -> SearchKey {
            match key {
                SearchKey::Annotation {
                    entry,
                    shared,
                    needle,
                } => {
                    let needle = String::from_utf8_lossy(needle).to_lowercase();
                    let mut uids: Vec<u32> = values
                        .iter()
                        .filter(|value| {
                            glob_matches(entry, &value.entry, '/')
                                && shared.is_none_or(|shared| shared == value.shared)
                                && String::from_utf8_lossy(&value.value)
                                    .to_lowercase()
                                    .contains(&needle)
                        })
                        .map(|value| value.uid)
                        .collect();
                    uids.sort_unstable();
                    uids.dedup();
                    SearchKey::Uid(SequenceSet::from_sorted(&uids))
                }
                SearchKey::Not(inner) => SearchKey::Not(Box::new(resolve(inner, values))),
                SearchKey::Or(left, right) => SearchKey::Or(
                    Box::new(resolve(left, values)),
                    Box::new(resolve(right, values)),
                ),
                SearchKey::And(keys) => {
                    SearchKey::And(keys.iter().map(|key| resolve(key, values)).collect())
                }
                other => other.clone(),
            }
        }
        std::borrow::Cow::Owned(resolve(key, &values))
    }

    /// Lowercased values of the SORT ANNOTATION `keys` per UID.
    fn sort_annotations(
        &self,
        mailbox: Option<&str>,
        keys: &[(String, bool)],
        uids: Option<&[u32]>,
    ) -> std::collections::HashMap<u32, Vec<String>> {
        let mut out: std::collections::HashMap<u32, Vec<String>> = std::collections::HashMap::new();
        let Some(mailbox) = mailbox else {
            return out;
        };
        for value in self.mailbox.annotations(mailbox, uids).unwrap_or_default() {
            for (index, (entry, shared)) in keys.iter().enumerate() {
                if *entry == value.entry && *shared == value.shared {
                    let slot = out
                        .entry(value.uid)
                        .or_insert_with(|| vec![String::new(); keys.len()]);
                    slot[index] = String::from_utf8_lossy(&value.value).to_lowercase();
                }
            }
        }
        out
    }

    /// Whether other sessions' annotation changes are reported: SELECT
    /// (ANNOTATE) or NOTIFY AnnotationChange.
    fn annotation_watching(&self) -> bool {
        self.selected.as_ref().is_some_and(|s| s.annotate)
            || self
                .notify
                .as_ref()
                .is_some_and(|n| n.set.groups.iter().any(|(_, e)| e.annotation))
    }

    /// Take the annotation baseline anew (or drop it when nothing watches).
    // shortcut: after the client's own write the whole baseline is re-read, so
    // another session's change since the last poll goes unreported; keep the
    // own write's (key, counter) pairs instead if clients miss such changes.
    fn annotation_rebaseline(&mut self) {
        if self.annotation_watching() {
            self.annotation_watermark = self.mailbox.annotation_watermark().ok();
            self.annotation_seen = self.mailbox.annotation_versions().ok();
        } else {
            self.annotation_watermark = None;
            self.annotation_seen = None;
        }
    }

    /// Annotation changes since the baseline: `* n FETCH (UID u ANNOTATION
    /// (entry ...))` in the selected mailbox (entry names only, RFC 5257
    /// 4.4; RFC 5465 5.1) and STATUS for other watched mailboxes.
    fn annotation_changes(&mut self) -> Vec<Vec<u8>> {
        if !self.annotation_watching() {
            self.annotation_watermark = None;
            self.annotation_seen = None;
            return Vec::new();
        }
        if let Ok(wm) = self.mailbox.annotation_watermark() {
            if self.annotation_watermark == Some(wm) && self.annotation_seen.is_some() {
                return Vec::new();
            }
            self.annotation_watermark = Some(wm);
        }
        let Ok(now) = self.mailbox.annotation_versions() else {
            return Vec::new();
        };
        let Some(before) = self.annotation_seen.replace(now.clone()) else {
            return Vec::new();
        };
        let mut changed: BTreeMap<(String, u32, u32), BTreeSet<String>> = BTreeMap::new();
        for key in before.keys().chain(now.keys()) {
            if before.get(key) != now.get(key) {
                let (mailbox, validity, uid, entry, _) = key;
                changed
                    .entry((mailbox.clone(), *validity, *uid))
                    .or_default()
                    .insert(entry.clone());
            }
        }
        if changed.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let selected = self.selected.as_ref().map(|s| (s.name.clone(), s.annotate));
        let notify_selected = self.notify.as_ref().is_some_and(|n| {
            n.set
                .groups
                .iter()
                .any(|(f, e)| e.annotation && matches!(f, NotifyFilter::Selected { .. }))
        });
        if let Some((name, annotate)) = &selected
            && (*annotate || notify_selected)
        {
            let validity = self.mailbox.uid_validity(name).ok().flatten();
            let numbers = self.known_numbers();
            let mut candidates = Vec::new();
            for ((mailbox, at, uid), entries) in &changed {
                if !same_mailbox(mailbox, name) || Some(*at) != validity {
                    continue;
                }
                let Some(number) = numbers.get(uid) else {
                    continue;
                };
                let names: Vec<&str> = entries.iter().map(String::as_str).collect();
                out.push(untagged(&format!(
                    "{number} FETCH (UID {uid} ANNOTATION ({}))",
                    names.join(" ")
                )));
                if let Ok(Some(message)) = self.mailbox.message_by_uid(name, *uid) {
                    candidates.push((*number, message));
                }
            }
            if self.annotation_contexts() {
                out.extend(self.context_refresh(&candidates));
            }
        }
        let Some(state) = &self.notify else {
            return out;
        };
        let subscriptions = self.mailbox.subscriptions().unwrap_or_default();
        let inboxes = self.notify_inboxes(&state.set);
        let flags = state.set.groups.iter().any(|(_, e)| e.flags);
        let mut names: Vec<String> = changed
            .keys()
            .map(|(mailbox, ..)| mailbox.clone())
            .filter(|mailbox| {
                selected
                    .as_ref()
                    .is_none_or(|(name, _)| !same_mailbox(name, mailbox))
            })
            .filter(|mailbox| {
                state.set.groups.iter().any(|(f, e)| {
                    e.annotation && self.notify_scope(f, mailbox, &subscriptions, inboxes.as_ref())
                })
            })
            .collect();
        names.dedup();
        for name in names {
            out.extend(self.notify_status_line(&name, flags));
        }
        out
    }

    fn handle_expunge(&mut self, tag: String, uid_set: Option<SequenceSet>) -> Vec<Vec<u8>> {
        let Some(selected) = self.selected_ref() else {
            return vec![bad_state(&tag)];
        };
        if selected.read_only {
            return vec![tagged_no(&tag, "[READ-ONLY] Mailbox is read-only")];
        }
        let snapshot = match self.snapshot_for(&selected.name, &tag) {
            Ok(snapshot) => snapshot,
            Err(responses) => return responses,
        };
        let mut out = Vec::new();
        let view = self.addressable(&snapshot, &mut out);
        let max_uid = self.star(true, &view);
        let targets: Vec<(u32, u32)> = view
            .iter()
            .filter(|(_, message)| has_flag(&message.flags, "\\Deleted"))
            .filter(|(_, message)| {
                uid_set
                    .as_ref()
                    .is_none_or(|set| set.includes(message.uid, max_uid))
            })
            .map(|(sequence, message)| (*sequence, message.uid))
            .collect();
        if targets.is_empty() {
            out.push(tagged_ok(&tag, "EXPUNGE completed"));
            return out;
        }
        let uids: Vec<u32> = targets.iter().map(|(_, uid)| *uid).collect();
        let removed = match self.mailbox.expunge(&selected.name, &uids) {
            Ok(removed) => removed,
            Err(error) => {
                out.push(tagged_no(&tag, mailbox_error_text(error)));
                return out;
            }
        };
        let removed: HashSet<u32> = removed.into_iter().collect();
        self.report_expunges(&tag, targets, &removed, out, "EXPUNGE completed")
    }

    /// `* n EXPUNGE` for each removed target (ascending sequence numbers,
    /// shifted as earlier ones go), then drop them from what the client knows.
    fn report_expunges(
        &mut self,
        tag: &str,
        targets: Vec<(u32, u32)>,
        removed: &HashSet<u32>,
        mut out: Vec<Vec<u8>>,
        done: &str,
    ) -> Vec<Vec<u8>> {
        out.extend(self.context_removals(removed));
        self.forget_known(removed);
        if self.qresync {
            let mut gone: Vec<u32> = targets
                .iter()
                .map(|(_, uid)| *uid)
                .filter(|uid| removed.contains(uid))
                .collect();
            if !gone.is_empty() {
                gone.sort_unstable();
                out.push(untagged(&format!("VANISHED {}", uid_set(&gone))));
            }
            // RFC 7162 3.2.7: an expunge reports the new HIGHESTMODSEQ.
            let highest = self
                .selected
                .as_ref()
                .and_then(|s| self.mailbox.snapshot(&s.name).ok().flatten())
                .map(|s| s.highest_modseq)
                .filter(|h| *h > 0 && !gone.is_empty() && done.starts_with("EXPUNGE"));
            out.push(match highest {
                Some(highest) => tagged_ok(tag, &format!("[HIGHESTMODSEQ {highest}] {done}")),
                None => tagged_ok(tag, done),
            });
            return out;
        }
        let mut used = 0usize;
        let mut shifted = 0u32;
        for (sequence, uid) in targets {
            if removed.contains(&uid) {
                let reported = sequence.saturating_sub(shifted).max(1);
                if !push_bounded(
                    &mut out,
                    &mut used,
                    self.limits.max_response_bytes,
                    untagged(&format!("{reported} EXPUNGE")),
                ) {
                    out.push(tagged_no(tag, "[LIMIT] Response exceeds limit"));
                    return out;
                }
                shifted = shifted.saturating_add(1);
            }
        }
        out.push(tagged_ok(tag, done));
        out
    }

    fn handle_copy(
        &mut self,
        tag: String,
        uid: bool,
        set: SequenceSet,
        destination: String,
        remove: bool,
    ) -> Vec<Vec<u8>> {
        let Some(selected) = self.selected_ref() else {
            return vec![bad_state(&tag)];
        };
        let done = if remove {
            "MOVE completed"
        } else {
            "COPY completed"
        };
        if remove && selected.read_only {
            return vec![tagged_no(&tag, "[READ-ONLY] Mailbox is read-only")];
        }
        let same = destination == selected.name
            || (destination.eq_ignore_ascii_case("INBOX")
                && selected.name.eq_ignore_ascii_case("INBOX"));
        if remove && same {
            return vec![tagged_no(&tag, "Cannot move into the same mailbox")];
        }
        let snapshot = match self.snapshot_for(&selected.name, &tag) {
            Ok(snapshot) => snapshot,
            Err(responses) => return responses,
        };
        let mut out = Vec::new();
        let view = self.addressable(&snapshot, &mut out);
        let star = self.star(uid, &view);
        let targets: Vec<(u32, u32)> = view
            .iter()
            .filter(|(sequence, message)| {
                set.includes(if uid { message.uid } else { *sequence }, star)
            })
            .map(|(sequence, message)| (*sequence, message.uid))
            .collect();
        if targets.is_empty() {
            out.push(tagged_ok(&tag, done));
            return out;
        }
        let uids: Vec<u32> = targets.iter().map(|(_, uid)| *uid).collect();
        // Read the bodies to learn from before the copy: a MOVE renames the
        // files away, after which they can no longer be read from the source.
        let learn = self.learner.as_ref().and_then(|learner| {
            let spam = crate::spam_learn::learn_class(&selected.name, &destination)?;
            // Only what the learner would take: at most one queue's worth of
            // messages small enough to learn, so `MOVE 1:* Junk` never pulls
            // a whole mailbox into memory.
            let wanted: HashSet<u32> = uids.iter().copied().collect();
            let mut budget = LEARN_READ_BYTES;
            let bodies: Vec<(u32, Vec<u8>)> = snapshot
                .messages
                .iter()
                .filter(|message| {
                    wanted.contains(&message.uid)
                        && message.size <= crate::spam_learn::MAX_LEARN_BYTES as u64
                })
                .take(crate::spam_learn::QUEUE)
                .take_while(|message| {
                    let fits = message.size <= budget;
                    budget = budget.saturating_sub(message.size);
                    fits
                })
                .filter_map(|message| {
                    let full = self.with_body(&selected.name, message).ok()?;
                    Some((message.uid, full.raw))
                })
                .collect();
            Some((learner.clone(), spam, bodies))
        });
        let (handled, mut pairs) =
            match self
                .mailbox
                .copy_mapped(&selected.name, &uids, &destination, remove)
            {
                Ok(handled) => handled,
                // The EXISTS already announced (`out`) still goes out.
                // shortcut: a MOVE that failed part way leaves the moved
                // messages unreported until the next poll expunges them.
                Err(error) => {
                    out.push(tagged_no(
                        &tag,
                        match error {
                            MailboxError::NotFound => "[TRYCREATE] Mailbox does not exist",
                            error => mailbox_error_text(error),
                        },
                    ));
                    return out;
                }
            };
        let handled: HashSet<u32> = handled.into_iter().collect();
        // Annotations copied along are this session's own change.
        if self.annotation_seen.is_some() {
            self.annotation_rebaseline();
        }
        if let Some((learner, spam, bodies)) = learn {
            for (uid, raw) in &bodies {
                if handled.contains(uid) {
                    learner.offer(self.account.as_deref().unwrap_or("?"), spam, raw);
                }
            }
        }
        // RFC 4315 3 / RFC 6851 4.3: COPYUID, untagged before a MOVE's expunges.
        pairs.sort_unstable();
        let copyuid = match self.mailbox.uid_validity(&destination) {
            Ok(Some(validity)) if !pairs.is_empty() => {
                let (from, to): (Vec<u32>, Vec<u32>) = pairs.into_iter().unzip();
                Some(format!(
                    "[COPYUID {validity} {} {}]",
                    uid_set(&from),
                    uid_set(&to)
                ))
            }
            _ => None,
        };
        if remove {
            if let Some(copyuid) = copyuid {
                out.push(untagged(&format!("OK {copyuid} Moved UIDs")));
            }
            return self.report_expunges(&tag, targets, &handled, out, done);
        }
        out.push(tagged_ok(
            &tag,
            &copyuid.map_or_else(|| done.to_owned(), |copyuid| format!("{copyuid} {done}")),
        ));
        out
    }

    fn handle_close(&mut self, tag: String) -> Vec<Vec<u8>> {
        let Some(selected) = self.selected_ref() else {
            return vec![bad_state(&tag)];
        };
        if !selected.read_only {
            let snapshot = match self.snapshot_for(&selected.name, &tag) {
                Ok(snapshot) => snapshot,
                Err(responses) => return responses,
            };
            let uids: Vec<u32> = snapshot
                .messages
                .iter()
                .filter(|message| has_flag(&message.flags, "\\Deleted"))
                .map(|message| message.uid)
                .collect();
            if !uids.is_empty()
                && let Err(error) = self.mailbox.expunge(&selected.name, &uids)
            {
                return vec![tagged_no(&tag, mailbox_error_text(error))];
            }
        }
        self.deselect();
        vec![tagged_ok(&tag, "CLOSE completed")]
    }

    /// Leave the selected state (CLOSE, UNSELECT, DELETE of that mailbox).
    fn deselect(&mut self) {
        if let Some(old) = self.selected.take() {
            self.notify_refresh_status(&old.name);
        }
        self.state = SessionState::Authenticated;
        // RFC 5182 2.1: the saved result belongs to the selected mailbox.
        self.saved_search.clear();
        // RFC 5267 4.3: updates cease when the mailbox is no longer selected.
        self.contexts.clear();
    }

    /// A stored (modified UTF-7) name as the client expects it.
    fn name_out(&self, name: &str) -> String {
        if self.utf8 {
            crate::imap_utf7::decode_canonical(name).unwrap_or_else(|| name.to_owned())
        } else {
            name.to_owned()
        }
    }

    /// The untagged LIST line of `name` with accurate attributes (and
    /// `\Subscribed` when asked), or `None` if it does not exist.
    fn list_line(&mut self, name: &str, subscribed: bool) -> Option<Vec<u8>> {
        let options = ListOptions {
            return_subscribed: subscribed,
            exact: true,
            ..ListOptions::default()
        };
        let lines = self.handle_list(
            "*".to_owned(),
            String::new(),
            vec![name.to_owned()],
            false,
            options,
        );
        lines.into_iter().find(|line| line.starts_with(b"* LIST "))
    }

    /// Replace `$` (RFC 5182) with the saved result: UIDs for UID commands
    /// and `UID $`, message numbers otherwise.
    fn resolve_saved(&self, command: &mut Command) {
        fn walk(sets: &dyn Fn(bool) -> SequenceSet, key: &mut SearchKey) {
            match key {
                SearchKey::Sequence(set) if set.saved => *set = sets(false),
                SearchKey::Uid(set) if set.saved => *set = sets(true),
                SearchKey::Not(inner) => walk(sets, inner),
                SearchKey::Or(left, right) => {
                    walk(sets, left);
                    walk(sets, right);
                }
                SearchKey::And(keys) => {
                    for inner in keys {
                        walk(sets, inner);
                    }
                }
                _ => {}
            }
        }
        let sets = |uid: bool| self.saved_set(uid);
        match command {
            Command::Fetch { uid, set, .. }
            | Command::Store { uid, set, .. }
            | Command::StoreAnnotation { uid, set, .. }
            | Command::Copy { uid, set, .. }
                if set.saved =>
            {
                *set = sets(*uid);
            }
            Command::Expunge { uid_set: Some(set) } if set.saved => *set = sets(true),
            Command::Search { criteria, .. }
            | Command::Sort { criteria, .. }
            | Command::Thread { criteria, .. } => walk(&sets, criteria),
            _ => {}
        }
    }

    /// In a UTF-8 session every name was encoded canonically, so `R&D` is
    /// looked up as `R&-D`. A folder stored literally (`R&D` from the
    /// webmail, `&AOQ-&AOQ-`) is shown as stored; when the canonical folder
    /// does not exist but the literal one does, the literal one is meant.
    /// With both present the canonical one wins (both are listed as `R&D`;
    /// the literal one stays reachable from IMAP4rev1 sessions and the
    /// webmail). A new name is created canonically, so IMAP4rev1 clients
    /// see it correctly.
    fn stored_name(&self, encoded: &mut String, existing: &mut Option<HashSet<String>>) {
        let Some(literal) = crate::imap_utf7::decode_canonical(encoded) else {
            return;
        };
        if !literal.is_ascii() || literal == *encoded {
            return;
        }
        let names = existing.get_or_insert_with(|| {
            let mut names: HashSet<String> = self
                .mailbox
                .entries()
                .unwrap_or_default()
                .into_iter()
                .map(|entry| entry.name)
                .collect();
            names.extend(self.mailbox.subscriptions().unwrap_or_default());
            names
        });
        if !names.contains(encoded.as_str()) && names.contains(&literal) {
            *encoded = literal;
        }
    }

    fn resolve_names(&self, command: &mut Command) {
        if !self.utf8 {
            return;
        }
        let mut existing = None;
        let mut fix = |name: &mut String| self.stored_name(name, &mut existing);
        match command {
            Command::Select { mailbox, .. }
            | Command::Status { mailbox, .. }
            | Command::Append { mailbox, .. }
            | Command::Copy { mailbox, .. }
            | Command::Create { mailbox }
            | Command::Delete { mailbox }
            | Command::Subscribe { mailbox, .. }
            | Command::Acl { mailbox, .. }
            | Command::GetMetadata { mailbox, .. }
            | Command::SetMetadata { mailbox, .. } => fix(mailbox),
            Command::GetQuota { mailbox, root } => {
                if let Some(mailbox) = mailbox {
                    fix(mailbox);
                }
                fix(root);
            }
            Command::Rename { from, to } => {
                fix(from);
                fix(to);
            }
            Command::Notify(Some(set)) => {
                for (filter, _) in &mut set.groups {
                    if let NotifyFilter::Subtree(names) | NotifyFilter::Mailboxes(names) = filter {
                        names.iter_mut().for_each(&mut fix);
                    }
                }
            }
            _ => {}
        }
    }

    fn saved_set(&self, uid: bool) -> SequenceSet {
        if uid {
            return SequenceSet::from_sorted(&self.saved_search);
        }
        let numbers: Vec<u32> = self
            .selected
            .iter()
            .flat_map(|selected| selected.known.iter().enumerate())
            .filter(|(_, (uid, _))| self.saved_search.binary_search(uid).is_ok())
            .map(|(index, _)| u32::try_from(index + 1).unwrap_or(u32::MAX))
            .collect();
        SequenceSet::from_sorted(&numbers)
    }

    fn handle_search(
        &mut self,
        tag: String,
        uid: bool,
        criteria: &SearchKey,
        ret: Option<SearchReturn>,
    ) -> Vec<Vec<u8>> {
        let mut numbers = Vec::new();
        let mut uids = Vec::new();
        let mut highest = 0u64;
        // RFC 5267 4.3: an updating search's tag may not be reused.
        if ret.is_some_and(|ret| ret.update) && self.contexts.iter().any(|c| c.tag == tag) {
            return vec![tagged_bad(&tag, "Tag reuse")];
        }
        let flushed = self.qresync_flush(uid);
        let save = ret.is_some_and(|ret| ret.save);
        let mut out = match self.search_hits(&tag, criteria, SearchLoad::Nothing, |seq, m| {
            numbers.push(if uid { m.uid } else { seq });
            uids.push(m.uid);
            highest = highest.max(m.modseq);
        }) {
            Ok(out) => out,
            Err(mut out) => {
                // RFC 5182 2.1: a failed (NO) SEARCH with SAVE empties `$`.
                if save
                    && out
                        .last()
                        .is_some_and(|l| l.starts_with(format!("{tag} NO").as_bytes()))
                {
                    self.saved_search.clear();
                }
                out.splice(0..0, flushed);
                return out;
            }
        };
        out.splice(0..0, flushed);
        // RFC 9051 6.4.4: IMAP4rev2 answers ESEARCH, as RETURN does.
        if let Some(ret) = ret.or(self.rev2.then_some(SearchReturn {
            all: true,
            ..SearchReturn::default()
        })) {
            let modseq = (uses_modseq(criteria) && !numbers.is_empty()).then_some(highest);
            let line = esearch_line(&tag, uid, &ret, &numbers, modseq);
            if line.len() > self.limits.max_response_bytes {
                if ret.save {
                    self.saved_search.clear();
                }
                out.push(tagged_no(&tag, "[LIMIT] Response exceeds limit"));
                return out;
            }
            if ret.save {
                // RFC 5182 2.4: MIN/MAX alone save just those messages.
                self.saved_search = match (ret.min, ret.max, ret.all || ret.count) {
                    (_, _, true) | (false, false, _) => uids.clone(),
                    (min, max, false) => {
                        let mut ends = Vec::new();
                        ends.extend(uids.first().filter(|_| min));
                        ends.extend(uids.last().filter(|_| max));
                        ends.dedup();
                        ends
                    }
                };
            }
            if ret.update {
                if self.contexts.len() >= MAX_SEARCH_CONTEXTS {
                    out.push(untagged(&format!(
                        "NO [NOUPDATE {}] Too many updating searches",
                        quote_string(&tag)
                    )));
                } else {
                    let criteria = self.freeze_sequences(criteria);
                    self.contexts.push(SearchContext {
                        tag: tag.clone(),
                        uid,
                        criteria,
                        results: uids.iter().copied().collect(),
                        sort: None,
                    });
                }
            }
            if ret.save
                && !(ret.min || ret.max || ret.all || ret.count || ret.update)
                && ret.partial.is_none()
            {
                out.push(tagged_ok(&tag, "SEARCH completed"));
                return out;
            }
            out.push(line.into_bytes());
            out.push(tagged_ok(&tag, "SEARCH completed"));
            return out;
        }
        let mut line = String::from("* SEARCH");
        for number in &numbers {
            let _ = write!(line, " {number}");
        }
        // RFC 7162 3.1.5: a MODSEQ search reports the highest match.
        if uses_modseq(criteria) && !numbers.is_empty() {
            let _ = write!(line, " (MODSEQ {highest})");
        }
        line.push_str("\r\n");
        if line.len() > self.limits.max_response_bytes {
            out.push(tagged_no(&tag, "[LIMIT] Response exceeds limit"));
            return out;
        }
        out.push(line.into_bytes());
        out.push(tagged_ok(&tag, "SEARCH completed"));
        out
    }

    /// GETQUOTAROOT / GETQUOTA (RFC 9208): every mailbox of the user shares
    /// the same roots, so the mailbox only has to be a valid name.
    fn handle_get_quota(
        &mut self,
        tag: String,
        mailbox: Option<String>,
        root: String,
    ) -> Vec<Vec<u8>> {
        if !self.mailbox.extensions().quota {
            return vec![tagged_bad(&tag, "Unknown command")];
        }
        let roots = match self.mailbox.quota_roots() {
            // A shared mailbox counts against its owner, not this user.
            Ok(_)
                if mailbox
                    .as_deref()
                    .is_some_and(|m| self.mailbox.read_only(m)) =>
            {
                Vec::new()
            }
            Ok(roots) => roots,
            Err(error) => return vec![tagged_no(&tag, mailbox_error_text(error))],
        };
        let quota = |root: &QuotaRoot| {
            untagged(&format!(
                "QUOTA {} (STORAGE {} {})",
                quote_string(&root.name),
                root.used_bytes.div_ceil(1024),
                root.limit_bytes / 1024
            ))
        };
        let mut out = Vec::new();
        match mailbox {
            Some(mailbox) => {
                let mut line = format!("QUOTAROOT {}", quote_string(&self.name_out(&mailbox)));
                for root in &roots {
                    line.push(' ');
                    line.push_str(&quote_string(&root.name));
                }
                out.push(untagged(&line));
                out.extend(roots.iter().map(quota));
                out.push(tagged_ok(&tag, "GETQUOTAROOT completed"));
            }
            None => match roots.iter().find(|r| r.name == root) {
                Some(found) => {
                    out.push(quota(found));
                    out.push(tagged_ok(&tag, "GETQUOTA completed"));
                }
                None => out.push(tagged_no(&tag, "[NONEXISTENT] No such quota root")),
            },
        }
        out
    }

    /// RFC 4314 read side. The user has every right on their own mailboxes
    /// and `lr` on shared ones; ACLs are managed by the administrator, so
    /// SETACL/DELETEACL are refused.
    fn handle_acl(
        &mut self,
        tag: &str,
        verb: &str,
        mailbox: &str,
        identifier: Option<String>,
        change: bool,
    ) -> Vec<Vec<u8>> {
        const OWNER_RIGHTS: &str = "lrswipkxtecda";
        if !self.mailbox.extensions().acl {
            return vec![tagged_bad(tag, "Unknown command")];
        }
        match self.mailbox.uid_validity(mailbox) {
            Ok(Some(_)) => {}
            Ok(None) => return vec![tagged_no(tag, "[NONEXISTENT] Mailbox does not exist")],
            Err(error) => return vec![tagged_no(tag, mailbox_error_text(error))],
        }
        let shared = self.mailbox.read_only(mailbox);
        let name = quote_string(&self.name_out(mailbox));
        let done = format!("{verb} completed");
        if change {
            return vec![tagged_no(
                tag,
                "[NOPERM] Sharing is managed by the administrator",
            )];
        }
        if verb == "MYRIGHTS" {
            let rights = if shared { "lr" } else { OWNER_RIGHTS };
            return vec![
                untagged(&format!("MYRIGHTS {name} {rights}")),
                tagged_ok(tag, &done),
            ];
        }
        // GETACL and LISTRIGHTS need the `a` right.
        if shared {
            return vec![tagged_no(
                tag,
                "[NOPERM] No administer right on this mailbox",
            )];
        }
        let user = quote_string(self.user.as_deref().unwrap_or(""));
        let line = match identifier {
            None => format!("ACL {name} {user} {OWNER_RIGHTS}"),
            Some(identifier) => {
                let owner = self.user.as_deref() == Some(identifier.as_str());
                let required = if owner { OWNER_RIGHTS } else { "\"\"" };
                format!("LISTRIGHTS {name} {} {required}", quote_string(&identifier))
            }
        };
        vec![untagged(&line), tagged_ok(tag, &done)]
    }

    /// GETMETADATA (RFC 5464 4.2): the requested entries that exist, with
    /// their descendants down to `depth`; values over `max_size` are left
    /// out and reported with `[METADATA LONGENTRIES n]`.
    fn handle_get_metadata(
        &mut self,
        tag: String,
        mailbox: String,
        entries: Vec<String>,
        max_size: Option<u64>,
        depth: u8,
    ) -> Vec<Vec<u8>> {
        if !self.mailbox.extensions().metadata {
            return vec![tagged_bad(&tag, "Unknown command")];
        }
        let target = (!mailbox.is_empty()).then_some(mailbox.as_str());
        let stored = match self.mailbox.metadata(target) {
            Ok(stored) => stored,
            Err(error) => return vec![tagged_no(&tag, mailbox_error_text(error))],
        };
        let mut longest = 0u64;
        let mut line =
            format!("* METADATA {} (", quote_string(&self.name_out(&mailbox))).into_bytes();
        let mut found = 0usize;
        for (name, value) in &stored {
            let wanted = entries.iter().any(|entry| {
                name == entry
                    || name.strip_prefix(entry.as_str()).is_some_and(|rest| {
                        rest.starts_with('/')
                            && (depth == 2 || (depth == 1 && !rest[1..].contains('/')))
                    })
            });
            if !wanted {
                continue;
            }
            let size = value.len() as u64;
            if max_size.is_some_and(|max| size > max) {
                longest = longest.max(size);
                continue;
            }
            if found > 0 {
                line.push(b' ');
            }
            found += 1;
            let prefix = if value.contains(&0) { "~" } else { "" };
            line.extend_from_slice(
                format!("{} {prefix}{{{}}}\r\n", quote_string(name), value.len()).as_bytes(),
            );
            line.extend_from_slice(value);
        }
        line.extend_from_slice(b")\r\n");
        if line.len() > self.limits.max_response_bytes {
            return vec![tagged_no(&tag, "[LIMIT] Response exceeds limit")];
        }
        let mut out = Vec::new();
        if found > 0 {
            out.push(line);
        }
        out.push(if longest > 0 {
            tagged_ok(
                &tag,
                &format!("[METADATA LONGENTRIES {longest}] GETMETADATA completed"),
            )
        } else {
            tagged_ok(&tag, "GETMETADATA completed")
        });
        out
    }

    /// SORT and THREAD: SEARCH, then order the hits (RFC 5256).
    fn handle_sort(
        &mut self,
        tag: String,
        uid: bool,
        criteria: &SearchKey,
        order: SortOrder,
        ret: Option<SearchReturn>,
    ) -> Vec<Vec<u8>> {
        use crate::imap_sort::SortItem;
        if ret.is_some_and(|ret| ret.update) && self.contexts.iter().any(|c| c.tag == tag) {
            return vec![tagged_bad(&tag, "Tag reuse")];
        }
        let load = match &order {
            SortOrder::Keys { keys, .. } => sort_load(keys),
            SortOrder::Thread { .. } => SearchLoad::Header,
        };
        let keyed = matches!(order, SortOrder::Keys { .. });
        let mut items = Vec::new();
        let mut highest = 0u64;
        let flushed = self.qresync_flush(uid);
        // Sorted results carry the UID (reported as `sequence` without UID).
        let mut out = match self.search_hits(&tag, criteria, load, |seq, m| {
            let (header, _) = crate::mime::split(&m.raw);
            let number = if uid || keyed { m.uid } else { seq };
            items.push(SortItem::new(number, seq, header, &m.internal_date, m.size));
            highest = highest.max(m.modseq);
        }) {
            Ok(out) => out,
            Err(mut out) => {
                // RFC 5182 2.1: a failed command with SAVE empties `$`.
                if ret.is_some_and(|ret| ret.save) {
                    self.saved_search.clear();
                }
                out.splice(0..0, flushed);
                return out;
            }
        };
        out.splice(0..0, flushed);
        let (line, done) = match order {
            SortOrder::Keys { keys, annotations } => {
                if !annotations.is_empty() {
                    let name = self.selected.as_ref().map(|s| s.name.clone());
                    let values = self.sort_annotations(name.as_deref(), &annotations, None);
                    for item in &mut items {
                        item.annotations = values.get(&item.number).cloned().unwrap_or_default();
                    }
                }
                crate::imap_sort::sort(&mut items, &keys);
                let numbers: Vec<u32> = items
                    .iter()
                    .map(|item| if uid { item.number } else { item.sequence })
                    .collect();
                let modseq = (uses_modseq(criteria) && !items.is_empty()).then_some(highest);
                if let Some(ret) = ret {
                    let line = esearch_line(&tag, uid, &ret, &numbers, modseq);
                    if line.len() > self.limits.max_response_bytes {
                        if ret.save {
                            self.saved_search.clear();
                        }
                        out.push(tagged_no(&tag, "[LIMIT] Response exceeds limit"));
                        return out;
                    }
                    if ret.save {
                        // `$` is a set (mailbox order); MIN/MAX alone save those.
                        let mut saved: Vec<u32> = if ret.all || ret.count || !(ret.min || ret.max) {
                            items.iter().map(|item| item.number).collect()
                        } else {
                            let mut ends = Vec::new();
                            ends.extend(items.first().filter(|_| ret.min).map(|i| i.number));
                            ends.extend(items.last().filter(|_| ret.max).map(|i| i.number));
                            ends
                        };
                        saved.sort_unstable();
                        saved.dedup();
                        self.saved_search = saved;
                    }
                    if ret.update {
                        if self.contexts.len() >= MAX_SEARCH_CONTEXTS
                            || items.len() > MAX_SORT_CONTEXT_ITEMS
                        {
                            out.push(untagged(&format!(
                                "NO [NOUPDATE {}] Cannot keep this sort current",
                                quote_string(&tag)
                            )));
                        } else {
                            let criteria = self.freeze_sequences(criteria);
                            // UIDs break ties from now on: numbers shift on expunge.
                            let ordered: Vec<SortItem> = items
                                .iter()
                                .cloned()
                                .map(|mut item| {
                                    item.sequence = item.number;
                                    item
                                })
                                .collect();
                            self.contexts.push(SearchContext {
                                tag: tag.clone(),
                                uid,
                                criteria,
                                results: items.iter().map(|item| item.number).collect(),
                                sort: Some(SortContext {
                                    keys,
                                    annotations,
                                    items: ordered,
                                }),
                            });
                        }
                    }
                    if ret.save
                        && !(ret.min || ret.max || ret.all || ret.count || ret.update)
                        && ret.partial.is_none()
                    {
                        out.push(tagged_ok(&tag, "SORT completed"));
                        return out;
                    }
                    out.push(line.into_bytes());
                    out.push(tagged_ok(&tag, "SORT completed"));
                    return out;
                }
                let mut line = String::from("* SORT");
                for number in &numbers {
                    let _ = write!(line, " {number}");
                }
                if let Some(highest) = modseq {
                    let _ = write!(line, " (MODSEQ {highest})");
                }
                (line, "SORT completed")
            }
            SortOrder::Thread { references } => {
                let threads = if references {
                    crate::imap_sort::thread_references(&items)
                } else {
                    crate::imap_sort::thread_ordered_subject(&items)
                };
                let mut line = String::from("* THREAD");
                if !threads.is_empty() {
                    line.push(' ');
                    line.push_str(&threads);
                }
                (line, "THREAD completed")
            }
        };
        if line.len() + 2 > self.limits.max_response_bytes {
            out.push(tagged_no(&tag, "[LIMIT] Response exceeds limit"));
            return out;
        }
        out.push(format!("{line}\r\n").into_bytes());
        out.push(tagged_ok(&tag, done));
        out
    }

    /// Run `criteria` over the selected mailbox and call `hit` with each
    /// matching message (content loaded to at least `extra`). Returns the
    /// untagged responses (new EXISTS) to send before the result.
    fn search_hits(
        &mut self,
        tag: &str,
        criteria: &SearchKey,
        extra: SearchLoad,
        mut hit: impl FnMut(u32, &Message),
    ) -> Result<Vec<Vec<u8>>, Vec<Vec<u8>>> {
        let Some(selected) = self.selected_ref() else {
            return Err(vec![bad_state(tag)]);
        };
        let mut out = Vec::new();
        if uses_modseq(criteria) {
            if !self.mailbox.extensions().condstore {
                return Err(vec![tagged_bad(tag, "CONDSTORE is not supported")]);
            }
            out.extend(self.enable_condstore());
        }
        let snapshot = self.snapshot_for(&selected.name, tag)?;
        let view = self.addressable(&snapshot, &mut out);
        let count = self.star(false, &view);
        let max_uid = self.star(true, &view);
        let resolved = self.resolve_annotation_keys(&selected.name, criteria);
        let criteria = resolved.as_ref();
        let load = search_load(criteria).max(extra);
        // Bounds the disk reads of one SEARCH (it also runs on after a disconnect).
        let mut budget = self.limits.max_search_bytes;
        for (sequence, message) in view {
            if self.cancel.load(std::sync::atomic::Ordering::Relaxed) {
                out.push(tagged_no(tag, "Search cancelled"));
                return Err(out);
            }
            let loaded;
            let message = if load == SearchLoad::Nothing {
                message
            } else {
                let mut copy = message.clone();
                let result = if load == SearchLoad::Body {
                    self.mailbox.load_body(&selected.name, &mut copy)
                } else {
                    self.mailbox.load_header(&selected.name, &mut copy)
                };
                // A vanished, unreadable or oversize message just does not match.
                if result.is_err() {
                    continue;
                }
                let Some(left) = budget.checked_sub(copy.raw.len()) else {
                    out.push(tagged_no(tag, "[LIMIT] Search reads too much mail"));
                    return Err(out);
                };
                budget = left;
                loaded = copy;
                &loaded
            };
            if search_matches(criteria, message, sequence, count, max_uid) {
                hit(sequence, message);
            }
        }
        Ok(out)
    }
}

/// Split a change of watched names into `(old, new)` renames, created and
/// deleted names. A rename keeps the mailbox's UIDVALIDITY; as that is a
/// time in seconds, only a value exactly one gone and one new top-level
/// name share counts. Children moved with a renamed parent get no event of
/// their own (RFC 5465 5.4).
fn renames(
    before: &BTreeMap<String, Option<u32>>,
    after: &BTreeMap<String, Option<u32>>,
    delimiter: char,
) -> (Vec<(String, String)>, Vec<String>, Vec<String>) {
    type Names = Vec<(String, Option<u32>)>;
    let below = |name: &str, parent: &str| {
        name.strip_prefix(parent)
            .and_then(|rest| rest.strip_prefix(delimiter))
            .map(str::to_owned)
    };
    let changed = |from: &BTreeMap<String, Option<u32>>, other: &BTreeMap<String, Option<u32>>| {
        from.iter()
            .filter(|(name, _)| !other.contains_key(*name))
            .map(|(name, validity)| (name.clone(), *validity))
            .collect::<Names>()
    };
    let (gone, new) = (changed(before, after), changed(after, before));
    // Names whose parent is not changing too.
    let tops = |list: &Names| {
        list.iter()
            .filter(|(name, _)| !list.iter().any(|(parent, _)| below(name, parent).is_some()))
            .cloned()
            .collect::<Names>()
    };
    let (gone_tops, new_tops) = (tops(&gone), tops(&new));
    let unique = |list: &Names, validity: u32| {
        let mut found = list.iter().filter(|(_, v)| *v == Some(validity));
        match (found.next(), found.next()) {
            (Some((name, _)), None) => Some(name.clone()),
            _ => None,
        }
    };
    let pairs: Vec<(String, String)> = new_tops
        .iter()
        .filter_map(|(name, validity)| {
            let validity = (*validity)?;
            unique(&new_tops, validity)?;
            Some((unique(&gone_tops, validity)?, name.clone()))
        })
        .collect();
    // A child that left with a renamed parent and arrived under its new name.
    let moved = |old: &str, fresh: &str| {
        pairs.iter().any(|(from, to)| {
            below(old, from).is_some_and(|rest| fresh == format!("{to}{delimiter}{rest}"))
        })
    };
    let created = new
        .iter()
        .map(|(name, _)| name.clone())
        .filter(|name| {
            !pairs.iter().any(|(_, to)| to == name) && !gone.iter().any(|(old, _)| moved(old, name))
        })
        .collect();
    let deleted = gone
        .iter()
        .map(|(name, _)| name.clone())
        .filter(|name| {
            !pairs.iter().any(|(from, _)| from == name)
                && !new.iter().any(|(fresh, _)| moved(name, fresh))
        })
        .collect();
    (pairs, created, deleted)
}

/// A LIST line with the OLDNAME extended data item (RFC 5465 5.4, RFC 9051
/// 6.3.9.7).
fn with_oldname(mut line: Vec<u8>, old: &str) -> Vec<u8> {
    if line.ends_with(b"\r\n") {
        line.truncate(line.len() - 2);
    }
    line.extend_from_slice(format!(" (\"OLDNAME\" ({}))\r\n", quote_string(old)).as_bytes());
    line
}

/// `* ESEARCH (TAG ..) [UID] ADDTO|REMOVEFROM (0 set)` for `uids` of an
/// updating search, by message number unless it was a UID SEARCH; position
/// 0 lets the client keep mailbox order (RFC 5267 4.3.3).
fn context_update(
    context: &SearchContext,
    what: &str,
    uids: &[u32],
    numbers: &std::collections::HashMap<u32, u32>,
) -> Option<Vec<u8>> {
    let mut values: Vec<u32> = if context.uid {
        uids.to_vec()
    } else {
        uids.iter()
            .filter_map(|uid| numbers.get(uid).copied())
            .collect()
    };
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    let mut line = format!("* ESEARCH (TAG {})", quote_string(&context.tag));
    if context.uid {
        line.push_str(" UID");
    }
    let _ = write!(line, " {what} (0 {})\r\n", uid_set(&values));
    Some(line.into_bytes())
}

/// `* ESEARCH` for SEARCH or SORT RETURN; `numbers` in result order (mailbox
/// order for SEARCH, sort order for SORT, RFC 5267 3), CRLF-terminated.
fn esearch_line(
    tag: &str,
    uid: bool,
    ret: &SearchReturn,
    numbers: &[u32],
    modseq: Option<u64>,
) -> String {
    let mut line = format!("* ESEARCH (TAG {})", quote_string(tag));
    if uid {
        line.push_str(" UID");
    }
    if let (true, Some(min)) = (ret.min, numbers.first()) {
        let _ = write!(line, " MIN {min}");
    }
    if let (true, Some(max)) = (ret.max, numbers.last()) {
        let _ = write!(line, " MAX {max}");
    }
    // `uid_set` keeps the order and only joins ascending runs (3.2).
    if ret.all && !numbers.is_empty() {
        let _ = write!(line, " ALL {}", uid_set(numbers));
    }
    if let Some((low, high)) = ret.partial {
        // Positions past the end return what exists, or NIL (4.4).
        let start = usize::try_from(low - 1).unwrap_or(usize::MAX);
        let end = usize::try_from(high)
            .unwrap_or(usize::MAX)
            .min(numbers.len());
        let found = numbers.get(start..end).filter(|found| !found.is_empty());
        let _ = write!(
            line,
            " PARTIAL ({low}:{high} {})",
            found.map_or_else(|| "NIL".to_owned(), uid_set)
        );
    }
    if ret.count {
        let _ = write!(line, " COUNT {}", numbers.len());
    }
    if let Some(highest) = modseq {
        let _ = write!(line, " MODSEQ {highest}");
    }
    line.push_str("\r\n");
    line
}

/// `(1-based position, UID)` pairs of a sorted context update.
type ContextPairs = Vec<(usize, u32)>;

/// Apply re-tested messages (`Some(item)`: it matches, with its sort values)
/// to a sorted context: the REMOVEFROM pairs, then the ADDTO pairs, as
/// `(1-based position, UID)`. A result whose place does not change is not
/// reported (a flag change rarely moves a message).
fn sort_context_moves(
    sort: &mut SortContext,
    retest: Vec<(u32, Option<crate::imap_sort::SortItem>)>,
    results: &mut BTreeSet<u32>,
) -> (ContextPairs, ContextPairs) {
    let (keys, items) = (&sort.keys, &mut sort.items);
    let before = |x: &crate::imap_sort::SortItem, item: &crate::imap_sort::SortItem| {
        crate::imap_sort::order(x, item, keys).is_lt()
    };
    let positions: HashMap<u32, usize> = items
        .iter()
        .enumerate()
        .map(|(i, item)| (item.number, i))
        .collect();
    let mut changes = Vec::new();
    for (uid, item) in retest {
        match (positions.get(&uid).copied(), item) {
            (None, None) => {}
            (Some(index), Some(item)) => {
                let same_place = (index == 0 || !before(&item, &items[index - 1]))
                    && (index + 1 == items.len() || !before(&items[index + 1], &item));
                if same_place {
                    items[index] = item;
                } else {
                    changes.push((uid, Some(item)));
                }
            }
            (_, item) => changes.push((uid, item)),
        }
    }
    if changes.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let changing: HashSet<u32> = changes.iter().map(|(uid, _)| *uid).collect();
    let mut removals = Vec::new();
    let mut kept = Vec::with_capacity(items.len());
    let mut removed_count = 0usize;
    for (i, item) in items.drain(..).enumerate() {
        if changing.contains(&item.number) {
            results.remove(&item.number);
            removals.push((i + 1 - removed_count, item.number));
            removed_count += 1;
        } else {
            kept.push(item);
        }
    }
    *items = kept;
    let mut additions = Vec::new();
    for (uid, item) in changes {
        if let Some(item) = item {
            let to = items.partition_point(|x| before(x, &item));
            items.insert(to, item);
            results.insert(uid);
            additions.push((to + 1, uid));
        }
    }
    (removals, additions)
}

/// How much of each message a sort by `keys` reads.
fn sort_load(keys: &[(crate::imap_sort::SortKey, bool)]) -> SearchLoad {
    if keys
        .iter()
        .any(|(key, _)| crate::imap_sort::needs_header(*key))
    {
        SearchLoad::Header
    } else {
        SearchLoad::Nothing
    }
}

/// `* ESEARCH ... ADDTO|REMOVEFROM (position number ...)` for a sorted
/// context; each pair applies to the list the previous one left (4.3.3).
fn sort_context_update(
    context: &SearchContext,
    what: &str,
    pairs: &[(usize, u32)],
) -> Option<Vec<u8>> {
    if pairs.is_empty() {
        return None;
    }
    let mut line = format!("* ESEARCH (TAG {})", quote_string(&context.tag));
    if context.uid {
        line.push_str(" UID");
    }
    let _ = write!(line, " {what} (");
    for (index, (position, number)) in pairs.iter().enumerate() {
        if index > 0 {
            line.push(' ');
        }
        let _ = write!(line, "{position} {number}");
    }
    line.push_str(")\r\n");
    Some(line.into_bytes())
}

/// `OK [HIGHESTMODSEQ n]`, or `OK [NOMODSEQ]` for a mailbox without them.
fn modseq_status(snapshot: &MailboxSnapshot) -> String {
    if snapshot.highest_modseq == 0 {
        "OK [NOMODSEQ] No mod-sequences".to_owned()
    } else {
        format!("OK [HIGHESTMODSEQ {}] Highest", snapshot.highest_modseq)
    }
}

/// The VANISHED (EARLIER) set for `known` since `modseq`, or `None`. With no
/// expunge recorded since `modseq` nothing vanished; otherwise every UID of
/// `known` without a message is reported (expunges are not remembered).
fn vanished_since(
    snapshot: &MailboxSnapshot,
    known: &SequenceSet,
    max_uid: u32,
    modseq: u64,
) -> Option<String> {
    if snapshot.last_expunge_modseq != 0 && modseq >= snapshot.last_expunge_modseq {
        return None;
    }
    let mut present: Vec<u32> = snapshot.messages.iter().map(|m| m.uid).collect();
    present.sort_unstable();
    let missing = missing_uids(known, max_uid, &present);
    (!missing.is_empty()).then_some(missing)
}

/// STATUS values of one mailbox.
#[derive(Default)]
struct MailboxStatus {
    highest_modseq: u64,
    total: usize,
    unseen: usize,
    uid_next: u32,
    uid_validity: u32,
    size: u64,
    deleted: usize,
    deleted_size: u64,
}

/// What a SORT or THREAD command orders by.
enum SortOrder {
    Keys {
        keys: Vec<(crate::imap_sort::SortKey, bool)>,
        annotations: Vec<(String, bool)>,
    },
    Thread {
        references: bool,
    },
}

/// How much of each message a SEARCH must read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SearchLoad {
    Nothing,
    Header,
    Body,
}

fn search_load(key: &SearchKey) -> SearchLoad {
    match key {
        SearchKey::Body { .. } => SearchLoad::Body,
        SearchKey::Header { .. } | SearchKey::Date { sent: true, .. } => SearchLoad::Header,
        SearchKey::Not(inner) => search_load(inner),
        SearchKey::Or(left, right) => search_load(left).max(search_load(right)),
        SearchKey::And(keys) => keys
            .iter()
            .map(search_load)
            .max()
            .unwrap_or(SearchLoad::Nothing),
        SearchKey::All
        | SearchKey::Flag { .. }
        | SearchKey::Sequence(_)
        | SearchKey::Uid(_)
        | SearchKey::Date { sent: false, .. }
        | SearchKey::Size { .. }
        | SearchKey::Modseq(_)
        | SearchKey::Annotation { .. }
        | SearchKey::Nothing => SearchLoad::Nothing,
    }
}

/// Whether a search uses the ANNOTATION key.
fn uses_annotation(key: &SearchKey) -> bool {
    match key {
        SearchKey::Annotation { .. } => true,
        SearchKey::Not(inner) => uses_annotation(inner),
        SearchKey::Or(left, right) => uses_annotation(left) || uses_annotation(right),
        SearchKey::And(keys) => keys.iter().any(uses_annotation),
        _ => false,
    }
}

/// An entry name with `*`/`%` wildcards (FETCH and SEARCH, RFC 5257 4.3).
fn valid_entry_pattern(pattern: &str) -> bool {
    matches!(pattern, "*" | "%")
        || ((pattern.starts_with('/') || pattern.starts_with(['*', '%']))
            && pattern.len() <= crate::imap_annotate::MAX_ENTRY_BYTES
            && pattern.bytes().all(crate::imap_annotate::atom_byte))
}

const ANNOTATION_VALUE_PRIV: &str = "value.priv";
const ANNOTATION_VALUE_SHARED: &str = "value.shared";
const ANNOTATION_SIZE_PRIV: &str = "size.priv";
const ANNOTATION_SIZE_SHARED: &str = "size.shared";

/// `NO` text for writes over the limits (RFC 5257 4.5), checked before
/// anything is stored.
fn annotation_refusal(writes: &[crate::imap_annotate::AnnotationWrite]) -> Option<&'static str> {
    if writes.iter().any(|w| {
        w.value
            .as_ref()
            .is_some_and(|v| v.len() > crate::imap_annotate::MAX_VALUE_BYTES)
    }) {
        return Some("[ANNOTATE TOOBIG] Annotation value too large");
    }
    if writes.len() > crate::imap_annotate::MAX_PER_MESSAGE {
        return Some("[ANNOTATE TOOMANY] Too many annotations");
    }
    None
}

/// An annotation value as `NIL`, a quoted string or a literal (`~{n}` when
/// it holds NUL).
fn render_nstring(value: Option<&[u8]>, out: &mut Vec<u8>) {
    let Some(value) = value else {
        out.extend_from_slice(b"NIL");
        return;
    };
    if value.len() <= 1024
        && value
            .iter()
            .all(|b| (0x20..0x7f).contains(b) && !matches!(b, b'"' | b'\\'))
    {
        out.push(b'"');
        out.extend_from_slice(value);
        out.push(b'"');
    } else {
        let marker = if value.contains(&0) { "~" } else { "" };
        out.extend_from_slice(format!("{marker}{{{}}}\r\n", value.len()).as_bytes());
        out.extend_from_slice(value);
    }
}

/// `ANNOTATION (entry (attrib value ...) ...)` for one message: entries
/// matching a wildcard are listed when they hold a value, named entries
/// always (value NIL, size "0" when unset, RFC 5257 3.2.2).
fn render_annotation(
    entries: &[String],
    attribs: &[&'static str],
    values: &[crate::imap_annotate::Annotation],
) -> Vec<u8> {
    let mut names: Vec<&str> = Vec::new();
    for pattern in entries {
        if pattern.contains(['*', '%']) {
            for value in values {
                if glob_matches(pattern, &value.entry, '/')
                    && !names.contains(&value.entry.as_str())
                {
                    names.push(&value.entry);
                }
            }
        } else if !names.contains(&pattern.as_str()) {
            names.push(pattern);
        }
    }
    let mut out = b"ANNOTATION (".to_vec();
    for (index, name) in names.iter().enumerate() {
        if index > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b" (");
        for (at, attrib) in attribs.iter().enumerate() {
            if at > 0 {
                out.push(b' ');
            }
            let shared = attrib.ends_with(".shared");
            let value = values
                .iter()
                .find(|v| v.entry == *name && v.shared == shared)
                .map(|v| v.value.as_slice());
            out.extend_from_slice(attrib.as_bytes());
            out.push(b' ');
            if attrib.starts_with("size") {
                out.extend_from_slice(format!("\"{}\"", value.map_or(0, <[u8]>::len)).as_bytes());
            } else {
                render_nstring(value, &mut out);
            }
        }
        out.push(b')');
    }
    out.push(b')');
    out
}

/// Whether a search uses the MODSEQ key (a CONDSTORE enabling command).
fn uses_modseq(key: &SearchKey) -> bool {
    match key {
        SearchKey::Modseq(_) => true,
        SearchKey::Not(inner) => uses_modseq(inner),
        SearchKey::Or(left, right) => uses_modseq(left) || uses_modseq(right),
        SearchKey::And(keys) => keys.iter().any(uses_modseq),
        _ => false,
    }
}

/// Sorted UIDs as a compact sequence set (`1:3,7`).
fn uid_set(uids: &[u32]) -> String {
    let mut out = String::new();
    let mut index = 0;
    while index < uids.len() {
        let start = uids[index];
        let mut end = start;
        while index + 1 < uids.len() && uids[index + 1] == end.saturating_add(1) {
            index += 1;
            end = uids[index];
        }
        if !out.is_empty() {
            out.push(',');
        }
        if start == end {
            let _ = write!(out, "{start}");
        } else {
            let _ = write!(out, "{start}:{end}");
        }
        index += 1;
    }
    out
}

/// UIDs of `set` (resolved with `*` = `max_uid`) that are not in `present`,
/// as a sequence set; ranges stay ranges, so a huge known set stays cheap.
fn missing_uids(set: &SequenceSet, max_uid: u32, present: &[u32]) -> String {
    // Fill the cache of merged intervals for this `*`.
    set.includes(0, max_uid);
    let cache = set.resolved.borrow();
    let intervals = cache
        .as_ref()
        .map(|(_, merged)| merged.as_slice())
        .unwrap_or(&[]);
    let mut out = Vec::new();
    for &(low, high) in intervals {
        let high = high.min(max_uid);
        let mut next = low.max(1);
        if next > high {
            continue;
        }
        let from = present.partition_point(|&uid| uid < next);
        for &uid in present[from..].iter().take_while(|&&uid| uid <= high) {
            if uid > next {
                out.push((next, uid - 1));
            }
            next = uid.saturating_add(1);
        }
        if next <= high {
            out.push((next, high));
        }
    }
    let mut text = String::new();
    for (low, high) in out {
        if !text.is_empty() {
            text.push(',');
        }
        if low == high {
            let _ = write!(text, "{low}");
        } else {
            let _ = write!(text, "{low}:{high}");
        }
    }
    text
}

/// Attached messages inside attached messages searched with their text.
const SEARCH_MESSAGE_DEPTH: usize = 3;

/// Lowercase text BODY/TEXT match against: the text parts decoded from
/// their transfer encoding and charset (attached messages with their
/// headers and text), after the RFC 2047-decoded header fields for TEXT.
/// Substring semantics (RFC 9051 6.4.4): "port" finds "report". The flag is
/// false when not every part was decoded (too many parts or too deep).
fn decoded_search_text(raw: &[u8], whole: bool) -> (String, bool) {
    let mut text = String::new();
    let complete = append_search_text(raw, whole, 0, &mut text);
    (text.to_lowercase(), complete)
}

fn append_search_text(raw: &[u8], whole: bool, depth: usize, text: &mut String) -> bool {
    if whole {
        for (name, value) in crate::mime::header_fields(crate::mime::split(raw).0) {
            text.push_str(&name);
            text.push_str(": ");
            text.push_str(&crate::mime::decode_words(&value));
            text.push('\n');
        }
    }
    let (parts, truncated) = crate::mime::text_parts_checked(raw);
    let mut complete = !truncated;
    for part in parts {
        if part.media_type.is_empty() || part.media_type.starts_with("text/") {
            text.push_str(&part.text());
            text.push('\n');
        } else if part.media_type == "message/rfc822" {
            complete &= depth < SEARCH_MESSAGE_DEPTH
                && append_search_text(&part.body, true, depth + 1, text);
        }
    }
    complete
}

/// A message's BODY and TEXT search texts (indexed by `whole`) and its
/// stored bytes in lowercase, each made at most once however many keys of
/// one SEARCH ask for it.
#[derive(Default)]
struct SearchText {
    decoded: [std::cell::OnceCell<(String, bool)>; 2],
    raw: std::cell::OnceCell<String>,
}

fn search_matches(
    key: &SearchKey,
    message: &Message,
    sequence: u32,
    count: u32,
    max_uid: u32,
) -> bool {
    let text = SearchText::default();
    search_matches_in(key, message, sequence, count, max_uid, &text)
}

fn search_matches_in(
    key: &SearchKey,
    message: &Message,
    sequence: u32,
    count: u32,
    max_uid: u32,
    cache: &SearchText,
) -> bool {
    match key {
        SearchKey::All => true,
        SearchKey::Flag { flag, present } => has_flag(&message.flags, flag) == *present,
        SearchKey::Sequence(set) => set.includes(sequence, count),
        SearchKey::Uid(set) => set.includes(message.uid, max_uid),
        SearchKey::Header { field, needle } => {
            // RFC 2047 words decoded, Unicode case folded: SUBJECT "Grüße"
            // finds =?UTF-8?Q?Gr=C3=BC=C3=9Fe?=.
            let (header, _) = crate::mime::split(&message.raw);
            let needle = String::from_utf8_lossy(needle).to_lowercase();
            crate::mime::header_fields(header)
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(field))
                .any(|(_, value)| {
                    crate::mime::decode_words(value)
                        .to_lowercase()
                        .contains(&needle)
                })
        }
        SearchKey::Body { needle, whole } => {
            let needle = String::from_utf8_lossy(needle).to_lowercase();
            let (text, complete) = cache.decoded[usize::from(*whole)]
                .get_or_init(|| decoded_search_text(&message.raw, *whole));
            // Parts left undecoded are still searched as they are stored.
            text.contains(&needle)
                || (!*complete
                    && cache
                        .raw
                        .get_or_init(|| String::from_utf8_lossy(&message.raw).to_lowercase())
                        .contains(&needle))
        }
        SearchKey::Date {
            sent,
            order,
            day,
            inclusive,
        } => {
            let date = if *sent {
                let (header, _) = crate::mime::split(&message.raw);
                let fields = crate::mime::header_fields(header);
                crate::mime::header(&fields, "date").and_then(search_day)
            } else {
                search_day(
                    message
                        .internal_date
                        .trim_start()
                        .split(' ')
                        .next()
                        .unwrap_or(""),
                )
            };
            date.is_some_and(|date| date.cmp(day) == *order || (*inclusive && date == *day))
        }
        SearchKey::Size { larger, bytes } => {
            if *larger {
                message.size > *bytes
            } else {
                message.size < *bytes
            }
        }
        // Resolved to UIDs before the search; unresolved, nothing matches.
        SearchKey::Nothing | SearchKey::Annotation { .. } => false,
        SearchKey::Modseq(at_least) => message.modseq >= *at_least,
        SearchKey::Not(inner) => {
            !search_matches_in(inner, message, sequence, count, max_uid, cache)
        }
        SearchKey::Or(left, right) => {
            search_matches_in(left, message, sequence, count, max_uid, cache)
                || search_matches_in(right, message, sequence, count, max_uid, cache)
        }
        SearchKey::And(keys) => keys
            .iter()
            .all(|key| search_matches_in(key, message, sequence, count, max_uid, cache)),
    }
}

fn fetch_item_bound(item: &FetchItem, message: &Message, flags: &[String]) -> usize {
    match item {
        FetchItem::Flags => 8 + flags.iter().map(|flag| flag.len() + 1).sum::<usize>(),
        FetchItem::Uid => 16,
        FetchItem::Modseq => 32,
        FetchItem::Rfc822Size => 24,
        FetchItem::InternalDate => 16 + message.internal_date.len() + 2,
        FetchItem::Body {
            part,
            section,
            partial,
            ..
        } => {
            let data = partial
                .map(|partial| partial.count)
                .unwrap_or_else(|| section_upper_bound(part, section, message));
            section_name(part, section, *partial).len() + 16 + data
        }
        FetchItem::Rfc822(section) => 32 + section_upper_bound(&[], section, message),
        // Decoding never grows base64 or quoted-printable content.
        FetchItem::Binary {
            size,
            part,
            partial,
            ..
        } => {
            let data = match (size, partial) {
                (true, _) => 24,
                (false, Some(partial)) => partial.count,
                (false, None) => section_upper_bound(part, &Section::Full, message),
            };
            48 + 11 * part.len() + data
        }
        FetchItem::Envelope | FetchItem::BodyStructure { .. } => {
            render_fetch_item(item, message, flags).len()
        }
        // Rendered ahead from the store; its length is added by the caller.
        FetchItem::Annotation { .. } => 0,
    }
}

fn section_upper_bound(part: &[u32], section: &Section, message: &Message) -> usize {
    if !part.is_empty() {
        return section_data(message, part, section, None).len();
    }
    match section {
        Section::Full => message.raw.len(),
        Section::Header | Section::Mime => crate::mime::split(&message.raw).0.len() + 4,
        Section::Text => crate::mime::split(&message.raw).1.len(),
        Section::HeaderFields { .. } => crate::mime::split(&message.raw).0.len() + 4,
    }
}

fn section_name(part: &[u32], section: &Section, partial: Option<Partial>) -> String {
    let spec = match section {
        Section::Full => String::new(),
        Section::Header => "HEADER".to_owned(),
        Section::Text => "TEXT".to_owned(),
        Section::Mime => "MIME".to_owned(),
        Section::HeaderFields { fields, invert } => {
            let suffix = if *invert {
                "HEADER.FIELDS.NOT"
            } else {
                "HEADER.FIELDS"
            };
            format!("{suffix} ({})", fields.join(" "))
        }
    };
    let path: Vec<String> = part.iter().map(u32::to_string).collect();
    let inside = match (path.is_empty(), spec.is_empty()) {
        (true, _) => spec,
        (false, true) => path.join("."),
        (false, false) => format!("{}.{spec}", path.join(".")),
    };
    let base = format!("BODY[{inside}]");
    match partial {
        Some(partial) => format!("{base}<{}>", partial.start),
        None => base,
    }
}

/// The bytes of a section of a numbered part (RFC 3501 6.4.5).
fn part_data(raw: &[u8], part: &[u32], section: &Section) -> Vec<u8> {
    let root = crate::imap_mime::parse(raw);
    let Some(node) = crate::imap_mime::find(&root, part) else {
        return Vec::new();
    };
    let header_block = |header: &[u8]| {
        let mut value = header.to_vec();
        value.extend_from_slice(b"\r\n");
        value
    };
    match section {
        Section::Full => node.body.to_vec(),
        Section::Mime => header_block(node.header),
        // HEADER/TEXT of a part address its encapsulated message.
        Section::Header | Section::Text | Section::HeaderFields { .. } => match &node.message {
            Some(message) => match section {
                Section::Header => header_block(message.header),
                Section::Text => message.body.to_vec(),
                Section::HeaderFields { fields, invert } => {
                    let mut value = extract_header_fields(message.header, fields, *invert);
                    value.extend_from_slice(b"\r\n");
                    value
                }
                _ => Vec::new(),
            },
            None => Vec::new(),
        },
    }
}

fn section_data(
    message: &Message,
    part: &[u32],
    section: &Section,
    partial: Option<Partial>,
) -> Vec<u8> {
    let (header, body) = crate::mime::split(&message.raw);
    let mut data = match section {
        _ if !part.is_empty() => part_data(&message.raw, part, section),
        Section::Mime => Vec::new(),
        Section::Full => message.raw.clone(),
        // RFC 3501 §6.4.5: HEADER and HEADER.FIELDS include the terminating
        // blank line, so HEADER + TEXT reassembles BODY[].
        Section::Header => {
            let header = header
                .strip_suffix(b"\r\n")
                .or_else(|| header.strip_suffix(b"\n"))
                .unwrap_or(header);
            let mut value = header.to_vec();
            if !value.is_empty() {
                value.extend_from_slice(b"\r\n");
            }
            value.extend_from_slice(b"\r\n");
            value
        }
        Section::Text => body.to_vec(),
        Section::HeaderFields { fields, invert } => {
            let mut value = extract_header_fields(header, fields, *invert);
            value.extend_from_slice(b"\r\n");
            value
        }
    };
    if let Some(partial) = partial {
        let start = partial.start.min(data.len());
        let end = start.saturating_add(partial.count).min(data.len());
        data = data[start..end].to_vec();
    }
    data
}

/// A part's content with its transfer encoding undone, for BINARY (RFC
/// 3516), or `None` for an encoding it cannot undo (`[UNKNOWN-CTE]`). The
/// empty path is the whole message as stored.
fn binary_data(message: &Message, part: &[u32]) -> Option<Vec<u8>> {
    if part.is_empty() {
        return Some(message.raw.clone());
    }
    let root = crate::imap_mime::parse(&message.raw);
    let Some(node) = crate::imap_mime::find(&root, part) else {
        return Some(Vec::new());
    };
    let fields = crate::mime::header_fields(node.header);
    let encoding = crate::mime::header(&fields, "content-transfer-encoding")
        .unwrap_or("7bit")
        .trim()
        .to_ascii_lowercase();
    match encoding.as_str() {
        "base64" | "quoted-printable" => Some(crate::mime::decode(node.body, &encoding)),
        "7bit" | "8bit" | "binary" | "" => Some(node.body.to_vec()),
        _ => None,
    }
}

/// `BINARY.SIZE[part] n` or `BINARY[part]<origin> {n}` for decoded `data`.
fn render_binary(size: bool, part: &[u32], partial: Option<Partial>, mut data: Vec<u8>) -> Vec<u8> {
    let path: Vec<String> = part.iter().map(u32::to_string).collect();
    let path = path.join(".");
    if size {
        return format!("BINARY.SIZE[{path}] {}", data.len()).into_bytes();
    }
    let mut name = format!("BINARY[{path}]");
    if let Some(partial) = partial {
        let start = partial.start.min(data.len());
        let end = start.saturating_add(partial.count).min(data.len());
        data = data[start..end].to_vec();
        let _ = write!(name, "<{}>", partial.start);
    }
    // Content with NUL needs a literal8 (RFC 3516 4.2).
    let marker = if data.contains(&0) { "~" } else { "" };
    let mut output = format!("{name} {marker}{{{}}}\r\n", data.len()).into_bytes();
    output.extend_from_slice(&data);
    output
}

fn render_fetch_item(item: &FetchItem, message: &Message, flags: &[String]) -> Vec<u8> {
    match item {
        FetchItem::Flags => format!("FLAGS ({})", render_flags(flags)).into_bytes(),
        FetchItem::Uid => format!("UID {}", message.uid).into_bytes(),
        FetchItem::Modseq => format!("MODSEQ ({})", message.modseq).into_bytes(),
        FetchItem::Rfc822Size => format!("RFC822.SIZE {}", message.size).into_bytes(),
        FetchItem::InternalDate => {
            format!("INTERNALDATE {}", quote_string(&message.internal_date)).into_bytes()
        }
        FetchItem::Body {
            part,
            section,
            partial,
            ..
        } => {
            let name = section_name(part, section, *partial);
            let data = section_data(message, part, section, *partial);
            let mut output = format!("{name} {{{}}}\r\n", data.len()).into_bytes();
            output.extend_from_slice(&data);
            output
        }
        FetchItem::Rfc822(section) => {
            let name = match section {
                Section::Header => "RFC822.HEADER",
                Section::Text => "RFC822.TEXT",
                _ => "RFC822",
            };
            let data = section_data(message, &[], section, None);
            let mut output = format!("{name} {{{}}}\r\n", data.len()).into_bytes();
            output.extend_from_slice(&data);
            output
        }
        FetchItem::Binary {
            size,
            part,
            partial,
            ..
        } => render_binary(
            *size,
            part,
            *partial,
            binary_data(message, part).unwrap_or_default(),
        ),
        FetchItem::Envelope => {
            let (header, _) = crate::imap_mime::split(&message.raw);
            format!("ENVELOPE {}", crate::imap_mime::envelope(header)).into_bytes()
        }
        FetchItem::BodyStructure { extensible } => {
            let name = if *extensible { "BODYSTRUCTURE" } else { "BODY" };
            let root = crate::imap_mime::parse(&message.raw);
            format!(
                "{name} {}",
                crate::imap_mime::bodystructure(&root, *extensible)
            )
            .into_bytes()
        }
        // Needs the store: rendered by `handle_fetch`.
        FetchItem::Annotation { entries, attribs } => render_annotation(entries, attribs, &[]),
    }
}

fn has_flag(flags: &[String], wanted: &str) -> bool {
    flags.iter().any(|flag| flag.eq_ignore_ascii_case(wanted))
}

fn render_flags(flags: &[String]) -> String {
    render_atoms(flags)
}

fn render_attributes(attributes: &[String]) -> String {
    render_atoms(attributes)
}

fn render_atoms(values: &[String]) -> String {
    values
        .iter()
        .filter(|value| valid_response_atom(value))
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(" ")
}

fn valid_response_atom(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1_024
        && value.bytes().all(|byte| {
            byte.is_ascii_graphic()
                && !matches!(
                    byte,
                    b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\r' | b'\n'
                )
        })
}

fn resolve_list_pattern(reference: &str, pattern: &str, delimiter: char) -> String {
    if reference.is_empty() {
        return pattern.to_owned();
    }
    if pattern.is_empty() {
        return reference.to_owned();
    }
    let mut value = reference.to_owned();
    if !value.ends_with(delimiter) && !pattern.starts_with(delimiter) {
        value.push(delimiter);
    }
    value.push_str(pattern);
    value
}

fn glob_matches(pattern: &str, name: &str, delimiter: char) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let mut current = vec![false; name.len() + 1];
    current[0] = true;
    for token in pattern {
        let mut next = vec![false; name.len() + 1];
        match token {
            '*' => {
                next[0] = current[0];
                for index in 1..=name.len() {
                    next[index] = current[index] || next[index - 1];
                }
            }
            '%' => {
                next[0] = current[0];
                for index in 1..=name.len() {
                    next[index] =
                        current[index] || (next[index - 1] && name[index - 1] != delimiter);
                }
            }
            literal => {
                for index in 1..=name.len() {
                    next[index] = current[index - 1] && name[index - 1] == literal;
                }
            }
        }
        current = next;
    }
    current[name.len()]
}

fn quote_string(value: &str) -> String {
    let mut output = String::with_capacity(value.len() + 2);
    output.push('"');
    for character in value.chars() {
        match character {
            '"' | '\\' => {
                output.push('\\');
                output.push(character);
            }
            '\r' | '\n' | '\0' => output.push(' '),
            character => output.push(character),
        }
    }
    output.push('"');
    output
}

fn tagged_ok(tag: &str, text: &str) -> Vec<u8> {
    tagged_line(tag, "OK", text)
}

fn tagged_no(tag: &str, text: &str) -> Vec<u8> {
    tagged_line(tag, "NO", text)
}

fn tagged_bad(tag: &str, text: &str) -> Vec<u8> {
    tagged_line(tag, "BAD", text)
}

fn tagged_line(tag: &str, status: &str, text: &str) -> Vec<u8> {
    let mut output = Vec::with_capacity(tag.len() + status.len() + text.len() + 4);
    output.extend_from_slice(tag.as_bytes());
    output.push(b' ');
    output.extend_from_slice(status.as_bytes());
    output.push(b' ');
    output.extend_from_slice(text.as_bytes());
    output.extend_from_slice(b"\r\n");
    output
}

fn untagged(text: &str) -> Vec<u8> {
    let mut output = Vec::with_capacity(text.len() + 4);
    output.extend_from_slice(b"* ");
    output.extend_from_slice(text.as_bytes());
    output.extend_from_slice(b"\r\n");
    output
}

fn bad_state(tag: &str) -> Vec<u8> {
    tagged_bad(tag, "Command not valid in this state")
}

/// Sent when the selected mailbox's UIDVALIDITY changed; ends the session.
const BYE_RECREATED: &[u8] = b"* BYE Mailbox recreated\r\n";

/// `user@domain`, or the bare login when the passdb gave no domain.
fn account_name(user: &AuthenticatedUser) -> String {
    match user.domain.as_deref() {
        Some(domain) => format!("{}@{domain}", user.username),
        None => user.username.clone(),
    }
}

fn mailbox_error_text(error: MailboxError) -> &'static str {
    match error {
        MailboxError::NotFound => "[NONEXISTENT] Mailbox does not exist",
        MailboxError::Exists => "[ALREADYEXISTS] Mailbox already exists",
        MailboxError::ReadOnly => "[READ-ONLY] Mailbox is read-only",
        MailboxError::Limit => "[LIMIT] Mailbox limit exceeded",
        MailboxError::OverQuota => "[OVERQUOTA] Quota exceeded",
        MailboxError::Unavailable => "[UNAVAILABLE] Mailbox is temporarily unavailable",
        MailboxError::InvalidName => "[CANNOT] Character not permitted in mailbox name",
    }
}

fn push_bounded(
    output: &mut Vec<Vec<u8>>,
    used: &mut usize,
    limit: usize,
    response: Vec<u8>,
) -> bool {
    if response.len() > limit.saturating_sub(*used) {
        return false;
    }
    *used = used.saturating_add(response.len());
    output.push(response);
    true
}

/// SASL responses: whitespace ignored, padding optional, trailing bits allowed.
fn decode_base64(input: &[u8]) -> Result<Vec<u8>, ()> {
    use base64::Engine as _;
    const LENIENT: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let cleaned: Vec<u8> = input
        .iter()
        .copied()
        .filter(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    LENIENT.decode(cleaned).map_err(|_| ())
}

fn plain_credentials(decoded: &[u8]) -> Option<(String, &[u8])> {
    let mut parts = decoded.split(|byte| *byte == 0);
    let authzid = parts.next()?;
    let authcid = parts.next()?;
    let password = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if authcid.is_empty() {
        return None;
    }
    if !authzid.is_empty() && authzid != authcid {
        return None;
    }
    let username = std::str::from_utf8(authcid).ok()?;
    if username.len() > 1_024 {
        return None;
    }
    Some((username.to_owned(), password))
}

const INACTIVITY_LIMIT: std::time::Duration = std::time::Duration::from_secs(30 * 60);
const IDLE_POLL: std::time::Duration = std::time::Duration::from_secs(20);
/// Time from connect to a successful login, TLS handshake included, so an
/// unauthenticated client trickling bytes cannot hold a session slot (Dovecot
/// uses the same 3 minutes).
const LOGIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
/// Logged-in connections one user may hold from one IP (Dovecot's
/// `mail_max_userip_connections`).
pub(crate) const MAX_USER_IP_CONNECTIONS: usize = 20;

type SlotKey = (Option<String>, std::net::IpAddr);
/// Per-listener connection counts, keyed by (None, IP) before login and by
/// (user, IP) after it.
pub(crate) type ConnectionSlots = crate::mx::PeerSlots<SlotKey>;

/// One connection's slot: before login it counts against the client IP
/// ([`crate::mx::MAX_CONNECTIONS_PER_IP`] unauthenticated connections), after
/// login against (user, IP) ([`MAX_USER_IP_CONNECTIONS`]), so many logged-in
/// users behind one NAT do not share 16 slots. Loopback clients are not counted.
/// A reserved (user, IP) slot; see [`LoginSlot::reserve`].
pub(crate) struct UserSlot(Option<crate::mx::PeerSlot<SlotKey>>);

pub(crate) struct LoginSlot {
    slots: std::sync::Arc<ConnectionSlots>,
    peer: std::net::IpAddr,
    _held: Vec<crate::mx::PeerSlot<SlotKey>>,
    authenticated: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl LoginSlot {
    /// A pre-login slot, or None when this IP has too many unauthenticated connections.
    pub(crate) fn acquire(
        slots: &std::sync::Arc<ConnectionSlots>,
        peer: std::net::IpAddr,
    ) -> Option<Self> {
        let peer = peer.to_canonical();
        let held = match peer.is_loopback() {
            true => Vec::new(),
            false => {
                slots.acquire_client(peer, crate::mx::MAX_CONNECTIONS_PER_IP, |ip| (None, ip))?
            }
        };
        Some(Self {
            slots: slots.clone(),
            peer,
            _held: held,
            authenticated: Default::default(),
        })
    }

    /// Reserve a (user, IP) slot for a verified login; None when the user has
    /// too many connections from here. [`Self::commit`] it once the login
    /// completed; dropping it gives it back.
    pub(crate) fn reserve(&self, user: &AuthenticatedUser) -> Option<UserSlot> {
        if self.peer.is_loopback() {
            return Some(UserSlot(None));
        }
        let name = match &user.domain {
            Some(domain) => format!("{}@{domain}", user.username),
            None => user.username.clone(),
        };
        let key = (Some(name.to_ascii_lowercase()), self.peer);
        Some(UserSlot(Some(
            self.slots.acquire(key, MAX_USER_IP_CONNECTIONS)?,
        )))
    }

    /// The login completed: hold the (user, IP) slot instead of the pre-login one.
    pub(crate) fn commit(&mut self, reserved: UserSlot) {
        if let Some(slot) = reserved.0 {
            self._held = vec![slot];
        }
        self.authenticated
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(test)]
    fn login(&mut self, user: &AuthenticatedUser) -> bool {
        self.reserve(user)
            .map(|reserved| self.commit(reserved))
            .is_some()
    }

    /// Set once [`Self::login`] succeeds; see [`until_login`].
    pub(crate) fn authenticated(&self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        self.authenticated.clone()
    }
}

/// Run `session`, cutting it off at `deadline` unless `authenticated` was set by then.
pub(crate) async fn until_login<T>(
    authenticated: std::sync::Arc<std::sync::atomic::AtomicBool>,
    deadline: tokio::time::Instant,
    session: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        result = session => Some(result),
        () = async {
            tokio::time::sleep_until(deadline).await;
            if authenticated.load(std::sync::atomic::Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
        } => None,
    }
}

/// Accept loop shared by the IMAP and ManageSieve listeners: serve until
/// `stop` fires, refusing blocked addresses, connections over the `permits`
/// cap and over the per-address limit (answered with `busy_reply` when set).
/// `session` builds the task for one accepted connection.
pub(crate) async fn serve_sessions<F, Fut>(
    listener: tokio::net::TcpListener,
    mut stop: tokio::sync::watch::Receiver<bool>,
    permits: std::sync::Arc<tokio::sync::Semaphore>,
    auditor: Option<&crate::login_audit::LoginAuditor>,
    protocol: &'static str,
    busy_reply: Option<&'static [u8]>,
    mut session: F,
) where
    F: FnMut(tokio::net::TcpStream, std::net::SocketAddr, LoginSlot) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let mut sessions = tokio::task::JoinSet::new();
    let slots = std::sync::Arc::new(ConnectionSlots::default());

    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            joined = sessions.join_next(), if !sessions.is_empty() => {
                // A panicked session is contained; the listener keeps serving.
                // Panic text may carry session data, so only the event is logged.
                if matches!(joined, Some(Err(_))) {
                    eprintln!("{protocol} session panicked");
                }
            }
            accepted = listener.accept() => {
                // accept() also reports per-connection network errors and
                // EMFILE; one bad client must not stop the listener.
                let Ok((stream, peer)) = accepted else {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                };
                // Addresses with too many failed logins are refused for a while.
                if auditor.is_some_and(|a| a.is_blocked(peer.ip())) {
                    continue;
                }
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let Some(slot) = LoginSlot::acquire(&slots, peer.ip()) else {
                    if let Some(reply) = busy_reply {
                        let mut stream = stream;
                        let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, reply).await;
                    }
                    continue;
                };
                let task = session(stream, peer, slot);
                sessions.spawn(async move {
                    let _permit = permit;
                    task.await;
                });
            }
        }
    }

    sessions.abort_all();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while sessions.join_next().await.is_some() {}
    })
    .await;
}

const LARGE_OP_THRESHOLD: usize = 1_048_576;

fn large_op_permits() -> &'static tokio::sync::Semaphore {
    static PERMITS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    PERMITS.get_or_init(|| tokio::sync::Semaphore::new(8))
}

fn unauth_permits() -> std::sync::Arc<tokio::sync::Semaphore> {
    static PERMITS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    PERMITS
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(128)))
        .clone()
}

struct CancelOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

fn session_permits() -> std::sync::Arc<tokio::sync::Semaphore> {
    static SESSIONS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    SESSIONS
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(512)))
        .clone()
}

/// Serve IMAP connections on the provided TCP listener until `stop` fires.
/// Supports both plain IMAP (port 143) and implicit TLS IMAPS (port 993).
#[allow(clippy::too_many_arguments)]
pub async fn serve(
    listener: tokio::net::TcpListener,
    implicit_tls: bool,
    require_tls: bool,
    passdb: Option<crate::login_passdb::PassdbAuth>,
    mail_root: Option<std::path::PathBuf>,
    auditor: Option<std::sync::Arc<crate::login_audit::LoginAuditor>>,
    home_lookup: Option<std::sync::Arc<crate::mail_home_db::HomeLookup>>,
    stats: Option<std::sync::Arc<crate::dovecot_stats::DovecotStats>>,
    registry: Option<std::sync::Arc<crate::connection_registry::ConnectionRegistry>>,
    tls: tokio::sync::watch::Receiver<std::sync::Arc<rustls::ServerConfig>>,
    learner: Option<crate::spam_learn::Learner>,
    throttle: Option<std::sync::Arc<crate::failure_throttle::FailureThrottle>>,
    // Pool for `rmail.mailbox_shares` (the one the webmail reads) and
    // `rmail.imap_annotations`.
    shares: Option<sqlx::PgPool>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    let busy = (!implicit_tls).then_some(&b"* BYE Too many connections from your address\r\n"[..]);
    serve_sessions(
        listener,
        stop,
        session_permits(),
        auditor.as_deref(),
        "imap",
        busy,
        |stream, _peer, slot| {
            let tls = tls.clone();
            let passdb = passdb.clone();
            let mail_root = mail_root.clone();
            let auditor = auditor.clone();
            let home_lookup = home_lookup.clone();
            let stats = stats.clone();
            let registry = registry.clone();
            let learner = learner.clone();
            let throttle = throttle.clone();
            let shares = shares.clone();
            async move {
                let Ok(unauth_permit) = unauth_permits().try_acquire_owned() else {
                    return;
                };
                // Clients keep IMAP connections open; inactivity ends them.
                let now = tokio::time::Instant::now();
                let deadline = now + std::time::Duration::from_secs(24 * 3600);
                // The whole pre-login phase (TLS handshake, writes, login) is bounded.
                let authenticated = slot.authenticated();
                let session = handle_imap_session(
                    stream,
                    implicit_tls,
                    require_tls,
                    passdb,
                    mail_root,
                    auditor,
                    home_lookup,
                    stats,
                    registry,
                    tls,
                    learner,
                    throttle,
                    shares,
                    slot,
                    Some(unauth_permit),
                    deadline,
                );
                let _ = tokio::time::timeout_at(
                    deadline,
                    until_login(authenticated, now + LOGIN_TIMEOUT, session),
                )
                .await;
            }
        },
    )
    .await;
    Ok(())
}

enum ImapLoopEnd {
    Closed,
    StartTls,
}

/// `IMAP_SEARCH_MAX_BYTES`: message bytes one SEARCH may read before it
/// answers `NO [LIMIT]` (default 1 GiB; unset, 0 or invalid keeps it).
fn search_max_bytes() -> usize {
    static VALUE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *VALUE.get_or_init(|| {
        parse_search_max_bytes(std::env::var("IMAP_SEARCH_MAX_BYTES").ok().as_deref())
    })
}

fn parse_search_max_bytes(value: Option<&str>) -> usize {
    let default = ImapLimits::default().max_search_bytes;
    let Some(value) = value else {
        return default;
    };
    match value.trim().parse::<usize>() {
        Ok(bytes) if bytes > 0 => bytes,
        _ => {
            eprintln!("imap: ignoring invalid IMAP_SEARCH_MAX_BYTES={value:?}");
            default
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_imap_session(
    stream: tokio::net::TcpStream,
    implicit_tls: bool,
    require_tls: bool,
    passdb: Option<crate::login_passdb::PassdbAuth>,
    mail_root: Option<std::path::PathBuf>,
    auditor: Option<std::sync::Arc<crate::login_audit::LoginAuditor>>,
    home_lookup: Option<std::sync::Arc<crate::mail_home_db::HomeLookup>>,
    stats: Option<std::sync::Arc<crate::dovecot_stats::DovecotStats>>,
    registry: Option<std::sync::Arc<crate::connection_registry::ConnectionRegistry>>,
    tls: tokio::sync::watch::Receiver<std::sync::Arc<rustls::ServerConfig>>,
    learner: Option<crate::spam_learn::Learner>,
    throttle: Option<std::sync::Arc<crate::failure_throttle::FailureThrottle>>,
    shares: Option<sqlx::PgPool>,
    mut slot: LoginSlot,
    mut unauth_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    deadline: tokio::time::Instant,
) -> Result<(), &'static str> {
    let _stats_guard = stats.as_ref().map(|stats| {
        crate::dovecot_stats::ConnectionGuard::open(
            stats.clone(),
            crate::dovecot_stats::Service::Imap,
        )
    });
    let peer = stream
        .peer_addr()
        .map(|address| address.ip())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let registry_guard = registry.as_ref().and_then(|registry| {
        registry.open(
            crate::connection_diagnostics::Service::Imap,
            peer,
            implicit_tls,
        )
    });
    let sieve_dir = std::env::var_os("SIEVE_STORE_DIR");
    let (mut mailbox, sieve) = tokio::task::spawn_blocking(move || {
        let mailbox = match mail_root {
            Some(root) => crate::user_mailbox::UserMailbox::new(
                root,
                crate::maildir_mailbox::MaildirMailboxLimits::default(),
            )
            .map_err(|_| "imap maildir mail root is unavailable")?,
            None => crate::user_mailbox::UserMailbox::disabled(),
        };
        let sieve = sieve_dir.and_then(|dir| {
            crate::sieve_store::SieveLibrary::shared(std::path::Path::new(&dir)).ok()
        });
        Ok::<_, &'static str>((mailbox, sieve))
    })
    .await
    .map_err(|_| "imap session startup worker failed")??;
    if let Some(pool) = &shares {
        mailbox = mailbox.with_annotations(crate::imap_annotate::AnnotationStore::postgres(
            pool.clone(),
            tokio::runtime::Handle::current(),
        ));
    }
    let limits = ImapLimits {
        max_search_bytes: search_max_bytes(),
        ..ImapLimits::default()
    };
    let session = ImapSession::new(mailbox, InMemoryAuthenticator::new(), limits)
        .map_err(|_| "imap session creation failed")?
        .with_tls_policy(implicit_tls, require_tls)
        .with_deferred_auth(passdb.is_some())
        .with_learner(learner)
        // The library LMTP delivery uses (process-wide, loaded once).
        .with_sieve(sieve);
    let _cancel_guard = CancelOnDrop(session.cancel_flag());
    let session = match stats {
        Some(stats) => session.with_stats(stats),
        None => session,
    };

    if implicit_tls {
        let acceptor = tokio_rustls::TlsAcceptor::from(tls.borrow().clone());
        let tls_stream = acceptor
            .accept(stream)
            .await
            .map_err(|_| "imap tls handshake failed")?;
        if let Some(tracked) = &registry_guard {
            tracked.set_tls(true);
        }
        let _ = run_imap_session(
            tls_stream,
            session,
            deadline,
            true,
            passdb.as_ref(),
            peer,
            home_lookup.as_deref(),
            registry_guard.as_ref(),
            auditor.as_deref(),
            throttle.as_deref(),
            shares.as_ref(),
            &mut slot,
            &mut unauth_permit,
        )
        .await?;
        return Ok(());
    }

    let mut stream = stream;
    let session = session.with_starttls(true);
    let (mut session, outcome) = run_imap_session(
        &mut stream,
        session,
        deadline,
        true,
        passdb.as_ref(),
        peer,
        home_lookup.as_deref(),
        registry_guard.as_ref(),
        auditor.as_deref(),
        throttle.as_deref(),
        shares.as_ref(),
        &mut slot,
        &mut unauth_permit,
    )
    .await?;
    let ImapLoopEnd::StartTls = outcome else {
        return Ok(());
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.borrow().clone());
    let tls_stream = acceptor
        .accept(stream)
        .await
        .map_err(|_| "imap starttls handshake failed")?;
    if let Some(tracked) = &registry_guard {
        tracked.set_tls(true);
    }
    session.tls_established();
    let _ = run_imap_session(
        tls_stream,
        session,
        deadline,
        false,
        passdb.as_ref(),
        peer,
        home_lookup.as_deref(),
        registry_guard.as_ref(),
        auditor.as_deref(),
        throttle.as_deref(),
        shares.as_ref(),
        &mut slot,
        &mut unauth_permit,
    )
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_imap_session<T>(
    mut stream: T,
    mut session: ImapSession<crate::user_mailbox::UserMailbox, InMemoryAuthenticator>,
    deadline: tokio::time::Instant,
    greet: bool,
    passdb: Option<&crate::login_passdb::PassdbAuth>,
    peer: std::net::IpAddr,
    home_lookup: Option<&crate::mail_home_db::HomeLookup>,
    tracked: Option<&crate::connection_registry::TrackedConnection>,
    auditor: Option<&crate::login_audit::LoginAuditor>,
    throttle: Option<&crate::failure_throttle::FailureThrottle>,
    shares: Option<&sqlx::PgPool>,
    slot: &mut LoginSlot,
    unauth_permit: &mut Option<tokio::sync::OwnedSemaphorePermit>,
) -> Result<
    (
        ImapSession<crate::user_mailbox::UserMailbox, InMemoryAuthenticator>,
        ImapLoopEnd,
    ),
    &'static str,
>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    if greet {
        let greeting = session.greeting();
        stream
            .write_all(&greeting)
            .await
            .map_err(|_| "imap write greeting failed")?;
        stream
            .flush()
            .await
            .map_err(|_| "imap flush greeting failed")?;
    }

    let mut buf = [0u8; 16384];
    let mut last_activity = tokio::time::Instant::now();
    let mut last_poll = last_activity;
    // COMPRESS DEFLATE (RFC 4978) in effect: raw deflate both ways.
    let mut deflate: Option<DeflateLayer> = None;
    while session.state() != SessionState::Logout {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        // While idling or with NOTIFY set, report changes every 20 s, also
        // to a client that keeps sending commands.
        if session.wants_poll() && last_poll.elapsed() >= IDLE_POLL {
            last_poll = tokio::time::Instant::now();
            let (returned, updates) = tokio::task::spawn_blocking(move || {
                let updates = session.idle_poll();
                (session, updates)
            })
            .await
            .map_err(|_| "imap session worker failed")?;
            session = returned;
            write_units(&mut stream, &mut deflate, updates, INACTIVITY_LIMIT).await?;
            // A poll can end the session (BYE: mailbox recreated).
            if session.state() == SessionState::Logout {
                break;
            }
        }
        // RFC 3501 5.4: at least 30 minutes of inactivity before logout.
        let wait = if session.wants_poll() {
            IDLE_POLL.saturating_sub(last_poll.elapsed())
        } else {
            INACTIVITY_LIMIT.saturating_sub(last_activity.elapsed())
        };
        let read_result = tokio::time::timeout(wait.min(remaining), stream.read(&mut buf)).await;
        let n = match read_result {
            Ok(Ok(n)) => n,
            Err(_) if session.wants_poll() && last_activity.elapsed() < INACTIVITY_LIMIT => {
                continue;
            }
            _ => break,
        };
        last_activity = tokio::time::Instant::now();
        if n == 0 {
            break;
        }

        let mut input: &[u8] = &buf[..n];
        let mut inflated_this_read = 0usize;
        let max_inflate = session.limits.max_command_bytes.saturating_add(1024);
        loop {
            let (chunk, more) = match deflate.as_mut() {
                None => (std::mem::take(&mut input).to_vec(), false),
                Some(layer) => {
                    // Bounded pieces: a 16 KiB read can inflate ~1000-fold.
                    let (chunk, full) = layer.inflate(&mut input)?;
                    inflated_this_read = inflated_this_read.saturating_add(chunk.len());
                    if inflated_this_read > max_inflate {
                        return Err("imap inflated input exceeds limit");
                    }
                    (chunk, full || !input.is_empty())
                }
            };
            if chunk.is_empty() {
                if more {
                    continue;
                }
                break;
            }
            let (returned, responses) = tokio::task::spawn_blocking(move || {
                // Maildir scans, reads, flag renames and expunges are blocking.
                let responses = session.receive(&chunk);
                (session, responses)
            })
            .await
            .map_err(|_| "imap session worker failed")?;
            session = returned;
            write_units(&mut stream, &mut deflate, responses, INACTIVITY_LIMIT).await?;
            // Resumed pipelined input can surface the next deferred login.
            loop {
                while session.take_output_paused() {
                    if tokio::time::Instant::now() >= deadline {
                        return Ok((session, ImapLoopEnd::Closed));
                    }
                    let (returned, responses) = tokio::task::spawn_blocking(move || {
                        let responses = session.receive(&[]);
                        (session, responses)
                    })
                    .await
                    .map_err(|_| "imap session worker failed")?;
                    session = returned;
                    write_units(&mut stream, &mut deflate, responses, INACTIVITY_LIMIT).await?;
                }
                let Some(login) = session.take_deferred_login() else {
                    break;
                };
                let username = login.username().to_owned();
                let secure = session.is_secure();
                // Same shared failure budget as SMTP AUTH; a throttled attempt
                // fails without reaching the passdb.
                let keys = crate::failure_throttle::LoginKeys::new(Some(peer), &username);
                let check = async {
                    match passdb {
                        Some(passdb) => match passdb
                            .authenticate(login.username(), login.password(), secure)
                            .await
                        {
                            Ok(crate::login_passdb::LoginCheck::Verified { username, domain }) => {
                                let user = AuthenticatedUser { username, domain };
                                if let Some(tracked) = tracked {
                                    tracked.set_user(&account_name(&user));
                                }
                                match home_lookup {
                                    Some(lookup) => match lookup.lookup(&user).await {
                                        Ok(home) => {
                                            if session
                                                .set_home_override(&user, home.as_deref())
                                                .is_err()
                                            {
                                                DeferredLoginResult::Unavailable
                                            } else {
                                                DeferredLoginResult::Approved(user)
                                            }
                                        }
                                        Err(_) => DeferredLoginResult::Unavailable,
                                    },
                                    None => DeferredLoginResult::Approved(user),
                                }
                            }
                            Ok(crate::login_passdb::LoginCheck::Rejected) => {
                                DeferredLoginResult::Rejected
                            }
                            Err(crate::login_passdb::PassdbError::TlsRequired) => {
                                DeferredLoginResult::Rejected
                            }
                            Err(_) => DeferredLoginResult::Unavailable,
                        },
                        None => DeferredLoginResult::Unavailable,
                    }
                };
                let result = crate::failure_throttle::guarded_login(
                    throttle,
                    &keys,
                    check,
                    DeferredLoginResult::Rejected,
                    |result| match result {
                        DeferredLoginResult::Approved(_) => {
                            crate::failure_throttle::Verdict::Success
                        }
                        DeferredLoginResult::Rejected => crate::failure_throttle::Verdict::Failure,
                        DeferredLoginResult::Unavailable
                        | DeferredLoginResult::TooManyConnections => {
                            crate::failure_throttle::Verdict::Unavailable
                        }
                    },
                )
                .await;
                // shortcut: shares are read at login; a revoked share stays visible
                // until the client reconnects (sessions end after 24 h at most).
                if let DeferredLoginResult::Approved(user) = &result {
                    let mut shared = Vec::new();
                    if let (Some(pool), Some(domain)) = (shares, user.domain.as_deref()) {
                        let member = format!("{}@{domain}", user.username).to_ascii_lowercase();
                        match crate::webmail::shared_with(pool, &member).await {
                            Ok(found) => {
                                // Owners' home overrides, as their own logins use.
                                for address in found.iter().take(16) {
                                    if let (Some(lookup), Some((name, domain))) =
                                        (home_lookup, address.rsplit_once('@'))
                                    {
                                        let owner = AuthenticatedUser {
                                            username: name.to_owned(),
                                            domain: Some(domain.to_owned()),
                                        };
                                        if let Ok(home) = lookup.lookup(&owner).await {
                                            let _ =
                                                session.set_home_override(&owner, home.as_deref());
                                        }
                                    }
                                }
                                shared = found;
                            }
                            // The login still works, only without shared mailboxes.
                            Err(error) => eprintln!("imap: cannot read mailbox shares: {error}"),
                        }
                    }
                    session.set_shared_mailboxes(shared);
                }
                let (result, reserved) = match result {
                    DeferredLoginResult::Approved(user) => match slot.reserve(&user) {
                        Some(reserved) => (DeferredLoginResult::Approved(user), Some(reserved)),
                        None => (DeferredLoginResult::TooManyConnections, None),
                    },
                    result => (result, None),
                };
                if let Some(auditor) = auditor {
                    let outcome = match &result {
                        DeferredLoginResult::Approved(_) => {
                            crate::login_audit::LoginOutcome::Success
                        }
                        DeferredLoginResult::Rejected => crate::login_audit::LoginOutcome::Failure,
                        DeferredLoginResult::Unavailable
                        | DeferredLoginResult::TooManyConnections => {
                            crate::login_audit::LoginOutcome::Unavailable
                        }
                    };
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let line = auditor.record(
                        crate::login_audit::LoginService::Imap,
                        outcome,
                        &username,
                        peer,
                        secure,
                        now,
                    );
                    eprintln!("{line}");
                }
                let (returned, responses) = tokio::task::spawn_blocking(move || {
                    // Activation and resumed commands touch the Maildir.
                    let responses = session.complete_deferred_login(login, result);
                    (session, responses)
                })
                .await
                .map_err(|_| "imap session worker failed")?;
                session = returned;
                // Activation can still fail (NO [UNAVAILABLE]): only a completed login moves the slot.
                if let Some(reserved) = reserved
                    && session.state() != SessionState::NotAuthenticated
                {
                    slot.commit(reserved);
                    unauth_permit.take();
                }
                write_units(&mut stream, &mut deflate, responses, INACTIVITY_LIMIT).await?;
            }
            stream.flush().await.map_err(|_| "imap flush failed")?;
            if session.take_starttls() {
                return Ok((session, ImapLoopEnd::StartTls));
            }
            if session.take_compress() {
                // Everything after the tagged OK just written is compressed.
                deflate = Some(DeflateLayer::new());
            }
            if !more {
                break;
            }
        }
    }
    Ok((session, ImapLoopEnd::Closed))
}

/// A FETCH command, or the rest of one that reached the response budget.
struct PendingFetch {
    tag: String,
    uid: bool,
    set: SequenceSet,
    items: Vec<FetchItem>,
    changed_since: Option<u64>,
    vanished: bool,
    /// Messages up to this sequence number (UID for UID FETCH) were sent.
    after: u32,
    /// An earlier piece left out an oversize message.
    oversize: bool,
    resumable: bool,
}

/// Bytes a client must take within the write limit.
const WRITE_PIECE: usize = 64 * 1024;

/// Write response units, streaming through the deflate layer in 64 KiB chunks
/// once COMPRESS is on so large FETCH responses never copy into a single buffer.
async fn write_units<T>(
    stream: &mut T,
    deflate: &mut Option<DeflateLayer>,
    units: Vec<Vec<u8>>,
    limit: std::time::Duration,
) -> Result<(), &'static str>
where
    T: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    if units.is_empty() {
        return Ok(());
    }
    match deflate {
        None => {
            for piece in units.iter().flat_map(|unit| unit.chunks(WRITE_PIECE)) {
                tokio::time::timeout(limit, stream.write_all(piece))
                    .await
                    .map_err(|_| "imap write timed out")?
                    .map_err(|_| "imap write failed")?;
            }
        }
        Some(layer) => {
            let last_unit = units.len() - 1;
            for (ui, unit) in units.iter().enumerate() {
                let mut iter = unit.chunks(WRITE_PIECE).peekable();
                while let Some(chunk) = iter.next() {
                    let flush = ui == last_unit && iter.peek().is_none();
                    let compressed = layer.deflate_chunk(chunk, flush)?;
                    if !compressed.is_empty() {
                        tokio::time::timeout(limit, stream.write_all(&compressed))
                            .await
                            .map_err(|_| "imap write timed out")?
                            .map_err(|_| "imap write failed")?;
                    }
                    if !flush {
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
    }
    tokio::time::timeout(limit, stream.flush())
        .await
        .map_err(|_| "imap write timed out")?
        .map_err(|_| "imap flush failed")
}

/// Largest piece of client input inflated at once.
const INFLATE_CHUNK: usize = 64 * 1024;

/// RFC 4978 COMPRESS=DEFLATE: raw deflate (no zlib header) both ways, each
/// write ending in a sync flush so the client can decode it at once.
struct DeflateLayer {
    deflate: flate2::Compress,
    inflate: flate2::Decompress,
}

impl DeflateLayer {
    fn new() -> Self {
        Self {
            deflate: flate2::Compress::new(flate2::Compression::fast(), false),
            inflate: flate2::Decompress::new(false),
        }
    }

    fn deflate_chunk(&mut self, data: &[u8], flush: bool) -> Result<Vec<u8>, &'static str> {
        let mode = if flush {
            flate2::FlushCompress::Sync
        } else {
            flate2::FlushCompress::None
        };
        let mut out = Vec::with_capacity(data.len() / 2 + 64);
        let mut input = data;
        loop {
            let before = self.deflate.total_in();
            self.deflate
                .compress_vec(input, &mut out, mode)
                .map_err(|_| "imap deflate failed")?;
            let used = usize::try_from(self.deflate.total_in() - before).unwrap_or(usize::MAX);
            input = &input[used.min(input.len())..];
            if input.is_empty() && (!flush || out.len() < out.capacity()) {
                return Ok(out);
            }
            if !flush && input.is_empty() {
                return Ok(out);
            }
            out.reserve(out.capacity().max(1024));
        }
    }

    /// Inflate up to [`INFLATE_CHUNK`] bytes from `input` (advanced past
    /// what was used); `true` when the piece is full and more may follow.
    fn inflate(&mut self, input: &mut &[u8]) -> Result<(Vec<u8>, bool), &'static str> {
        let mut out = Vec::with_capacity(INFLATE_CHUNK);
        let before = self.inflate.total_in();
        let status = self
            .inflate
            .decompress_vec(input, &mut out, flate2::FlushDecompress::None)
            .map_err(|_| "imap inflate failed")?;
        let used = usize::try_from(self.inflate.total_in() - before).unwrap_or(usize::MAX);
        if used == 0 && out.is_empty() && !input.is_empty() {
            return Err("imap inflate stalled");
        }
        *input = &input[used.min(input.len())..];
        if status == flate2::Status::StreamEnd {
            return Err("imap compressed stream ended");
        }
        let full = out.len() == out.capacity();
        Ok((out, full))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moving_into_junk_over_imap_trains_rspamd() {
        // On a Maildir a MOVE renames the file away: the body must be read
        // for learning before the move, or nothing is ever learned.
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Maildir");
        let maildir = crate::maildir::Maildir::create(&path).unwrap();
        maildir
            .deliver(
                b"Subject: pills\r\n\r\ncheap pills\r\n",
                crate::maildir::MaildirLimits::default(),
            )
            .unwrap();
        // Too large to learn: moved, but never read into memory for it.
        let mut big = b"Subject: big\r\n\r\n".to_vec();
        big.resize(crate::spam_learn::MAX_LEARN_BYTES + 1024, b'x');
        maildir
            .deliver(&big, crate::maildir::MaildirLimits::default())
            .unwrap();
        let mailbox = crate::maildir_mailbox::MaildirMailbox::open(
            &path,
            crate::maildir_mailbox::MaildirMailboxLimits::default(),
        )
        .unwrap();
        let mut authenticator = InMemoryAuthenticator::new();
        assert!(authenticator.add_user("alice", b"secret".to_vec()));
        let (learner, _worker) = crate::spam_learn::from_lookup(|key| {
            (key == "RSPAMD_HOST").then(|| "127.0.0.1".to_owned())
        })
        .unwrap()
        .unwrap();
        let mut session = ImapSession::new(mailbox, authenticator, ImapLimits::default())
            .unwrap()
            .with_learner(Some(learner.clone()));
        let reply = |session: &mut ImapSession<_, _>, input: &str| -> String {
            session
                .receive(input.as_bytes())
                .into_iter()
                .map(|unit| String::from_utf8_lossy(&unit).into_owned())
                .collect()
        };
        // Before login a message-sized literal is refused.
        let big = reply(&mut session, "z LOGIN {100000}\r\n");
        assert!(big.contains("Literal too large"), "{big}");
        assert!(reply(&mut session, "a LOGIN alice secret\r\n").contains("a OK"));
        assert!(reply(&mut session, "b CREATE Junk\r\n").contains("b OK"));
        assert!(reply(&mut session, "c SELECT INBOX\r\n").contains("c OK"));
        let moved = reply(&mut session, "d UID MOVE 1:* Junk\r\n");
        assert!(moved.contains("d OK"), "{moved}");
        // Both moved; only the small one is offered for learning.
        assert_eq!(learner.queued(), 1);
    }

    type MemorySession = ImapSession<InMemoryMailbox, InMemoryAuthenticator>;

    fn memory_session(mailbox: InMemoryMailbox) -> MemorySession {
        let mut authenticator = InMemoryAuthenticator::new();
        assert!(authenticator.add_user("alice", b"secret".to_vec()));
        let mut session = ImapSession::new(mailbox, authenticator, ImapLimits::default()).unwrap();
        assert!(memory_reply(&mut session, "a LOGIN alice secret\r\n").contains("a OK"));
        session
    }

    fn memory_reply(session: &mut MemorySession, input: &str) -> String {
        session
            .receive(input.as_bytes())
            .into_iter()
            .map(|unit| String::from_utf8_lossy(&unit).into_owned())
            .collect()
    }

    #[test]
    fn a_failed_command_still_announces_new_mail() {
        let mut mailbox = InMemoryMailbox::new();
        assert!(mailbox.add_mailbox("INBOX"));
        for _ in 0..40 {
            mailbox.add_message("INBOX", &[], "", b"Subject: x\r\n\r\nx\r\n".to_vec());
        }
        let mut session = memory_session(mailbox);
        assert!(memory_reply(&mut session, "b SELECT INBOX\r\n").contains("b OK"));
        session
            .mailbox
            .add_message("INBOX", &[], "", b"Subject: new\r\n\r\nnew\r\n".to_vec());
        // The SEARCH line does not fit: NO, but message 41 is addressable from now on.
        session.limits.max_response_bytes = 64;
        let failed = memory_reply(&mut session, "c SEARCH ALL\r\n");
        assert!(failed.contains("* 41 EXISTS\r\n"), "{failed}");
        assert!(
            failed.ends_with("c NO [LIMIT] Response exceeds limit\r\n"),
            "{failed}"
        );
    }

    #[test]
    fn with_qresync_a_failed_uid_command_still_reports_vanished() {
        let mut mailbox = InMemoryMailbox::new();
        assert!(mailbox.add_mailbox("INBOX"));
        for _ in 0..40 {
            mailbox.add_message("INBOX", &[], "", b"Subject: x\r\n\r\nx\r\n".to_vec());
        }
        let mut session = memory_session(mailbox);
        assert!(memory_reply(&mut session, "b ENABLE QRESYNC\r\n").contains("b OK"));
        assert!(memory_reply(&mut session, "c SELECT INBOX\r\n").contains("c OK"));
        // Another client expunges; then this one's UID SEARCH fails.
        session.mailbox.expunge("INBOX", &[1]).unwrap();
        session.limits.max_response_bytes = 64;
        let failed = memory_reply(&mut session, "d UID SEARCH ALL\r\n");
        assert!(failed.contains("* VANISHED 1\r\n"), "{failed}");
        assert!(failed.contains("d NO [LIMIT]"), "{failed}");
        // The same for a command that fails before it reads any message.
        session.mailbox.expunge("INBOX", &[2]).unwrap();
        session.limits.max_messages = 1;
        let failed = memory_reply(&mut session, "e UID FETCH 3 (FLAGS)\r\n");
        assert!(failed.contains("* VANISHED 2\r\n"), "{failed}");
        assert!(failed.contains("e NO [LIMIT]"), "{failed}");
    }

    #[test]
    fn a_keyword_the_store_would_drop_is_refused() {
        let mut mailbox = InMemoryMailbox::new();
        assert!(mailbox.add_mailbox("INBOX"));
        mailbox.add_message("INBOX", &[], "", b"Subject: x\r\n\r\nx\r\n".to_vec());
        let mut session = memory_session(mailbox);
        assert!(memory_reply(&mut session, "b SELECT INBOX\r\n").contains("b OK"));
        let kept = format!("c STORE 1 +FLAGS ({})\r\n", "k".repeat(64));
        assert!(memory_reply(&mut session, &kept).contains("c OK"));
        let long = format!("d STORE 1 +FLAGS ({})\r\n", "k".repeat(65));
        let refused = memory_reply(&mut session, &long);
        assert!(refused.contains("d BAD"), "{refused}");
    }

    #[tokio::test]
    async fn a_client_that_stops_reading_times_the_write_out() {
        // Nobody reads `_client`: the 16 byte pipe fills and the write parks.
        let (mut server, _client) = tokio::io::duplex(16);
        let written = write_units(
            &mut server,
            &mut None,
            vec![vec![b'x'; 64]],
            std::time::Duration::from_millis(50),
        )
        .await;
        assert_eq!(written, Err("imap write timed out"));
    }

    #[test]
    fn a_recreated_mailbox_ends_the_session_instead_of_reusing_uids() {
        let mut mailbox = InMemoryMailbox::new();
        assert!(mailbox.add_mailbox("INBOX"));
        assert!(mailbox.add_mailbox("Box"));
        mailbox.add_message("Box", &[], "", b"Subject: old\r\n\r\nold\r\n".to_vec());
        let mut session = memory_session(mailbox);
        assert!(memory_reply(&mut session, "b SELECT Box\r\n").contains("b OK"));
        // Another client deletes and recreates the folder: a new message
        // gets the old UID 1 under a new UIDVALIDITY.
        session.mailbox.delete_mailbox("Box").unwrap();
        assert!(session.mailbox.add_mailbox("Box"));
        session
            .mailbox
            .add_message("Box", &[], "", b"Subject: new\r\n\r\nnew\r\n".to_vec());
        let stored = memory_reply(&mut session, "c UID STORE 1 +FLAGS (\\Deleted)\r\n");
        assert_eq!(stored, "* BYE Mailbox recreated\r\n");
        assert_eq!(session.state(), SessionState::Logout);
        let snapshot = session.mailbox.snapshot("Box").unwrap().unwrap();
        assert!(
            snapshot.messages[0].flags.is_empty(),
            "new message untouched"
        );
    }

    #[test]
    fn after_the_recreated_bye_nothing_is_sent_and_no_input_is_read() {
        // (QRESYNC, commands sent once the folder was recreated.)
        let cases = [
            (true, "d UID STORE 1 +FLAGS (\\Deleted)\r\ne NOOP\r\n"),
            (true, "d UID SEARCH ALL\r\n"),
            (false, "d SEARCH ALL\r\ne NOOP\r\n"),
            (false, "d NOOP\r\n"),
            (false, "d UID FETCH 1 FLAGS\r\n"),
        ];
        let start = |qresync: bool| {
            let mut mailbox = InMemoryMailbox::new();
            assert!(mailbox.add_mailbox("INBOX"));
            assert!(mailbox.add_mailbox("Box"));
            mailbox.add_message("Box", &[], "", b"Subject: old\r\n\r\nold\r\n".to_vec());
            let mut session = memory_session(mailbox);
            if qresync {
                assert!(memory_reply(&mut session, "b ENABLE QRESYNC\r\n").contains("b OK"));
            }
            assert!(memory_reply(&mut session, "c SELECT Box\r\n").contains("c OK"));
            session
        };
        let recreate = |session: &mut MemorySession| {
            session.mailbox.delete_mailbox("Box").unwrap();
            assert!(session.mailbox.add_mailbox("Box"));
            session
                .mailbox
                .add_message("Box", &[], "", b"Subject: new\r\n\r\nnew\r\n".to_vec());
        };
        for (qresync, input) in cases {
            let mut session = start(qresync);
            recreate(&mut session);
            assert_eq!(
                memory_reply(&mut session, input),
                "* BYE Mailbox recreated\r\n",
                "{input}"
            );
            assert_eq!(session.state(), SessionState::Logout);
            assert!(memory_reply(&mut session, "f NOOP\r\n").is_empty());
            let snapshot = session.mailbox.snapshot("Box").unwrap().unwrap();
            assert!(snapshot.messages[0].flags.is_empty(), "{input}");
        }
        // IDLE: DONE with a pipelined command, and a poll while idling.
        let mut idle = start(false);
        assert_eq!(memory_reply(&mut idle, "i IDLE\r\n"), "+ idling\r\n");
        recreate(&mut idle);
        assert_eq!(
            memory_reply(&mut idle, "DONE\r\nj NOOP\r\n"),
            "* BYE Mailbox recreated\r\n"
        );
        let mut polled = start(false);
        assert_eq!(memory_reply(&mut polled, "i IDLE\r\n"), "+ idling\r\n");
        recreate(&mut polled);
        assert_eq!(polled.idle_poll(), [BYE_RECREATED.to_vec()]);
        assert_eq!(polled.state(), SessionState::Logout);
        assert!(polled.idle_poll().is_empty());
    }

    #[test]
    fn with_qresync_a_failed_select_still_reports_closed() {
        let mut mailbox = InMemoryMailbox::new();
        assert!(mailbox.add_mailbox("INBOX"));
        let mut session = memory_session(mailbox);
        assert!(memory_reply(&mut session, "b ENABLE QRESYNC\r\n").contains("b OK"));
        assert!(memory_reply(&mut session, "c SELECT INBOX\r\n").contains("c OK"));
        let missing = memory_reply(&mut session, "d SELECT Missing\r\n");
        assert_eq!(
            missing,
            "* OK [CLOSED] Previous mailbox closed\r\nd NO [NONEXISTENT] Mailbox does not exist\r\n"
        );
        // Nothing selected any more: no second CLOSED.
        let again = memory_reply(&mut session, "e SELECT Missing\r\n");
        assert!(!again.contains("CLOSED"), "{again}");
    }

    #[test]
    fn with_qresync_move_reports_copyuid_before_vanished() {
        let mut mailbox = InMemoryMailbox::new();
        assert!(mailbox.add_mailbox("INBOX"));
        assert!(mailbox.add_mailbox("Archive"));
        for _ in 0..3 {
            mailbox.add_message("INBOX", &[], "", b"Subject: m\r\n\r\nm\r\n".to_vec());
        }
        let mut session = memory_session(mailbox);
        assert!(memory_reply(&mut session, "b ENABLE QRESYNC\r\n").contains("b OK"));
        assert!(memory_reply(&mut session, "c SELECT INBOX\r\n").contains("c OK"));
        let moved = memory_reply(&mut session, "d UID MOVE 1,3 Archive\r\n");
        assert!(
            moved.contains("* OK [COPYUID 2 1,3 1:2] Moved UIDs\r\n* VANISHED 1,3\r\n"),
            "{moved}"
        );
        assert!(moved.contains("d OK MOVE completed"), "{moved}");
    }

    #[test]
    fn a_failed_select_leaves_no_mailbox_for_close_to_expunge() {
        let mut mailbox = InMemoryMailbox::new();
        assert!(mailbox.add_mailbox("INBOX"));
        mailbox.add_message("INBOX", &[], "", b"Subject: a\r\n\r\na\r\n".to_vec());
        let mut session = memory_session(mailbox);
        assert!(memory_reply(&mut session, "b SELECT INBOX\r\n").contains("b OK"));
        assert!(memory_reply(&mut session, "c STORE 1 +FLAGS (\\Deleted)\r\n").contains("c OK"));
        let missing = memory_reply(&mut session, "d SELECT Missing\r\n");
        assert!(missing.contains("d NO [NONEXISTENT]"), "{missing}");
        let close = memory_reply(&mut session, "e CLOSE\r\n");
        assert!(close.contains("e BAD"), "{close}");
        assert_eq!(session.mailbox.message_count("INBOX"), Some(1));
    }

    #[test]
    fn the_imap_learning_cap_is_per_address_not_per_local_part() {
        let (learner, _worker) = crate::spam_learn::from_lookup(|key| {
            (key == "RSPAMD_HOST").then(|| "127.0.0.1".to_owned())
        })
        .unwrap()
        .unwrap();
        let cap = crate::spam_learn::DAILY_PER_ACCOUNT as usize;
        let move_to_junk = |domain: &str, count: usize| {
            let mut mailbox = InMemoryMailbox::new();
            assert!(mailbox.add_mailbox("INBOX"));
            assert!(mailbox.add_mailbox("Junk"));
            for _ in 0..count {
                mailbox.add_message("INBOX", &[], "", b"Subject: s\r\n\r\nspam\r\n".to_vec());
            }
            let mut authenticator = InMemoryAuthenticator::new();
            assert!(authenticator.add_user("ann", b"secret".to_vec()));
            let mut session = ImapSession::new(mailbox, authenticator, ImapLimits::default())
                .unwrap()
                .with_tls_policy(true, true)
                .with_deferred_auth(true)
                .with_learner(Some(learner.clone()));
            assert_eq!(memory_reply(&mut session, "a LOGIN ann secret\r\n"), "");
            let login = session.take_deferred_login().unwrap();
            let user = AuthenticatedUser {
                username: "ann".into(),
                domain: Some(domain.into()),
            };
            session.complete_deferred_login(login, DeferredLoginResult::Approved(user));
            assert!(memory_reply(&mut session, "b SELECT INBOX\r\n").contains("b OK"));
            assert!(memory_reply(&mut session, "c MOVE 1:* Junk\r\n").contains("c OK"));
        };
        move_to_junk("a.test", cap + 1);
        assert_eq!(learner.queued(), cap);
        move_to_junk("b.test", 1);
        assert_eq!(learner.queued(), cap + 1);
    }

    #[test]
    fn search_byte_budget_comes_from_the_environment_value() {
        let default = ImapLimits::default().max_search_bytes;
        assert_eq!(parse_search_max_bytes(None), default);
        assert_eq!(parse_search_max_bytes(Some(" 5000 ")), 5000);
        assert_eq!(parse_search_max_bytes(Some("0")), default);
        assert_eq!(parse_search_max_bytes(Some("lots")), default);
    }

    #[test]
    fn slots_cap_unauthenticated_per_ip_then_per_user_and_ip() {
        let slots = std::sync::Arc::new(ConnectionSlots::default());
        let ip: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let user = |name: &str| AuthenticatedUser {
            username: name.into(),
            domain: Some("example.test".into()),
        };
        let acquire = |ip| LoginSlot::acquire(&slots, ip);
        let mut pending: Vec<_> = (0..crate::mx::MAX_CONNECTIONS_PER_IP)
            .map(|_| acquire(ip).unwrap())
            .collect();
        assert!(acquire(ip).is_none());
        // Each login frees its pre-login slot, so 20 logins fit through 16.
        let mut logged_in = Vec::new();
        for _ in 0..MAX_USER_IP_CONNECTIONS {
            let mut slot = pending.pop().unwrap_or_else(|| acquire(ip).unwrap());
            assert!(slot.login(&user("ANN")));
            logged_in.push(slot);
        }
        // A reservation for a login that then fails (dropped, not committed)
        // keeps the pre-login slot and gives the user slot back.
        let reserved: Vec<_> = (0..MAX_USER_IP_CONNECTIONS)
            .map(|_| logged_in[0].reserve(&user("carol")).unwrap())
            .collect();
        assert!(logged_in[0].reserve(&user("carol")).is_none());
        drop(reserved);
        assert!(logged_in[0].reserve(&user("carol")).is_some());
        // The next login of that user from that IP is refused; another user is fine.
        let mut refused = acquire(ip).unwrap();
        assert!(!refused.login(&user("ann")));
        assert!(refused.login(&user("bob")));
        // Loopback clients are not counted.
        let local: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let held: Vec<_> = (0..100).map(|_| acquire(local).unwrap()).collect();
        let mut local_user = acquire(local).unwrap();
        for _ in 0..100 {
            assert!(local_user.login(&user("ann")));
        }
        drop(held);
    }

    #[tokio::test]
    async fn pre_login_phase_is_cut_at_the_deadline_unless_logged_in() {
        let slots = std::sync::Arc::new(ConnectionSlots::default());
        let ip: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
        let slot = LoginSlot::acquire(&slots, ip).unwrap();
        // A client that never reads or writes: the session never finishes on its own.
        let pending = std::future::pending::<()>();
        assert!(
            until_login(slot.authenticated(), deadline, pending)
                .await
                .is_none()
        );
        let mut slot = LoginSlot::acquire(&slots, ip).unwrap();
        assert!(slot.login(&AuthenticatedUser {
            username: "ann".into(),
            domain: None
        }));
        let late = tokio::time::sleep_until(deadline + std::time::Duration::from_millis(200));
        assert_eq!(
            until_login(slot.authenticated(), deadline, late).await,
            Some(())
        );
    }

    #[test]
    fn body_and_text_search_decode_parts_and_match_substrings() {
        let raw = b"Subject: =?UTF-8?Q?Gr=C3=BC=C3=9Fe?=\r\n\
            Content-Type: multipart/alternative; boundary=b\r\n\r\n\
            --b\r\nContent-Type: text/plain; charset=utf-8\r\n\
            Content-Transfer-Encoding: base64\r\n\r\n\
            UXVhcnRlcmx5IFJlcG9ydCBmw7xyIE3DvG5jaGVu\r\n\
            --b\r\nContent-Type: text/html; charset=iso-8859-1\r\n\
            Content-Transfer-Encoding: quoted-printable\r\n\r\n\
            <p>Stra=DFe =\r\nverbunden</p>\r\n\
            --b--\r\n";
        let message = Message {
            uid: 1,
            flags: Vec::new(),
            internal_date: String::new(),
            raw: raw.to_vec(),
            size: 0,
            source: None,
            modseq: 0,
        };
        let search = |needle: &str, whole: bool| {
            search_matches(
                &SearchKey::Body {
                    needle: needle.as_bytes().to_vec(),
                    whole,
                },
                &message,
                1,
                1,
                1,
            )
        };
        // Base64 text, case folded, substring inside a word.
        assert!(search("PORT", false));
        assert!(search("für münchen", false));
        // Quoted-printable Latin-1 with a soft line break.
        assert!(search("straße verbunden", false));
        // The encoded forms do not match; headers only with TEXT.
        assert!(!search("UXVhcnRl", false));
        assert!(!search("grüße", false));
        assert!(search("grüße", true));
        assert!(search("report", true));
        assert!(!search("absent", true));
        // Several BODY keys share one decoded text.
        let body = |needle: &str| SearchKey::Body {
            needle: needle.as_bytes().to_vec(),
            whole: false,
        };
        let key = SearchKey::And(vec![SearchKey::Not(Box::new(body("absent"))), body("port")]);
        let cache = SearchText::default();
        assert!(search_matches_in(&key, &message, 1, 1, 1, &cache));
        assert!(cache.decoded[0].get().is_some() && cache.decoded[1].get().is_none());

        // An attached message's headers and (encoded) text are body text too.
        let attached = b"Content-Type: multipart/mixed; boundary=o\r\n\r\n\
            --o\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
            --o\r\nContent-Type: message/rfc822\r\n\r\n\
            Subject: Inner\r\nContent-Type: text/plain; charset=utf-8\r\n\
            Content-Transfer-Encoding: base64\r\n\r\n\
            UXVhcnRlcmx5IFJlcG9ydCBmw7xyIE3DvG5jaGVu\r\n--o--\r\n";
        let body = |raw: &[u8], needle: &str| {
            let message = Message {
                raw: raw.to_vec(),
                ..message.clone()
            };
            let key = SearchKey::Body {
                needle: needle.as_bytes().to_vec(),
                whole: false,
            };
            search_matches(&key, &message, 1, 1, 1)
        };
        assert!(body(attached, "münchen"));
        assert!(body(attached, "subject: inner"));
        // Past the part limit the rest is still searched as stored.
        let mut many = b"Content-Type: multipart/mixed; boundary=m\r\n\r\n".to_vec();
        for i in 0..300 {
            many.extend_from_slice(
                format!("--m\r\nContent-Type: text/plain\r\n\r\npart{i}\r\n").as_bytes(),
            );
        }
        many.extend_from_slice(b"--m--\r\n");
        assert!(body(&many, "part299"));
        assert!(!body(&many, "part300"));
    }

    #[test]
    fn search_day_rejects_days_beyond_the_month() {
        assert!(search_day("31-Feb-2024").is_none());
        assert!(search_day("29-Feb-2024").is_some());
        assert!(search_day("29-Feb-2023").is_none());
        assert!(search_day("29-Feb-2000").is_some());
        assert!(search_day("29-Feb-1900").is_none());
        assert!(search_day("31-Apr-2024").is_none());
        assert!(search_day("31-Dec-2024").is_some());
        assert_eq!(
            search_day("1-Mar-2024").unwrap() - search_day("29-Feb-2024").unwrap(),
            1
        );
    }

    #[test]
    fn decode_base64_is_lenient_about_whitespace_and_padding() {
        let plain = b"\0alice\0secret";
        assert_eq!(decode_base64(b"AGFsaWNlAHNlY3JldA==").unwrap(), plain);
        assert_eq!(decode_base64(b"AGFsaWNl\r\nAHNlY3JldA").unwrap(), plain);
        assert!(decode_base64(b"").unwrap().is_empty());
        assert!(decode_base64(b"!!!").is_err());
        assert!(decode_base64(b"QUJDR").is_err());
    }

    #[test]
    fn header_search_decodes_encoded_words_and_folds_unicode_case() {
        let message = Message {
            uid: 1,
            flags: Vec::new(),
            internal_date: String::new(),
            raw: b"Subject: =?UTF-8?Q?Gr=C3=BC=C3=9Fe?= aus Wien\r\n\r\nbody".to_vec(),
            size: 0,
            source: None,
            modseq: 0,
        };
        let search = |needle: &str| {
            search_matches(
                &SearchKey::Header {
                    field: "SUBJECT".into(),
                    needle: needle.as_bytes().to_vec(),
                },
                &message,
                1,
                1,
                1,
            )
        };
        assert!(search("Grüße"));
        assert!(search("GRÜßE"));
        assert!(search("grüße aus"));
        assert!(!search("Hallo"));
    }

    #[test]
    fn deflate_layer_round_trips_a_stream_in_bounded_pieces() {
        let (mut server, mut client) = (DeflateLayer::new(), DeflateLayer::new());
        // Each write is decodable on its own (sync flush), in order.
        for line in [&b"* OK one\r\n"[..], b"a1 OK done\r\n", b""] {
            let packed = server.deflate_chunk(line, true).unwrap();
            let mut input = &packed[..];
            let mut plain = Vec::new();
            loop {
                let (piece, full) = client.inflate(&mut input).unwrap();
                plain.extend(piece);
                if !full && input.is_empty() {
                    break;
                }
            }
            assert_eq!(plain, line);
        }
        // A highly compressible megabyte comes back in 64 KiB pieces.
        let big = vec![b'x'; 1 << 20];
        let packed = server.deflate_chunk(&big, true).unwrap();
        assert!(packed.len() < 16 * 1024);
        let mut input = &packed[..];
        let (mut plain, mut pieces) = (Vec::new(), 0);
        loop {
            let (piece, full) = client.inflate(&mut input).unwrap();
            assert!(piece.len() <= INFLATE_CHUNK.next_power_of_two());
            plain.extend(piece);
            pieces += 1;
            if !full && input.is_empty() {
                break;
            }
        }
        assert_eq!(plain, big);
        assert!(pieces >= 16, "{pieces}");
        // Garbage is an error, not a hang.
        let mut input = &b"\xff\xff\xff\xff"[..];
        assert!(DeflateLayer::new().inflate(&mut input).is_err());
    }

    #[test]
    fn literal8_markers_and_dollar_sets_parse() {
        let marker = trailing_literal(b"a APPEND INBOX ~{12}").unwrap().unwrap();
        assert_eq!((marker.start, marker.size), (15, 12));
        let marker = trailing_literal(b"a APPEND INBOX UTF8 (~{3+}")
            .unwrap()
            .unwrap();
        assert!(marker.non_sync && marker.size == 3);
        assert!(trailing_literal(b"a X a~{3}").is_none());
        let limits = ImapLimits::default();
        let raw = RawCommand {
            tag: Some("a".into()),
            tokens: tokenize_line(b"a UID FETCH $ (FLAGS)").unwrap(),
        };
        let parsed = parse_command(raw, &limits, false).unwrap();
        assert!(matches!(parsed.command, Command::Fetch { set, .. } if set.saved));
        let raw = RawCommand {
            tag: Some("a".into()),
            tokens: tokenize_line("a SELECT \"Ünïcode\"".as_bytes()).unwrap(),
        };
        let parsed = parse_command(raw, &limits, true).unwrap();
        assert!(
            matches!(&parsed.command, Command::Select { mailbox, .. } if mailbox == "&ANw-n&AO8-code")
        );
    }

    #[tokio::test]
    async fn compress_deflate_wraps_the_live_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let root = tempfile::tempdir().unwrap();
        let mailbox = crate::user_mailbox::UserMailbox::new(
            root.path(),
            crate::maildir_mailbox::MaildirMailboxLimits::default(),
        )
        .unwrap();
        let mut session =
            ImapSession::new(mailbox, InMemoryAuthenticator::new(), ImapLimits::default())
                .unwrap()
                .with_deferred_auth(true);
        // Signed in before the listener takes over (no passdb here).
        session.receive(b"a LOGIN ann secret\r\n");
        let login = session.take_deferred_login().unwrap();
        let user = AuthenticatedUser {
            username: "ann".into(),
            domain: Some("example.test".into()),
        };
        let done = session.complete_deferred_login(login, DeferredLoginResult::Approved(user));
        assert!(done.concat().starts_with(b"a OK"));
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let slots = std::sync::Arc::new(ConnectionSlots::default());
        let ip: std::net::IpAddr = "192.0.2.9".parse().unwrap();
        let task = tokio::spawn(async move {
            let mut slot = LoginSlot::acquire(&slots, ip).unwrap();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            let mut no_unauth = None;
            run_imap_session(
                server,
                session,
                deadline,
                false,
                None,
                ip,
                None,
                None,
                None,
                None,
                None,
                &mut slot,
                &mut no_unauth,
            )
            .await
            .map(|_| ())
        });
        async fn read_until(
            client: &mut tokio::io::DuplexStream,
            layer: Option<&mut DeflateLayer>,
            wanted: &str,
        ) -> String {
            let mut seen = Vec::new();
            let mut layer = layer;
            let mut buf = [0u8; 4096];
            while !String::from_utf8_lossy(&seen).contains(wanted) {
                let n = client.read(&mut buf).await.unwrap();
                assert!(
                    n > 0,
                    "closed before {wanted}: {}",
                    String::from_utf8_lossy(&seen)
                );
                match layer.as_deref_mut() {
                    Some(layer) => {
                        let mut input = &buf[..n];
                        while !input.is_empty() {
                            seen.extend(layer.inflate(&mut input).unwrap().0);
                        }
                    }
                    None => seen.extend_from_slice(&buf[..n]),
                }
            }
            String::from_utf8_lossy(&seen).into_owned()
        }
        client.write_all(b"b COMPRESS DEFLATE\r\n").await.unwrap();
        assert!(
            read_until(&mut client, None, "b OK")
                .await
                .contains("b OK DEFLATE active")
        );
        // From here on both directions are raw deflate.
        let (mut up, mut down) = (DeflateLayer::new(), DeflateLayer::new());
        let packed = up
            .deflate_chunk(b"c NOOP\r\nd CAPABILITY\r\n", true)
            .unwrap();
        client.write_all(&packed).await.unwrap();
        let replies = read_until(&mut client, Some(&mut down), "d OK").await;
        assert!(replies.contains("c OK NOOP completed"), "{replies}");
        assert!(!replies.contains("COMPRESS=DEFLATE"), "{replies}");
        let packed = up.deflate_chunk(b"e LOGOUT\r\n", true).unwrap();
        client.write_all(&packed).await.unwrap();
        assert!(
            read_until(&mut client, Some(&mut down), "e OK")
                .await
                .contains("BYE")
        );
        task.await.unwrap().unwrap();
    }

    #[test]
    fn pipelined_idle_done_and_two_digit_years() {
        let mut session = memory_session(InMemoryMailbox::default());
        let _ = memory_reply(&mut session, "a2 SELECT INBOX\r\n");
        let replies = memory_reply(&mut session, "a3 IDLE\r\nDONE\r\na4 NOOP\r\n");
        assert!(replies.contains("+ idling\r\n"), "{replies}");
        assert!(replies.contains("a3 OK IDLE terminated\r\n"), "{replies}");
        assert!(replies.contains("a4 OK"), "{replies}");
        assert_eq!(search_day("7 Feb 24"), search_day("7 Feb 2024"));
        assert_eq!(search_day("7 Feb 99"), search_day("7 Feb 1999"));
    }

    #[test]
    fn phase4_imap_regressions() {
        // #2: invalid line before LITERAL+ discards payload instead of executing it.
        let mut mailbox = InMemoryMailbox::new();
        assert!(mailbox.add_mailbox("INBOX"));
        let mut session = memory_session(mailbox);
        let payload = b"z1 LOGOUT\r\nz2 NOOP\r\n\r\n";
        let input = format!(
            "a1 X\tY {{{}+}}\r\n{}",
            payload.len(),
            std::str::from_utf8(payload).unwrap()
        );
        let reply = memory_reply(&mut session, &input);
        assert!(reply.contains("a1 BAD"), "{reply}");
        assert!(!reply.contains("z1 "), "{reply}");
        assert!(!reply.contains("z2 "), "{reply}");
        assert_eq!(session.state(), SessionState::Authenticated);

        // #4: header-only FETCH with NUL in header keeps original RFC822.SIZE.
        let mut mailbox = InMemoryMailbox::new();
        assert!(mailbox.add_mailbox("INBOX"));
        let mut raw = b"From: a@example.test\r\nSubject: hi\0there\r\n\r\n".to_vec();
        raw.extend(std::iter::repeat_n(b'x', 4096));
        let expected_size = raw.len();
        mailbox.add_message("INBOX", &[], " 7-Feb-2024 12:00:00 +0000", raw);
        let mut session = memory_session(mailbox);
        let _ = memory_reply(&mut session, "s1 SELECT inbox\r\n");
        let fetch = memory_reply(&mut session, "f1 FETCH 1 (RFC822.SIZE)\r\n");
        assert!(
            fetch.contains(&format!("RFC822.SIZE {expected_size}")),
            "{fetch}"
        );

        // #9: folded Date: and space-padded INTERNALDATE match SEARCH.
        let mut mailbox = InMemoryMailbox::new();
        assert!(mailbox.add_mailbox("INBOX"));
        mailbox.add_message(
            "INBOX",
            &[],
            " 7-Feb-2024 12:00:00 +0000",
            b"Date:\r\n Wed, 7 Feb 2024 12:00:00 +0000\r\nSubject: fold\r\n\r\nhello\r\n".to_vec(),
        );
        let mut session = memory_session(mailbox);
        // #23: ENABLE deduplicates non-adjacent extensions in Authenticated state.
        let enabled = memory_reply(
            &mut session,
            "e1 ENABLE CONDSTORE UTF8=ACCEPT CONDSTORE\r\n",
        );
        assert!(
            enabled.contains("* ENABLED CONDSTORE UTF8=ACCEPT\r\n"),
            "{enabled}"
        );
        // #19: GETMETADATA accepts /shared and /private roots; SETMETADATA rejects them.
        let limits = ImapLimits::default();
        let get_raw = RawCommand {
            tag: Some("g1".into()),
            tokens: tokenize_line(b"g1 GETMETADATA (DEPTH infinity) \"INBOX\" (\"/shared\")")
                .unwrap(),
        };
        assert!(parse_command(get_raw, &limits, false).is_ok());
        let set_raw = RawCommand {
            tag: Some("g2".into()),
            tokens: tokenize_line(b"g2 SETMETADATA \"INBOX\" (\"/shared\" \"x\")").unwrap(),
        };
        assert!(parse_command(set_raw, &limits, false).is_err());
        assert!(memory_reply(&mut session, "s1 SELECT INBOX\r\n").contains("s1 OK"));
        let sent = memory_reply(&mut session, "q1 SEARCH SENTON 7-Feb-2024\r\n");
        assert!(sent.contains("* SEARCH 1\r\n"), "{sent}");
        let on = memory_reply(&mut session, "q2 SEARCH ON 7-Feb-2024\r\n");
        assert!(on.contains("* SEARCH 1\r\n"), "{on}");
        // #11: quoted HEADER.FIELDS list returns requested header.
        let hf = memory_reply(
            &mut session,
            "h1 FETCH 1 (BODY.PEEK[HEADER.FIELDS (\"SUBJECT\")])\r\n",
        );
        assert!(hf.contains("Subject: fold"), "{hf}");
        // #23: ENABLE is rejected in Selected state.
        assert!(memory_reply(&mut session, "e2 ENABLE CONDSTORE\r\n").contains("e2 BAD"));
        // #14: RENAME updates selected mailbox name.
        assert!(memory_reply(&mut session, "c1 CREATE Work\r\n").contains("c1 OK"));
        assert!(memory_reply(&mut session, "s2 SELECT Work\r\n").contains("s2 OK"));
        assert!(memory_reply(&mut session, "r1 RENAME Work Archive\r\n").contains("r1 OK"));
        assert_eq!(
            session.selected.as_ref().map(|s| s.name.as_str()),
            Some("Archive")
        );
    }
}
