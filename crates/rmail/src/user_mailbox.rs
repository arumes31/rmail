//! Per-user Maildir mailbox selection for the served IMAP listener.
//!
//! The IMAP session is created before authentication, so the backend starts
//! inactive. On a successful login the session calls [`Mailbox::activate`] with
//! the verified address; this backend then opens (or creates) the legacy-style
//! `<mail-root>/<domain>/<user>/Maildir` and delegates every mailbox operation
//! to it.
//!
//! Address components are validated before touching the filesystem (`no /, \\,
//! .., control characters or empty labels`), so a hostile login cannot escape
//! the mail root. An optional [`HomeOverrides`] map applies validated
//! `identity_userdb.home` overrides inside an operator-approved root; the map
//! is populated by the caller, not read from a database here.

use std::path::{Path, PathBuf};

use crate::imap::{
    AuthenticatedUser, BackendExtensions, FlagUpdate, Mailbox, MailboxEntry, MailboxError,
    MailboxSnapshot, Message, QuotaRoot,
};
use crate::imap_annotate::{Annotation, AnnotationStore, AnnotationWrite, Versions};
use crate::mail_home::HomeOverrides;
use crate::maildir_mailbox::{MaildirMailbox, MaildirMailboxLimits};

#[derive(Debug)]
pub struct UserMailbox {
    mail_root: Option<PathBuf>,
    limits: MaildirMailboxLimits,
    active: Option<MaildirMailbox>,
    /// Login address and Maildir root the operator quota is charged to.
    owner: Option<(String, PathBuf)>,
    overrides: HomeOverrides,
    allowed_home_roots: Vec<PathBuf>,
    /// Addresses an admin shared with this user (`rmail.mailbox_shares`),
    /// opened read-only at activation under [`SHARED_PREFIX`].
    shared_addresses: Vec<String>,
    shared: Vec<(String, MaildirMailbox)>,
    /// RFC 5257 annotation store (PostgreSQL), when the listener has one.
    annotations: Option<AnnotationStore>,
}

impl UserMailbox {
    /// Backend bound to the legacy mail root (`/data/mail`).
    pub fn new(
        mail_root: impl Into<PathBuf>,
        limits: MaildirMailboxLimits,
    ) -> Result<Self, MailboxError> {
        limits.validate()?;
        let mail_root = mail_root.into();
        if !mail_root.is_dir() {
            return Err(MailboxError::Unavailable);
        }
        Ok(Self {
            mail_root: Some(mail_root.clone()),
            limits,
            active: None,
            owner: None,
            overrides: HomeOverrides::new(),
            allowed_home_roots: vec![mail_root],
            shared_addresses: Vec::new(),
            shared: Vec::new(),
            annotations: None,
        })
    }

    /// Backend that never activates; used by listeners without Maildir wiring.
    pub fn disabled() -> Self {
        Self {
            mail_root: None,
            limits: MaildirMailboxLimits::default(),
            active: None,
            owner: None,
            overrides: HomeOverrides::new(),
            allowed_home_roots: Vec::new(),
            shared_addresses: Vec::new(),
            shared: Vec::new(),
            annotations: None,
        }
    }

    /// Apply caller-supplied `identity_userdb.home` overrides.
    pub fn with_home_overrides(mut self, overrides: HomeOverrides) -> Self {
        self.overrides = overrides;
        self
    }

    /// Keep RFC 5257 message annotations in `store`.
    pub fn with_annotations(mut self, store: AnnotationStore) -> Self {
        self.annotations = Some(store);
        self
    }

    /// The signed-in address (owner and `.priv` viewer of the own
    /// mailboxes) and the store, when annotations are kept.
    fn annotation_store(&mut self) -> Option<(String, &mut AnnotationStore)> {
        let account = self.owner.as_ref()?.0.to_ascii_lowercase();
        Some((account, self.annotations.as_mut()?))
    }

    /// After an expunge, DELETE or RENAME in the Maildir: follow it in the
    /// store. A failure only leaves rows no UID can reach, so it is logged,
    /// never turned into a failed command.
    fn sync_annotations(
        &mut self,
        change: impl FnOnce(&str, &mut AnnotationStore) -> Result<(), MailboxError>,
    ) {
        if let Some((account, store)) = self.annotation_store()
            && change(&account, store).is_err()
        {
            eprintln!("imap: annotations of {account} not updated after a mailbox change");
        }
    }

    /// Additional roots an override may point into (for example a legacy
    /// `/var/mail` tree). The legacy mail root is always allowed.
    pub fn with_allowed_home_roots(mut self, roots: Vec<PathBuf>) -> Self {
        for root in roots {
            if !self.allowed_home_roots.contains(&root) {
                self.allowed_home_roots.push(root);
            }
        }
        self
    }

    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    fn mailbox_path(&self, user: &AuthenticatedUser) -> Result<PathBuf, MailboxError> {
        let Some(root) = &self.mail_root else {
            return Err(MailboxError::Unavailable);
        };
        crate::mail_home::resolve_user_maildir(
            root,
            user,
            self.overrides.get_for(user),
            &self.allowed_home_roots,
        )
        .map_err(|_| MailboxError::Unavailable)
    }

    /// Operator quota check for user writes (APPEND, COPY).
    fn check_quota(
        &self,
        bytes: impl FnOnce() -> Result<u64, MailboxError>,
    ) -> Result<(), MailboxError> {
        match (&self.mail_root, &self.owner) {
            (Some(root), Some((address, maildir))) => {
                crate::maildir_sink::check_store_quota(root, address, maildir, bytes)
            }
            _ => Ok(()),
        }
    }

    /// The shared mailbox and its folder for `#shared.<label>.<folder>`.
    /// `<label>` is the address with `.` as `_` (`.` is the delimiter).
    fn shared_target(&self, name: &str) -> Option<(&MaildirMailbox, String)> {
        let rest = name.strip_prefix(SHARED_PREFIX)?.strip_prefix('.')?;
        self.shared.iter().find_map(|(label, maildir)| {
            let folder = rest.strip_prefix(label.as_str())?.strip_prefix('.')?;
            Some((maildir, folder.to_owned()))
        })
    }

    /// Whether `name` is a shared mailbox, its container or the namespace
    /// root (never writable). Any other name, even one in the namespace,
    /// stays the user's own folder.
    fn is_shared(&self, name: &str) -> bool {
        !self.shared.is_empty()
            && (name == SHARED_PREFIX
                || self
                    .shared
                    .iter()
                    .any(|(label, _)| name == format!("{SHARED_PREFIX}.{label}"))
                || self.shared_target(name).is_some())
    }

    /// Own folders are not created or renamed into the shared namespace.
    fn reserved(name: &str) -> bool {
        name.eq_ignore_ascii_case(SHARED_PREFIX)
            || name
                .get(..SHARED_PREFIX.len() + 1)
                .is_some_and(|head| head.eq_ignore_ascii_case(&format!("{SHARED_PREFIX}.")))
    }

    /// The Maildir and folder name that serve reads of `name`.
    fn reader(&self, name: &str) -> Option<(&MaildirMailbox, String)> {
        if self.is_shared(name) {
            return self.shared_target(name);
        }
        Some((self.active.as_ref()?, name.to_owned()))
    }

    /// The user's own Maildir for a write to `name`; shared ones are read-only.
    fn writer(&mut self, name: &str) -> Result<&mut MaildirMailbox, MailboxError> {
        if self.is_shared(name) {
            return Err(MailboxError::ReadOnly);
        }
        self.active.as_mut().ok_or(MailboxError::NotFound)
    }

    /// COPY out of a shared mailbox: read each message there, append it here.
    fn copy_from_shared(
        &mut self,
        from: &str,
        uids: &[u32],
        to: &str,
    ) -> Result<Vec<u32>, MailboxError> {
        let (source, folder) = self.shared_target(from).ok_or(MailboxError::NotFound)?;
        let wanted: std::collections::HashSet<u32> = uids.iter().copied().collect();
        let messages: Vec<Message> = source
            .snapshot(&folder)?
            .ok_or(MailboxError::NotFound)?
            .messages
            .into_iter()
            .filter(|message| wanted.contains(&message.uid))
            .collect();
        let mut copied = Vec::with_capacity(messages.len());
        // One body in memory at a time; each append is checked against the quota.
        for mut message in messages {
            let (source, folder) = self.shared_target(from).ok_or(MailboxError::NotFound)?;
            source.load_body(&folder, &mut message)?;
            self.append(to, &message.raw, &message.flags)?;
            copied.push(message.uid);
        }
        Ok(copied)
    }

    fn charge_quota(&self, bytes: u64) {
        if let (Some(root), Some((address, maildir))) = (&self.mail_root, &self.owner) {
            crate::maildir_sink::charge_store_quota(root, address, maildir, bytes);
        }
    }
}

/// IMAP namespace of mailboxes shared with the user (RFC 2342 "other users").
/// The `#` keeps it apart from ordinary folder names.
pub const SHARED_PREFIX: &str = "#shared";
/// Shared mailboxes opened per session.
const MAX_SHARED: usize = 16;

/// Validate a verified identity and return the legacy Maildir path below `root`.
pub(crate) fn user_maildir_path(
    root: &Path,
    user: &AuthenticatedUser,
) -> Result<PathBuf, MailboxError> {
    let Some(domain) = user.domain.as_deref() else {
        return Err(MailboxError::NotFound);
    };
    if !valid_domain(domain) || !valid_user(&user.username) {
        return Err(MailboxError::NotFound);
    }
    // Same canonical form valid_domain() checked, so `example.test.` cannot
    // select a separate (quota-free) directory.
    Ok(root
        .join(domain.trim().trim_end_matches('.').to_ascii_lowercase())
        .join(&user.username)
        .join("Maildir"))
}

impl Mailbox for UserMailbox {
    fn activate(&mut self, user: &AuthenticatedUser) -> Result<(), MailboxError> {
        let path = self.mailbox_path(user)?;
        // Creates a missing Maildir and fills in missing cur/new/tmp of an
        // incomplete one (import, crash); symlinks are still refused.
        crate::maildir::Maildir::create(&path).map_err(|_| MailboxError::Unavailable)?;
        let maildir = MaildirMailbox::open(&path, self.limits)?;
        self.active = Some(maildir);
        // Shared mailboxes are opened, never created; one that cannot be
        // opened (no mail yet, bad address) is left out.
        self.shared.clear();
        if let Some(root) = &self.mail_root {
            for address in self.shared_addresses.iter().take(MAX_SHARED) {
                let Some((username, domain)) = address.rsplit_once('@') else {
                    continue;
                };
                let other = AuthenticatedUser {
                    username: username.to_owned(),
                    domain: Some(domain.to_owned()),
                };
                let label = address.to_ascii_lowercase().replace('.', "_");
                if self.shared.iter().any(|(known, _)| *known == label) {
                    // a.b@x and a_b@x show under the same name: keep the first.
                    eprintln!("imap: shared mailbox {address} hidden, its name {label} is taken");
                    continue;
                }
                // Resolved like the owner's own login (identity_userdb.home).
                if let Ok(other_path) = crate::mail_home::resolve_user_maildir(
                    root,
                    &other,
                    self.overrides.get_for(&other),
                    &self.allowed_home_roots,
                ) && other_path != path
                    && let Ok(shared) = MaildirMailbox::open(&other_path, self.limits)
                {
                    self.shared.push((label, shared));
                }
            }
        }
        self.owner = user
            .domain
            .as_deref()
            .map(|domain| (format!("{}@{domain}", user.username), path));
        Ok(())
    }

    fn set_home_override(
        &mut self,
        user: &AuthenticatedUser,
        home: Option<&std::path::Path>,
    ) -> Result<(), MailboxError> {
        let Some(home) = home else {
            return Ok(());
        };
        let domain = user.domain.as_deref().ok_or(MailboxError::Unavailable)?;
        let address = format!("{}@{}", user.username, domain);
        self.overrides
            .insert(&address, home)
            .map_err(|_| MailboxError::Unavailable)
    }

    fn delimiter(&self) -> char {
        '.'
    }

    fn extensions(&self) -> BackendExtensions {
        BackendExtensions {
            // The same limits APPEND/COPY and delivery enforce.
            quota: self.mail_root.is_some() && self.owner.is_some(),
            condstore: self.active.is_some(),
            metadata: self.active.is_some(),
            acl: self.active.is_some(),
            annotate: self.active.is_some() && self.owner.is_some() && self.annotations.is_some(),
        }
    }

    /// Own mailboxes only: shared ones answer `[ANNOTATIONS NONE]`.
    fn annotations(
        &self,
        mailbox: &str,
        uids: Option<&[u32]>,
    ) -> Result<Vec<Annotation>, MailboxError> {
        let (Some((account, _)), Some(store)) = (&self.owner, &self.annotations) else {
            return Err(MailboxError::Unavailable);
        };
        if self.is_shared(mailbox) {
            return Err(MailboxError::Unavailable);
        }
        let validity = self.uid_validity(mailbox)?.ok_or(MailboxError::NotFound)?;
        let account = account.to_ascii_lowercase();
        store.get(&account, &account, mailbox, validity, uids)
    }

    fn set_annotations(
        &mut self,
        mailbox: &str,
        uids: &[u32],
        writes: &[AnnotationWrite],
    ) -> Result<(), MailboxError> {
        self.writer(mailbox)?;
        let validity = self.uid_validity(mailbox)?.ok_or(MailboxError::NotFound)?;
        let (account, store) = self.annotation_store().ok_or(MailboxError::Unavailable)?;
        store.set(&account, &account, mailbox, validity, uids, writes)
    }

    fn annotation_versions(&self) -> Result<Versions, MailboxError> {
        let (Some((account, _)), Some(store)) = (&self.owner, &self.annotations) else {
            return Err(MailboxError::Unavailable);
        };
        let account = account.to_ascii_lowercase();
        store.versions(&account, &account)
    }

    fn set_shared(&mut self, addresses: Vec<String>) {
        self.shared_addresses = addresses;
    }

    fn read_only(&self, mailbox: &str) -> bool {
        self.is_shared(mailbox)
    }

    fn shared_namespace(&self) -> Option<&str> {
        (!self.shared.is_empty()).then_some(SHARED_PREFIX)
    }

    fn metadata(
        &self,
        mailbox: Option<&str>,
    ) -> Result<std::collections::BTreeMap<String, Vec<u8>>, MailboxError> {
        match mailbox {
            Some(name) => {
                let (maildir, folder) = self.reader(name).ok_or(MailboxError::NotFound)?;
                let mut entries = maildir.metadata(Some(&folder))?;
                // The owner's /private annotations stay private.
                if self.is_shared(name) {
                    entries.retain(|entry, _| entry.starts_with("/shared/"));
                }
                Ok(entries)
            }
            None => self
                .active
                .as_ref()
                .ok_or(MailboxError::NotFound)?
                .metadata(None),
        }
    }

    fn set_metadata(
        &mut self,
        mailbox: Option<&str>,
        changes: &[(String, Option<Vec<u8>>)],
    ) -> Result<(), MailboxError> {
        self.writer(mailbox.unwrap_or(""))?
            .set_metadata(mailbox, changes)
    }

    fn quota_roots(&self) -> Result<Vec<QuotaRoot>, MailboxError> {
        let (Some(root), Some((address, maildir))) = (&self.mail_root, &self.owner) else {
            return Ok(Vec::new());
        };
        Ok(
            crate::maildir_sink::store_quota_usage(root, address, maildir)?
                .into_iter()
                .map(|(name, used_bytes, limit_bytes)| QuotaRoot {
                    name,
                    used_bytes,
                    limit_bytes,
                })
                .collect(),
        )
    }

    fn entries(&self) -> Result<Vec<MailboxEntry>, MailboxError> {
        let mut entries = match &self.active {
            Some(maildir) => maildir.entries()?,
            None => return Ok(Vec::new()),
        };
        let container = |name: String| MailboxEntry {
            name,
            attributes: vec!["\\Noselect".to_owned()],
        };
        if !self.shared.is_empty() {
            entries.push(container(SHARED_PREFIX.to_owned()));
        }
        for (label, maildir) in &self.shared {
            entries.push(container(format!("{SHARED_PREFIX}.{label}")));
            // An unreadable shared mailbox is left out, not an error.
            for entry in maildir.entries().unwrap_or_default() {
                entries.push(MailboxEntry {
                    name: format!("{SHARED_PREFIX}.{label}.{}", entry.name),
                    attributes: entry.attributes,
                });
            }
        }
        Ok(entries)
    }

    fn subscriptions(&self) -> Result<Vec<String>, MailboxError> {
        match &self.active {
            Some(maildir) => maildir.subscriptions(),
            None => Ok(Vec::new()),
        }
    }

    fn snapshot(&self, mailbox: &str) -> Result<Option<MailboxSnapshot>, MailboxError> {
        match self.reader(mailbox) {
            Some((maildir, folder)) => maildir.snapshot(&folder),
            None => Ok(None),
        }
    }

    fn uid_validity(&self, mailbox: &str) -> Result<Option<u32>, MailboxError> {
        match self.reader(mailbox) {
            Some((maildir, folder)) => maildir.uid_validity(&folder),
            None => Ok(None),
        }
    }

    fn counts(&self, mailbox: &str) -> Result<Option<(usize, usize)>, MailboxError> {
        match self.reader(mailbox) {
            Some((maildir, folder)) => maildir.counts(&folder),
            None => Ok(None),
        }
    }

    fn load_body(&self, mailbox: &str, message: &mut Message) -> Result<(), MailboxError> {
        match self.reader(mailbox) {
            Some((maildir, folder)) => maildir.load_body(&folder, message),
            None => Err(MailboxError::Unavailable),
        }
    }

    fn load_header(&self, mailbox: &str, message: &mut Message) -> Result<(), MailboxError> {
        match self.reader(mailbox) {
            Some((maildir, folder)) => maildir.load_header(&folder, message),
            None => Err(MailboxError::Unavailable),
        }
    }

    fn store_flags(
        &mut self,
        mailbox: &str,
        uid: u32,
        update: &FlagUpdate,
    ) -> Result<Option<Vec<String>>, MailboxError> {
        if self.active.is_none() {
            return Ok(None);
        }
        self.writer(mailbox)?.store_flags(mailbox, uid, update)
    }

    fn store_flags_at(
        &mut self,
        mailbox: &str,
        message: &Message,
        update: &FlagUpdate,
    ) -> Result<Option<Vec<String>>, MailboxError> {
        self.writer(mailbox)?
            .store_flags_at(mailbox, message, update)
    }

    fn change_token(&self, mailbox: &str) -> Option<Vec<std::time::SystemTime>> {
        let (maildir, folder) = self.reader(mailbox)?;
        maildir.change_token(&folder)
    }

    fn message_by_uid(&self, mailbox: &str, uid: u32) -> Result<Option<Message>, MailboxError> {
        match self.reader(mailbox) {
            Some((maildir, folder)) => maildir.message_by_uid(&folder, uid),
            None => Ok(None),
        }
    }

    fn expunge(&mut self, mailbox: &str, uids: &[u32]) -> Result<Vec<u32>, MailboxError> {
        if self.active.is_none() {
            return Ok(Vec::new());
        }
        let validity = match self.annotations {
            Some(_) => self.uid_validity(mailbox)?,
            None => None,
        };
        let removed = self.writer(mailbox)?.expunge(mailbox, uids)?;
        if let Some(validity) = validity.filter(|_| !removed.is_empty()) {
            self.sync_annotations(|account, store| {
                store.expunge(account, mailbox, validity, &removed)
            });
        }
        Ok(removed)
    }

    fn create_mailbox(&mut self, name: &str) -> Result<(), MailboxError> {
        if Self::reserved(name) {
            return Err(MailboxError::ReadOnly);
        }
        self.writer(name)?.create_mailbox(name)
    }

    fn delete_mailbox(&mut self, name: &str) -> Result<(), MailboxError> {
        self.writer(name)?.delete_mailbox(name)?;
        self.sync_annotations(|account, store| store.delete_mailbox(account, name));
        Ok(())
    }

    fn rename_mailbox(&mut self, from: &str, to: &str) -> Result<(), MailboxError> {
        if Self::reserved(to) {
            return Err(MailboxError::ReadOnly);
        }
        self.writer(from)?.rename_mailbox(from, to)?;
        let to = to.trim();
        self.sync_annotations(|account, store| store.rename(account, from, to, '.'));
        Ok(())
    }

    fn set_subscribed(&mut self, name: &str, subscribed: bool) -> Result<(), MailboxError> {
        self.active
            .as_mut()
            .ok_or(MailboxError::Unavailable)?
            .set_subscribed(name, subscribed)
    }

    fn copy(
        &mut self,
        from: &str,
        uids: &[u32],
        to: &str,
        remove: bool,
    ) -> Result<Vec<u32>, MailboxError> {
        // Nothing goes into or leaves a shared mailbox; reading out is fine.
        self.writer(to)?;
        if self.is_shared(from) {
            if remove {
                return Err(MailboxError::ReadOnly);
            }
            return self.copy_from_shared(from, uids, to);
        }
        // A move stays in the same Maildir and adds nothing to the usage.
        // Copies into Trash stay free so an over-quota user can still delete
        // with COPY + EXPUNGE (Dovecot's usual `Trash:ignore`).
        let mut charged = None;
        if !remove
            && !is_trash(to)
            && let Some(maildir) = &self.active
        {
            self.check_quota(|| {
                let wanted: std::collections::HashSet<u32> = uids.iter().copied().collect();
                let bytes = maildir.snapshot(from)?.map_or(0, |snapshot| {
                    snapshot
                        .messages
                        .iter()
                        .filter(|message| wanted.contains(&message.uid))
                        .map(|message| message.size)
                        .sum()
                });
                charged = Some(bytes);
                Ok(bytes)
            })?;
        }
        // Target UIDs are only worked out when there are values to carry.
        // A long UID list costs more than the folder's few values.
        let probe = (uids.len() <= 10_000).then_some(uids);
        let annotated = match self.annotations(from, probe) {
            Ok(found) => !found.is_empty(),
            Err(_) => false,
        };
        let validity = if annotated {
            self.uid_validity(from)?
        } else {
            None
        };
        let (copied, map) = match &mut self.active {
            Some(maildir) if validity.is_some() => maildir.copy_mapped(from, uids, to, remove)?,
            Some(maildir) => (maildir.copy(from, uids, to, remove)?, None),
            None => return Err(MailboxError::NotFound),
        };
        if let (Some(source), Some(map)) = (validity, map) {
            self.sync_annotations(|account, store| {
                store.copy(
                    account,
                    account,
                    (from, source),
                    (to, map.validity),
                    &map.pairs,
                )?;
                // A MOVE leaves nothing behind (the files are gone from `from`).
                if remove {
                    let moved: Vec<u32> = map.pairs.iter().map(|(uid, _)| *uid).collect();
                    store.expunge(account, from, source, &moved)?;
                }
                Ok(())
            });
        }
        if let Some(bytes) = charged {
            self.charge_quota(bytes);
        }
        Ok(copied)
    }

    fn append(
        &mut self,
        mailbox: &str,
        message: &[u8],
        flags: &[String],
    ) -> Result<u32, MailboxError> {
        self.writer(mailbox)?;
        self.check_quota(|| Ok(message.len() as u64))?;
        let uid = self.writer(mailbox)?.append(mailbox, message, flags)?;
        self.charge_quota(message.len() as u64);
        Ok(uid)
    }

    fn set_internal_date(
        &mut self,
        mailbox: &str,
        uid: u32,
        date: std::time::SystemTime,
    ) -> Result<(), MailboxError> {
        self.writer(mailbox)?.set_internal_date(mailbox, uid, date)
    }
}

/// The conventional Trash names IMAP LIST marks as `\Trash`.
fn is_trash(mailbox: &str) -> bool {
    matches!(
        mailbox.to_ascii_lowercase().as_str(),
        "trash" | "deleted items" | "deleted messages"
    )
}

pub(crate) fn valid_user(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-'))
}

pub(crate) fn valid_domain(value: &str) -> bool {
    crate::smtp_checks::valid_hostname(value.trim())
}

/// The mail root must remain inside the configured directory.
pub fn path_is_inside(root: &Path, candidate: &Path) -> bool {
    candidate.starts_with(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maildir::{Maildir, MaildirLimits};

    fn root() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        std::fs::create_dir(directory.path().join("mail")).unwrap();
        directory
    }

    fn user(domain: Option<&str>, name: &str) -> AuthenticatedUser {
        AuthenticatedUser {
            username: name.into(),
            domain: domain.map(str::to_owned),
        }
    }

    #[test]
    fn activation_creates_the_rmail_layout_and_exposes_it() {
        let directory = root();
        let mail_root = directory.path().join("mail");
        let mut mailbox = UserMailbox::new(&mail_root, MaildirMailboxLimits::default()).unwrap();
        assert!(!mailbox.is_active());
        assert!(mailbox.entries().unwrap().is_empty());

        mailbox
            .activate(&user(Some("Example.TEST"), "alice"))
            .unwrap();
        assert!(mailbox.is_active());
        let maildir_path = mail_root.join("example.test").join("alice").join("Maildir");
        assert!(maildir_path.join("cur").is_dir());

        let maildir = Maildir::open(&maildir_path).unwrap();
        maildir
            .deliver(b"Subject: hi\r\n\r\nbody\r\n", MaildirLimits::default())
            .unwrap();
        let entries = mailbox.entries().unwrap();
        assert_eq!(entries[0].name, "INBOX");
        let snapshot = mailbox.snapshot("INBOX").unwrap().expect("INBOX");
        assert_eq!(snapshot.messages.len(), 1);
        let mut message = snapshot.messages[0].clone();
        mailbox.load_body("INBOX", &mut message).unwrap();
        assert!(message.raw.starts_with(b"Subject: hi"));
    }

    #[test]
    fn activation_rejects_unsafe_or_domainless_identities() {
        let directory = root();
        let mail_root = directory.path().join("mail");
        let mut mailbox = UserMailbox::new(&mail_root, MaildirMailboxLimits::default()).unwrap();
        for identity in [
            user(Some("example.test"), "../escape"),
            user(Some("example.test"), "a/b"),
            user(Some("example.test"), ".hidden"),
            user(Some("example.test"), ".."),
            user(Some("example.test"), ""),
            user(Some("../example.test"), "alice"),
            user(Some("example test"), "alice"),
            user(None, "alice"),
        ] {
            assert!(mailbox.activate(&identity).is_err(), "{identity:?}");
            assert!(!mailbox.is_active());
        }
        assert!(path_is_inside(
            &mail_root,
            &mail_root.join("example.test").join("alice")
        ));
        assert!(!path_is_inside(&mail_root, Path::new("/tmp/elsewhere")));
    }

    #[test]
    fn a_disabled_backend_never_activates() {
        let mut mailbox = UserMailbox::disabled();
        assert_eq!(
            mailbox.activate(&user(Some("example.test"), "alice")),
            Err(MailboxError::Unavailable)
        );
        assert!(mailbox.snapshot("INBOX").unwrap().is_none());
        assert!(mailbox.expunge("INBOX", &[]).unwrap().is_empty());
    }

    #[test]
    fn missing_mail_root_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        assert_eq!(
            UserMailbox::new(
                directory.path().join("missing"),
                MaildirMailboxLimits::default()
            )
            .unwrap_err(),
            MailboxError::Unavailable
        );
        assert_eq!(
            MaildirMailboxLimits {
                max_mailboxes: 0,
                ..MaildirMailboxLimits::default()
            }
            .validate(),
            Err(MailboxError::Limit)
        );
    }

    #[test]
    fn home_overrides_apply_only_inside_allowed_roots() {
        let directory = root();
        let mail_root = directory.path().join("mail");
        let legacy = directory.path().join("legacy");
        std::fs::create_dir_all(legacy.join("alice")).unwrap();

        let mut overrides = crate::mail_home::HomeOverrides::default();
        overrides
            .insert("alice@example.test", &legacy.join("alice"))
            .unwrap();
        let mut mailbox = UserMailbox::new(&mail_root, MaildirMailboxLimits::default())
            .unwrap()
            .with_home_overrides(overrides)
            .with_allowed_home_roots(vec![legacy.clone()]);
        mailbox
            .activate(&user(Some("example.test"), "alice"))
            .unwrap();
        let maildir = legacy.join("alice").join("Maildir");
        assert!(maildir.join("cur").is_dir());
        assert!(mailbox.snapshot("INBOX").unwrap().is_some());
        assert!(!mail_root.join("example.test").join("alice").exists());

        let outside = directory.path().join("outside");
        std::fs::create_dir_all(outside.join("bob")).unwrap();
        let mut outside_overrides = crate::mail_home::HomeOverrides::default();
        outside_overrides
            .insert("bob@example.test", &outside.join("bob"))
            .unwrap();
        let mut rejected = UserMailbox::new(&mail_root, MaildirMailboxLimits::default())
            .unwrap()
            .with_home_overrides(outside_overrides)
            .with_allowed_home_roots(vec![legacy]);
        assert_eq!(
            rejected.activate(&user(Some("example.test"), "bob")),
            Err(MailboxError::Unavailable)
        );
        assert!(!rejected.is_active());
    }

    #[test]
    fn append_and_copy_respect_the_operator_quota() {
        let message = [b'x'; 400];
        for config in [
            crate::quota_report::QuotaConfig {
                users: vec![("alice@example.test".into(), 700)],
                ..Default::default()
            },
            crate::quota_report::QuotaConfig {
                domains: vec![("example.test".into(), 700)],
                ..Default::default()
            },
        ] {
            let directory = root();
            let mail_root = directory.path().join("mail");
            crate::maildir_sink::install_store_quota(&mail_root, std::sync::Arc::new(config));
            let mut mailbox =
                UserMailbox::new(&mail_root, MaildirMailboxLimits::default()).unwrap();
            mailbox
                .activate(&user(Some("example.test"), "alice"))
                .unwrap();
            let uid = mailbox.append("INBOX", &message, &[]).unwrap();
            assert_eq!(
                mailbox.append("INBOX", &message, &[]),
                Err(MailboxError::OverQuota)
            );
            assert_eq!(
                mailbox.copy("INBOX", &[uid], "INBOX", false),
                Err(MailboxError::OverQuota)
            );
            // Deleting via COPY into Trash still works.
            mailbox.create_mailbox("Trash").unwrap();
            assert_eq!(
                mailbox.copy("INBOX", &[uid], "Trash", false).unwrap(),
                vec![uid]
            );
            // A move adds nothing to the usage.
            mailbox.create_mailbox("Archive").unwrap();
            assert_eq!(
                mailbox.copy("INBOX", &[uid], "Archive", true).unwrap(),
                vec![uid]
            );
        }
    }
}
