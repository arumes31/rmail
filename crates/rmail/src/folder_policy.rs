//! Per-folder archive and retention policies. The webmail stores them with
//! the user's preferences (`folder_policies` in `rmail.server_settings`);
//! [`run`] applies them every hour by each message's arrival date.
//!
//! A folder's archive or retention setting is unset (nothing happens), a
//! number of days, `inherit` (the parent folder's effective setting; parents
//! are `Parent.Child` Maildir paths) or, for retention, `never` (keep mail,
//! and stop the inheritance).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::imap::{AuthenticatedUser, FlagUpdate, Mailbox, MailboxError, StoreMode};
use crate::maildir_mailbox::{MaildirMailbox, MaildirMailboxLimits};

/// Longest custom period: 100 years.
pub const MAX_DAYS: u32 = 36_500;
/// Folders with a policy per user.
pub const MAX_POLICIES: usize = 200;
/// Messages moved or deleted per mailbox and run; the rest go next hour.
const MAX_ACTIONS: usize = 10_000;
const INTERVAL: Duration = Duration::from_secs(3600);

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct FolderPolicy {
    /// "" (none), "inherit" or "days".
    #[serde(default)]
    pub archive: String,
    #[serde(default)]
    pub archive_days: u32,
    /// "" (none), "inherit", "never" or "days".
    #[serde(default)]
    pub retention: String,
    #[serde(default)]
    pub retention_days: u32,
    /// The folder's UIDVALIDITY when the policy was set (by the server): a
    /// later folder of the same name (recreated, or renamed over IMAP) has
    /// another one, and the policy does not apply to it.
    #[serde(default)]
    pub uid_validity: u32,
}

impl FolderPolicy {
    pub fn is_empty(&self) -> bool {
        self.archive.is_empty() && self.retention.is_empty()
    }

    /// Known modes only, and 1..=[`MAX_DAYS`] where days count.
    pub fn is_valid(&self) -> bool {
        let days = |mode: &str, days: u32| mode != "days" || (1..=MAX_DAYS).contains(&days);
        matches!(self.archive.as_str(), "" | "inherit" | "days")
            && matches!(self.retention.as_str(), "" | "inherit" | "never" | "days")
            && days(&self.archive, self.archive_days)
            && days(&self.retention, self.retention_days)
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Archive,
    Retention,
}

/// The days after which `kind` applies to `folder`, or `None`. A policy
/// counts only while its folder has the UIDVALIDITY in `validity`.
fn effective(
    policies: &BTreeMap<String, FolderPolicy>,
    validity: &BTreeMap<String, u32>,
    folder: &str,
    kind: Kind,
) -> Option<u32> {
    let mut folder = folder;
    loop {
        let policy = policies
            .get(folder)
            .filter(|p| validity.get(folder) == Some(&p.uid_validity))?;
        let (mode, days) = match kind {
            Kind::Archive => (policy.archive.as_str(), policy.archive_days),
            Kind::Retention => (policy.retention.as_str(), policy.retention_days),
        };
        match mode {
            "days" => return Some(days),
            "inherit" => folder = folder.rsplit_once('.')?.0,
            _ => return None,
        }
    }
}

/// The folder name with INBOX (which matches in any case) spelled `INBOX`.
pub fn canonical(name: &str) -> String {
    match name.split_once('.') {
        _ if name.eq_ignore_ascii_case("INBOX") => "INBOX".to_owned(),
        Some((top, rest)) if top.eq_ignore_ascii_case("INBOX") => format!("INBOX.{rest}"),
        _ => name.to_owned(),
    }
}

/// `name` is `folder` or one of its subfolders (INBOX matches in any case).
pub fn within(name: &str, folder: &str) -> bool {
    let (name, folder) = (canonical(name), canonical(folder));
    name == folder || name.starts_with(&format!("{folder}."))
}

/// Trash or Junk itself: the only folders mail is deleted from for good.
fn last_stop(name: &str) -> bool {
    name.eq_ignore_ascii_case("Trash") || name.eq_ignore_ascii_case("Junk")
}

fn top_is(name: &str, wanted: &str) -> bool {
    name.split('.')
        .next()
        .is_some_and(|top| top.eq_ignore_ascii_case(wanted))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub archived: usize,
    pub trashed: usize,
    pub expunged: usize,
    /// Folders skipped after an error (the others still ran).
    pub failed: usize,
}

/// When the message file last changed place: a Maildir move is a rename,
/// which sets the ctime on Linux (elsewhere the mtime is the best guess).
fn entered(message: &crate::imap::Message) -> Option<SystemTime> {
    let meta = std::fs::metadata(message.source.as_ref()?).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        u64::try_from(meta.ctime())
            .ok()
            .map(|secs| std::time::UNIX_EPOCH + Duration::from_secs(secs))
    }
    #[cfg(not(unix))]
    {
        meta.modified().ok()
    }
}

/// UIDs in `folder` that arrived more than `days` before `now`, at most
/// `budget`. With `since_entry` (Trash, Junk) a message counts from when it
/// entered the folder, if later: deleted old mail keeps its grace period.
/// A date that cannot be read never counts as old.
fn older_than(
    mailbox: &impl Mailbox,
    folder: &str,
    days: u32,
    since_entry: bool,
    now: SystemTime,
    budget: usize,
) -> Result<Vec<u32>, MailboxError> {
    let Some(cutoff) = now.checked_sub(Duration::from_secs(u64::from(days) * 86_400)) else {
        return Ok(Vec::new());
    };
    let Some(snapshot) = mailbox.snapshot(folder)? else {
        return Ok(Vec::new());
    };
    Ok(snapshot
        .messages
        .iter()
        .filter(|m| {
            let arrived = crate::imap::parse_internal_date(&m.internal_date);
            let at = if since_entry {
                arrived.zip(entered(m)).map(|(a, e)| a.max(e))
            } else {
                arrived
            };
            at.is_some_and(|at| at < cutoff)
        })
        .map(|m| m.uid)
        .take(budget)
        .collect())
}

/// Apply `policies` to every folder of `mailbox`: retention first (expired
/// mail must not escape into Archive), then archive. A folder that fails is
/// counted and skipped; `stopping` ends the run between folders.
pub fn apply(
    mailbox: &mut impl Mailbox,
    policies: &BTreeMap<String, FolderPolicy>,
    now: SystemTime,
    stopping: &dyn Fn() -> bool,
) -> Result<Summary, MailboxError> {
    let mut summary = Summary::default();
    let mut budget = MAX_ACTIONS;
    let mut validity = BTreeMap::new();
    for name in policies.keys() {
        if let Ok(Some(v)) = mailbox.uid_validity(name) {
            validity.insert(name.clone(), v);
        }
    }
    let mut folders: Vec<String> = mailbox.entries()?.into_iter().map(|e| e.name).collect();
    // Trash and Junk first: nothing this run moves into Trash is expunged by it.
    folders.sort_by_key(|f| !last_stop(f));
    for folder in folders {
        if budget == 0 || stopping() {
            break;
        }
        let done = apply_folder(
            mailbox,
            policies,
            &validity,
            &folder,
            now,
            &mut budget,
            &mut summary,
        );
        if done.is_err() {
            summary.failed += 1;
        }
    }
    Ok(summary)
}

fn apply_folder(
    mailbox: &mut impl Mailbox,
    policies: &BTreeMap<String, FolderPolicy>,
    validity: &BTreeMap<String, u32>,
    folder: &str,
    now: SystemTime,
    budget: &mut usize,
    summary: &mut Summary,
) -> Result<(), MailboxError> {
    // The bindings read at the start of the run still hold: a folder (or a
    // parent it inherits from) renamed over or recreated meanwhile is skipped.
    let mut path = folder;
    loop {
        if let Some(&bound) = validity.get(path)
            && mailbox.uid_validity(path)? != Some(bound)
        {
            return Ok(());
        }
        match path.rsplit_once('.') {
            Some((parent, _)) => path = parent,
            None => break,
        }
    }
    if let Some(days) = effective(policies, validity, folder, Kind::Retention) {
        let uids = older_than(mailbox, folder, days, last_stop(folder), now, *budget)?;
        if !uids.is_empty() {
            *budget -= uids.len();
            if last_stop(folder) {
                // Expunge whatever got marked, also when a later mark fails.
                let mut marked = Vec::with_capacity(uids.len());
                let mut failure = None;
                for uid in &uids {
                    let flagged = mailbox.store_flags(
                        folder,
                        *uid,
                        &FlagUpdate {
                            mode: StoreMode::Add,
                            flags: vec!["\\Deleted".into()],
                        },
                    );
                    match flagged {
                        Ok(_) => marked.push(*uid),
                        Err(error) => {
                            failure = Some(error);
                            break;
                        }
                    }
                }
                summary.expunged += mailbox.expunge(folder, &marked)?.len();
                if let Some(error) = failure {
                    return Err(error);
                }
            } else {
                // Elsewhere (Trash and Junk subfolders too) mail only moves
                // to Trash, created when missing.
                if mailbox.uid_validity("Trash")?.is_none() {
                    mailbox.create_mailbox("Trash")?;
                }
                summary.trashed += mailbox.copy(folder, &uids, "Trash", true)?.len();
            }
        }
    }
    // Archiving deleted or junk mail makes no sense; Archive is the target.
    if ["Archive", "Trash", "Junk"]
        .iter()
        .any(|skip| top_is(folder, skip))
    {
        return Ok(());
    }
    if let Some(days) = effective(policies, validity, folder, Kind::Archive) {
        let uids = older_than(mailbox, folder, days, false, now, *budget)?;
        if !uids.is_empty() {
            *budget -= uids.len();
            if mailbox.uid_validity("Archive")?.is_none() {
                mailbox.create_mailbox("Archive")?;
            }
            summary.archived += mailbox.copy(folder, &uids, "Archive", true)?.len();
        }
    }
    Ok(())
}

fn apply_for(
    mail_root: &std::path::Path,
    address: &str,
    policies: &BTreeMap<String, FolderPolicy>,
    stopping: &dyn Fn() -> bool,
) -> Result<Summary, MailboxError> {
    let (username, domain) = address.split_once('@').ok_or(MailboxError::NotFound)?;
    let user = AuthenticatedUser {
        username: username.to_owned(),
        domain: Some(domain.to_owned()),
    };
    // Opens an existing Maildir only: a removed mailbox is never brought back.
    let path = crate::user_mailbox::user_maildir_path(mail_root, &user)?;
    if !path.is_dir() {
        return Err(MailboxError::NotFound);
    }
    let mut mailbox = MaildirMailbox::open(path, MaildirMailboxLimits::default())?;
    apply(&mut mailbox, policies, SystemTime::now(), stopping)
}

/// The account's policies as stored now (`None`: none, or unreadable).
async fn current_policies(
    pool: &sqlx::PgPool,
    key: &str,
) -> Option<BTreeMap<String, FolderPolicy>> {
    let value: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT value->'folder_policies' FROM rmail.server_settings WHERE key = $1",
    )
    .bind(key)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    serde_json::from_value(value?).ok()
}

/// Apply every user's folder policies once an hour until `stop` fires.
pub async fn run(
    pool: sqlx::PgPool,
    mail_root: PathBuf,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    loop {
        let keys: Result<Vec<String>, _> = sqlx::query_scalar(
            "SELECT key FROM rmail.server_settings \
             WHERE key LIKE 'user-prefs:%' \
               AND jsonb_typeof(value->'folder_policies') = 'object' \
               AND value->'folder_policies' <> '{}'::jsonb",
        )
        .fetch_all(&pool)
        .await;
        match keys {
            Ok(keys) => {
                for key in keys {
                    if *stop.borrow() {
                        return Ok(());
                    }
                    let Some(address) = key.strip_prefix("user-prefs:").map(str::to_owned) else {
                        continue;
                    };
                    // Read when its turn comes: a policy changed meanwhile wins.
                    let Some(policies) = current_policies(&pool, &key).await else {
                        continue;
                    };
                    let root = mail_root.clone();
                    let who = address.clone();
                    let watch = stop.clone();
                    let done = tokio::task::spawn_blocking(move || {
                        apply_for(&root, &who, &policies, &|| *watch.borrow())
                    })
                    .await;
                    match done {
                        Ok(Ok(s)) if s != Summary::default() => eprintln!(
                            "rmail: folder policies for {address}: archived={} trashed={} deleted={} failed folders={}",
                            s.archived, s.trashed, s.expunged, s.failed
                        ),
                        Ok(Ok(_)) | Ok(Err(MailboxError::NotFound)) => {}
                        _ => eprintln!("rmail: folder policies for {address} failed"),
                    }
                }
            }
            Err(_) => eprintln!("rmail: folder policies: cannot read the preferences"),
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(INTERVAL) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user_mailbox::UserMailbox;

    fn policy(
        archive: &str,
        archive_days: u32,
        retention: &str,
        retention_days: u32,
    ) -> FolderPolicy {
        FolderPolicy {
            archive: archive.into(),
            archive_days,
            retention: retention.into(),
            retention_days,
            uid_validity: 7,
        }
    }

    #[test]
    fn resolution_follows_the_inherit_chain() {
        let policies = BTreeMap::from([
            ("Work".to_owned(), policy("days", 365, "days", 1825)),
            ("Work.A".to_owned(), policy("inherit", 0, "inherit", 0)),
            ("Work.A.B".to_owned(), policy("inherit", 0, "never", 0)),
            ("Work.A.B.C".to_owned(), policy("", 0, "inherit", 0)),
            ("Top".to_owned(), policy("inherit", 0, "inherit", 0)),
        ]);
        let mut validity: BTreeMap<String, u32> =
            policies.keys().map(|name| (name.clone(), 7)).collect();
        let get = |validity: &BTreeMap<String, u32>, f: &str| {
            (
                effective(&policies, validity, f, Kind::Archive),
                effective(&policies, validity, f, Kind::Retention),
            )
        };
        assert_eq!(get(&validity, "Work"), (Some(365), Some(1825)));
        assert_eq!(get(&validity, "Work.A"), (Some(365), Some(1825)));
        // "never" stops the inheritance; archive still inherits.
        assert_eq!(get(&validity, "Work.A.B"), (Some(365), None));
        assert_eq!(get(&validity, "Work.A.B.C"), (None, None));
        // Unset: nothing, whatever the parent has.
        assert_eq!(get(&validity, "Work.Other"), (None, None));
        // Inherit at the top: there is no parent.
        assert_eq!(get(&validity, "Top"), (None, None));
        // Work recreated (or renamed away over IMAP): its policy is gone,
        // also for the subfolders that inherit it.
        validity.insert("Work".into(), 8);
        assert_eq!(get(&validity, "Work"), (None, None));
        assert_eq!(get(&validity, "Work.A"), (None, None));
    }

    #[test]
    fn only_known_values_are_valid() {
        assert!(policy("", 0, "", 0).is_valid());
        assert!(policy("days", 1, "never", 0).is_valid());
        assert!(policy("inherit", 0, "days", MAX_DAYS).is_valid());
        assert!(!policy("never", 0, "", 0).is_valid());
        assert!(!policy("days", 0, "", 0).is_valid());
        assert!(!policy("", 0, "days", MAX_DAYS + 1).is_valid());
        assert!(!policy("", 0, "forever", 0).is_valid());
    }

    #[test]
    fn subfolders_are_within_their_parent() {
        assert!(within("Work", "Work"));
        assert!(within("Work.A", "Work"));
        assert!(!within("Workshop", "Work"));
        assert!(within("inbox.IT", "INBOX"));
        assert!(!within("Inbox.it", "INBOX.IT"));
    }

    #[test]
    fn the_job_archives_and_deletes_only_old_mail() {
        use crate::maildir::{Maildir, MaildirLimits};
        let dir = tempfile::tempdir().unwrap();
        let mail = dir.path().join("mail");
        let root = mail.join("example.test").join("u").join("Maildir");
        let inbox = Maildir::create(&root).unwrap();
        let message = b"Subject: m\r\n\r\nm\r\n";
        inbox.deliver(message, MaildirLimits::default()).unwrap();
        for (name, count) in [
            (".Work", 2),
            (".Old", 1),
            (".Junk", 1),
            (".Trash", 1),
            (".Trash.Sub", 1),
        ] {
            let maildir = Maildir::create(root.join(name)).unwrap();
            for _ in 0..count {
                maildir.deliver(message, MaildirLimits::default()).unwrap();
            }
        }
        let mut mailbox = UserMailbox::new(&mail, MaildirMailboxLimits::default()).unwrap();
        mailbox
            .activate(&AuthenticatedUser {
                username: "u".into(),
                domain: Some("example.test".into()),
            })
            .unwrap();
        // File ctimes cannot be set: run "three years from now", where all
        // mail is old by arrival and by entry, except what is dated then.
        let real_now = SystemTime::now();
        let later = real_now + Duration::from_secs(3 * 365 * 86_400);
        let work = mailbox.snapshot("Work").unwrap().unwrap().messages[0].uid;
        mailbox.set_internal_date("Work", work, later).unwrap();
        let policies = BTreeMap::from([
            ("Work".to_owned(), policy("days", 365, "", 0)),
            ("Old".to_owned(), policy("", 0, "days", 30)),
            ("Junk".to_owned(), policy("", 0, "days", 30)),
            ("Trash".to_owned(), policy("", 0, "days", 30)),
            ("Trash.Sub".to_owned(), policy("", 0, "days", 30)),
        ]);
        let policies: BTreeMap<String, FolderPolicy> = policies
            .into_iter()
            .map(|(name, mut policy)| {
                policy.uid_validity = mailbox.uid_validity(&name).unwrap().unwrap();
                (name, policy)
            })
            .collect();
        let summary = apply(&mut mailbox, &policies, later, &|| false).unwrap();
        assert_eq!(
            summary,
            Summary {
                archived: 1,
                trashed: 2,
                expunged: 2,
                failed: 0
            }
        );
        let count = |mailbox: &UserMailbox, folder: &str| {
            mailbox.snapshot(folder).unwrap().map(|s| s.messages.len())
        };
        // The new Work message stays; the old one is in the created Archive.
        assert_eq!(count(&mailbox, "Work"), Some(1));
        assert_eq!(count(&mailbox, "Archive"), Some(1));
        assert_eq!(count(&mailbox, "Old"), Some(0));
        assert_eq!(count(&mailbox, "Junk"), Some(0));
        // Trash lost its own old message; the ones moved in by this run stay.
        // A Trash subfolder is not Trash: its mail moved there, not expunged.
        assert_eq!(count(&mailbox, "Trash.Sub"), Some(0));
        assert_eq!(count(&mailbox, "Trash"), Some(2));
        // No policy: untouched.
        assert_eq!(count(&mailbox, "INBOX"), Some(1));

        // Old by arrival but just moved into Trash: the grace period counts
        // from the move, so the next run keeps it too.
        let moved = mailbox.snapshot("Trash").unwrap().unwrap().messages[0].uid;
        let two_years_ago = real_now - Duration::from_secs(2 * 365 * 86_400);
        mailbox
            .set_internal_date("Trash", moved, two_years_ago)
            .unwrap();
        let summary = apply(&mut mailbox, &policies, real_now, &|| false).unwrap();
        assert_eq!(summary, Summary::default());
        assert_eq!(count(&mailbox, "Trash"), Some(2));
    }
}
