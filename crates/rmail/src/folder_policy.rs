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
use crate::maildir_mailbox::MaildirMailboxLimits;
use crate::user_mailbox::UserMailbox;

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

/// The days after which `kind` applies to `folder`, or `None`.
fn effective(policies: &BTreeMap<String, FolderPolicy>, folder: &str, kind: Kind) -> Option<u32> {
    let mut folder = folder;
    loop {
        let policy = policies.get(folder)?;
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

/// `name` is `folder` or one of its subfolders (INBOX matches in any case).
pub fn within(name: &str, folder: &str) -> bool {
    let norm = |n: &str| match n.split_once('.') {
        _ if n.eq_ignore_ascii_case("INBOX") => "INBOX".to_owned(),
        Some((top, rest)) if top.eq_ignore_ascii_case("INBOX") => format!("INBOX.{rest}"),
        _ => n.to_owned(),
    };
    let (name, folder) = (norm(name), norm(folder));
    name == folder || name.starts_with(&format!("{folder}."))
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
}

/// UIDs in `folder` that arrived more than `days` before `now`, at most `budget`.
/// A date that does not parse never counts as old.
fn older_than(
    mailbox: &UserMailbox,
    folder: &str,
    days: u32,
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
            crate::imap::parse_internal_date(&m.internal_date).is_some_and(|at| at < cutoff)
        })
        .map(|m| m.uid)
        .take(budget)
        .collect())
}

/// Apply `policies` to every folder of `mailbox`: retention first (expired
/// mail must not escape into Archive), then archive.
pub fn apply(
    mailbox: &mut UserMailbox,
    policies: &BTreeMap<String, FolderPolicy>,
    now: SystemTime,
) -> Result<Summary, MailboxError> {
    let mut summary = Summary::default();
    let mut budget = MAX_ACTIONS;
    let trash_exists = mailbox.uid_validity("Trash")?.is_some();
    for entry in mailbox.entries()? {
        let folder = entry.name;
        if let Some(days) = effective(policies, &folder, Kind::Retention) {
            let uids = older_than(mailbox, &folder, days, now, budget)?;
            if !uids.is_empty() {
                budget -= uids.len();
                if top_is(&folder, "Trash") || top_is(&folder, "Junk") || !trash_exists {
                    for uid in &uids {
                        mailbox.store_flags(
                            &folder,
                            *uid,
                            &FlagUpdate {
                                mode: StoreMode::Add,
                                flags: vec!["\\Deleted".into()],
                            },
                        )?;
                    }
                    summary.expunged += mailbox.expunge(&folder, &uids)?.len();
                } else {
                    summary.trashed += mailbox.copy(&folder, &uids, "Trash", true)?.len();
                }
            }
        }
        // Archiving deleted or junk mail makes no sense; Archive is the target.
        if ["Archive", "Trash", "Junk"]
            .iter()
            .any(|skip| top_is(&folder, skip))
        {
            continue;
        }
        if let Some(days) = effective(policies, &folder, Kind::Archive) {
            let uids = older_than(mailbox, &folder, days, now, budget)?;
            if !uids.is_empty() {
                budget -= uids.len();
                if mailbox.uid_validity("Archive")?.is_none() {
                    mailbox.create_mailbox("Archive")?;
                }
                summary.archived += mailbox.copy(&folder, &uids, "Archive", true)?.len();
            }
        }
        if budget == 0 {
            break;
        }
    }
    Ok(summary)
}

fn apply_for(
    mail_root: &std::path::Path,
    address: &str,
    policies: &BTreeMap<String, FolderPolicy>,
) -> Result<Summary, MailboxError> {
    let (username, domain) = address.split_once('@').ok_or(MailboxError::NotFound)?;
    let user = AuthenticatedUser {
        username: username.to_owned(),
        domain: Some(domain.to_owned()),
    };
    // activate() creates a missing Maildir: never bring back a removed mailbox.
    if !crate::user_mailbox::user_maildir_path(mail_root, &user)?.is_dir() {
        return Err(MailboxError::NotFound);
    }
    let mut mailbox = UserMailbox::new(mail_root, MaildirMailboxLimits::default())?;
    mailbox.activate(&user)?;
    apply(&mut mailbox, policies, SystemTime::now())
}

/// Apply every user's folder policies once an hour until `stop` fires.
pub async fn run(
    pool: sqlx::PgPool,
    mail_root: PathBuf,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    loop {
        let rows: Result<Vec<(String, serde_json::Value)>, _> = sqlx::query_as(
            "SELECT key, value->'folder_policies' FROM rmail.server_settings \
             WHERE key LIKE 'user-prefs:%' \
               AND jsonb_typeof(value->'folder_policies') = 'object' \
               AND value->'folder_policies' <> '{}'::jsonb",
        )
        .fetch_all(&pool)
        .await;
        match rows {
            Ok(rows) => {
                for (key, value) in rows {
                    let Some(address) = key.strip_prefix("user-prefs:").map(str::to_owned) else {
                        continue;
                    };
                    let Ok(policies) =
                        serde_json::from_value::<BTreeMap<String, FolderPolicy>>(value)
                    else {
                        continue;
                    };
                    let root = mail_root.clone();
                    let who = address.clone();
                    let done =
                        tokio::task::spawn_blocking(move || apply_for(&root, &who, &policies))
                            .await;
                    match done {
                        Ok(Ok(s)) if s != Summary::default() => eprintln!(
                            "rmail: folder policies for {address}: archived={} trashed={} deleted={}",
                            s.archived, s.trashed, s.expunged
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
        let get = |f: &str| {
            (
                effective(&policies, f, Kind::Archive),
                effective(&policies, f, Kind::Retention),
            )
        };
        assert_eq!(get("Work"), (Some(365), Some(1825)));
        assert_eq!(get("Work.A"), (Some(365), Some(1825)));
        // "never" stops the inheritance; archive still inherits.
        assert_eq!(get("Work.A.B"), (Some(365), None));
        assert_eq!(get("Work.A.B.C"), (None, None));
        // Unset: nothing, whatever the parent has.
        assert_eq!(get("Work.Other"), (None, None));
        // Inherit at the top: there is no parent.
        assert_eq!(get("Top"), (None, None));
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
        let message = b"Subject: m

m
";
        inbox.deliver(message, MaildirLimits::default()).unwrap();
        for (name, count) in [(".Work", 2), (".Old", 1), (".Junk", 1), (".Trash", 1)] {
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
        let now = SystemTime::now();
        let two_years = now - Duration::from_secs(2 * 365 * 86_400);
        let backdate = |mailbox: &mut UserMailbox, folder: &str| {
            let uid = mailbox.snapshot(folder).unwrap().unwrap().messages[0].uid;
            mailbox.set_internal_date(folder, uid, two_years).unwrap();
        };
        for folder in ["INBOX", "Work", "Old", "Junk", "Trash"] {
            backdate(&mut mailbox, folder);
        }
        let policies = BTreeMap::from([
            ("Work".to_owned(), policy("days", 365, "", 0)),
            ("Old".to_owned(), policy("", 0, "days", 30)),
            ("Junk".to_owned(), policy("", 0, "days", 30)),
        ]);
        let summary = apply(&mut mailbox, &policies, now).unwrap();
        assert_eq!(
            summary,
            Summary {
                archived: 1,
                trashed: 1,
                expunged: 1
            }
        );
        let count = |folder: &str| mailbox.snapshot(folder).unwrap().map(|s| s.messages.len());
        // The new Work message stays; the old one is in the created Archive.
        assert_eq!(count("Work"), Some(1));
        assert_eq!(count("Archive"), Some(1));
        assert_eq!(count("Old"), Some(0));
        assert_eq!(count("Junk"), Some(0));
        // Trash has no policy: its own message plus the one from Old.
        assert_eq!(count("Trash"), Some(2));
        // No policy: untouched.
        assert_eq!(count("INBOX"), Some(1));
    }
}
