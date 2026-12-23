//! Per-folder archive and retention policies. The webmail stores them with
//! the user's preferences (`folder_policies` in `rmail.server_settings`);
//! [`run`] applies them every hour by each message's arrival date.
//!
//! A folder's archive or retention setting is unset (nothing happens), a
//! number of days, `inherit` (the parent folder's effective setting; parents
//! are `Parent.Child` Maildir paths) or, for retention, `never` (keep mail,
//! and stop the inheritance).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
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
    /// The folder's ID marker ([`folder_id`]) when the policy was set: a
    /// UIDVALIDITY (seconds) can repeat, the ID cannot. Both must match.
    #[serde(default)]
    pub folder_id: String,
}

/// A folder's identity: UIDVALIDITY and ID marker.
type Binding = (u32, String);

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
/// counts only while its folder has the identity in `bound`.
fn effective(
    policies: &BTreeMap<String, FolderPolicy>,
    bound: &BTreeMap<String, Binding>,
    folder: &str,
    kind: Kind,
) -> Option<u32> {
    let mut folder = canonical(folder);
    loop {
        let policy = policies.get(&folder).filter(|p| {
            !p.folder_id.is_empty()
                && bound.get(&folder) == Some(&(p.uid_validity, p.folder_id.clone()))
        })?;
        let (mode, days) = match kind {
            Kind::Archive => (policy.archive.as_str(), policy.archive_days),
            Kind::Retention => (policy.retention.as_str(), policy.retention_days),
        };
        match mode {
            "days" => return Some(days),
            "inherit" => {
                let parent = canonical(folder.rsplit_once('.')?.0);
                folder = parent;
            }
            _ => return None,
        }
    }
}

/// The folder name with INBOX (which matches in any case) spelled `INBOX`.
/// Every other name, INBOX subfolders too, is case-sensitive like its
/// Maildir directory (`.inbox.x` and `.INBOX.x` are two folders).
pub fn canonical(name: &str) -> String {
    if name.eq_ignore_ascii_case("INBOX") {
        "INBOX".to_owned()
    } else {
        name.to_owned()
    }
}

/// `name` is `folder` or one of its subfolders, as a Maildir rename moves
/// them (`.{folder}.*` directories).
fn within(name: &str, folder: &str) -> bool {
    let (name, folder) = (canonical(name), canonical(folder));
    name == folder || name.starts_with(&format!("{folder}."))
}

/// After a webmail rename of `from` to `to` (`None`: a delete), move or drop
/// policies the way the Maildir change moved folders: a rename takes the
/// subfolders along, a delete removes only the folder itself. False when
/// nothing changed.
pub fn follow(policies: &mut BTreeMap<String, FolderPolicy>, from: &str, to: Option<&str>) -> bool {
    let from = canonical(from);
    let Some(to) = to else {
        return policies.remove(&from).is_some();
    };
    // The name the Maildir rename gives the folder.
    let to = canonical(to.trim());
    let moved: Vec<String> = policies
        .keys()
        .filter(|name| within(name, &from))
        .cloned()
        .collect();
    for name in &moved {
        if let Some(policy) = policies.remove(name) {
            policies.insert(format!("{to}{}", &name[from.len()..]), policy);
        }
    }
    !moved.is_empty()
}

const ID_FILE: &str = "rmail-folder-id";

/// The ID marker of `folder` in the Maildir at `root`, created when `create`
/// and missing. It is a file in the folder's own directory: a rename takes
/// it along, a recreated folder has none (and so no policy).
pub fn folder_id(root: &Path, folder: &str, create: bool) -> Option<String> {
    let dir = if folder.eq_ignore_ascii_case("INBOX") {
        root.to_path_buf()
    } else {
        root.join(crate::maildir_mailbox::folder_dir_name(folder)?)
    };
    if !dir.is_dir() {
        return None;
    }
    let path = dir.join(ID_FILE);
    let read = || {
        std::fs::read_to_string(&path)
            .ok()
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty())
    };
    if let Some(id) = read() {
        return Some(id);
    }
    if !create {
        return None;
    }
    let id = crate::util::random_hex(16)?;
    let temp = dir.join(format!(".{ID_FILE}.{id}.tmp"));
    // Stage, fsync, and hard-link atomically so concurrent startups never read an empty file.
    let staged = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .and_then(|mut file| {
            use std::io::Write;
            file.write_all(id.as_bytes())?;
            file.sync_all()
        });
    if staged.is_ok() {
        let _ = std::fs::hard_link(&temp, &path);
    }
    let _ = std::fs::remove_file(&temp);
    read()
}

/// `folder`'s identity now, `None` when it has no ID marker.
fn binding(
    mailbox: &impl Mailbox,
    root: &Path,
    folder: &str,
) -> Result<Option<Binding>, MailboxError> {
    Ok(mailbox
        .uid_validity(folder)?
        .zip(folder_id(root, folder, false)))
}

/// Expunge exactly `marked`, never other `\Deleted` mail the user flagged and keeps.
fn expunge_marked(
    mailbox: &mut impl Mailbox,
    folder: &str,
    marked: &[u32],
) -> Result<usize, MailboxError> {
    Ok(mailbox.expunge(folder, marked)?.len())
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
/// which sets the ctime on Linux. Without a ctime it is unknown (`None`).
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
        // The mtime survives a move: Trash would lose its grace period.
        let _ = meta;
        None
    }
}

/// UIDs in `folder` that arrived more than `days` before `now`, at most
/// `budget`. With `since_entry` (Trash, Junk) a message counts from when it
/// entered the folder, if later: deleted old mail keeps its grace period.
/// A date that cannot be read never counts as old. None when the folder no
/// longer has the UIDVALIDITY `validity` (replaced since it was checked).
fn older_than(
    mailbox: &impl Mailbox,
    folder: &str,
    validity: u32,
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
    if snapshot.uid_validity != validity {
        return Ok(Vec::new());
    }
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

/// Apply `policies` to every folder of `mailbox` (the Maildir at `root`):
/// retention first (expired mail must not escape into Archive), then
/// archive. A folder that fails is counted and skipped; `stopping` ends the
/// run between folders.
pub fn apply(
    mailbox: &mut impl Mailbox,
    root: &Path,
    policies: &BTreeMap<String, FolderPolicy>,
    now: SystemTime,
    stopping: &dyn Fn() -> bool,
) -> Result<Summary, MailboxError> {
    let mut summary = Summary::default();
    let mut budget = MAX_ACTIONS;
    let mut bound = BTreeMap::new();
    for name in policies.keys() {
        if let Ok(Some(identity)) = binding(mailbox, root, name) {
            bound.insert(name.clone(), identity);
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
            root,
            policies,
            &bound,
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

#[allow(clippy::too_many_arguments)]
fn apply_folder(
    mailbox: &mut impl Mailbox,
    root: &Path,
    policies: &BTreeMap<String, FolderPolicy>,
    bound: &BTreeMap<String, Binding>,
    folder: &str,
    now: SystemTime,
    budget: &mut usize,
    summary: &mut Summary,
) -> Result<(), MailboxError> {
    // The identities read at the start of the run still hold: a folder (or
    // a parent it inherits from) renamed over or recreated meanwhile is skipped.
    let mut path = canonical(folder);
    loop {
        if let Some(identity) = bound.get(&path)
            && binding(mailbox, root, &path)?.as_ref() != Some(identity)
        {
            return Ok(());
        }
        let parent = path.rsplit_once('.').map(|(parent, _)| canonical(parent));
        match parent {
            Some(parent) => path = parent,
            None => break,
        }
    }
    // The UIDs acted on below are this folder's as of now.
    let Some(validity) = mailbox.uid_validity(folder)? else {
        return Ok(());
    };
    if let Some(days) = effective(policies, bound, folder, Kind::Retention) {
        let since_entry = last_stop(folder);
        let uids = older_than(mailbox, folder, validity, days, since_entry, now, *budget)?;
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
                summary.expunged += expunge_marked(mailbox, folder, &marked)?;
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
    if let Some(days) = effective(policies, bound, folder, Kind::Archive) {
        let uids = older_than(mailbox, folder, validity, days, false, now, *budget)?;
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
    let mut mailbox = MaildirMailbox::open(path.clone(), MaildirMailboxLimits::default())?;
    apply(&mut mailbox, &path, policies, SystemTime::now(), stopping)
}

/// Stored policies, without any a hand-edited (or older) row made invalid.
fn usable(value: serde_json::Value) -> Option<BTreeMap<String, FolderPolicy>> {
    let mut policies: BTreeMap<String, FolderPolicy> = serde_json::from_value(value).ok()?;
    policies.retain(|_, policy| policy.is_valid());
    Some(policies)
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
    usable(value?)
}

/// Apply every user's folder policies once an hour until `stop` fires.
pub async fn run(
    pool: sqlx::PgPool,
    mail_root: PathBuf,
    mut lock: Option<crate::instance_lock::InstanceLock>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    loop {
        let held = crate::instance_lock::try_acquire(&mut lock).await;
        if !held {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep(INTERVAL) => {}
            }
            continue;
        }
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
    use crate::maildir::{Maildir, MaildirLimits};
    use crate::user_mailbox::UserMailbox;

    const MESSAGE: &[u8] = b"Subject: m\r\n\r\nm\r\n";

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
            folder_id: "id".into(),
        }
    }

    /// A Maildir with one INBOX message and `folders` (name, messages),
    /// opened as the webmail opens it, and its root.
    fn mailbox_with(dir: &Path, folders: &[(&str, usize)]) -> (UserMailbox, PathBuf) {
        let mail = dir.join("mail");
        let root = mail.join("example.test").join("u").join("Maildir");
        Maildir::create(&root)
            .unwrap()
            .deliver(MESSAGE, MaildirLimits::default())
            .unwrap();
        for (name, count) in folders {
            let maildir = Maildir::create(root.join(format!(".{name}"))).unwrap();
            for _ in 0..*count {
                maildir.deliver(MESSAGE, MaildirLimits::default()).unwrap();
            }
        }
        let mut mailbox = UserMailbox::new(&mail, MaildirMailboxLimits::default()).unwrap();
        mailbox
            .activate(&AuthenticatedUser {
                username: "u".into(),
                domain: Some("example.test".into()),
            })
            .unwrap();
        (mailbox, root)
    }

    /// `policies` bound to their folders as the webmail binds them.
    fn bind(
        mailbox: &UserMailbox,
        root: &Path,
        policies: Vec<(&str, FolderPolicy)>,
    ) -> BTreeMap<String, FolderPolicy> {
        policies
            .into_iter()
            .map(|(name, mut policy)| {
                policy.uid_validity = mailbox.uid_validity(name).unwrap().unwrap();
                policy.folder_id = folder_id(root, name, true).unwrap();
                (name.to_owned(), policy)
            })
            .collect()
    }

    fn count(mailbox: &UserMailbox, folder: &str) -> Option<usize> {
        mailbox.snapshot(folder).unwrap().map(|s| s.messages.len())
    }

    fn years(n: u64) -> Duration {
        Duration::from_secs(n * 365 * 86_400)
    }

    #[test]
    fn resolution_follows_the_inherit_chain() {
        let policies = BTreeMap::from([
            ("Work".to_owned(), policy("days", 365, "days", 1825)),
            ("Work.A".to_owned(), policy("inherit", 0, "inherit", 0)),
            ("Work.A.B".to_owned(), policy("inherit", 0, "never", 0)),
            ("Work.A.B.C".to_owned(), policy("", 0, "inherit", 0)),
            ("Top".to_owned(), policy("inherit", 0, "inherit", 0)),
            ("INBOX".to_owned(), policy("", 0, "days", 30)),
            ("inbox.IT".to_owned(), policy("", 0, "inherit", 0)),
        ]);
        let mut bound: BTreeMap<String, Binding> = policies
            .keys()
            .map(|name| (name.clone(), (7, "id".to_owned())))
            .collect();
        let get = |bound: &BTreeMap<String, Binding>, f: &str| {
            (
                effective(&policies, bound, f, Kind::Archive),
                effective(&policies, bound, f, Kind::Retention),
            )
        };
        assert_eq!(get(&bound, "Work"), (Some(365), Some(1825)));
        assert_eq!(get(&bound, "Work.A"), (Some(365), Some(1825)));
        // "never" stops the inheritance; archive still inherits.
        assert_eq!(get(&bound, "Work.A.B"), (Some(365), None));
        assert_eq!(get(&bound, "Work.A.B.C"), (None, None));
        // Unset: nothing, whatever the parent has.
        assert_eq!(get(&bound, "Work.Other"), (None, None));
        // Inherit at the top: there is no parent.
        assert_eq!(get(&bound, "Top"), (None, None));
        // INBOX in any case, also as the parent a subfolder inherits from.
        assert_eq!(get(&bound, "inbox"), (None, Some(30)));
        assert_eq!(get(&bound, "inbox.IT"), (None, Some(30)));
        // Work recreated (or renamed away over IMAP): its policy is gone,
        // also for the subfolders that inherit it.
        bound.insert("Work".into(), (8, "id".into()));
        assert_eq!(get(&bound, "Work"), (None, None));
        assert_eq!(get(&bound, "Work.A"), (None, None));
        // The same UIDVALIDITY (two folders made in one second) but
        // another folder: no policy either.
        bound.insert("Work".into(), (7, "other".into()));
        assert_eq!(get(&bound, "Work"), (None, None));
        // A policy stored without an ID never applies.
        let mut unbound = policies.clone();
        unbound.get_mut("Top").unwrap().folder_id.clear();
        unbound.get_mut("Top").unwrap().retention = "days".into();
        unbound.get_mut("Top").unwrap().retention_days = 1;
        assert_eq!(effective(&unbound, &bound, "Top", Kind::Retention), None);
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
    fn stored_invalid_policies_are_dropped() {
        let stored = serde_json::json!({
            "Zero": {"retention": "days", "retention_days": 0},
            "Odd": {"archive": "never"},
            "Kept": {"retention": "never"},
        });
        let policies = usable(stored).unwrap();
        assert_eq!(policies.keys().collect::<Vec<_>>(), ["Kept"]);
        assert_eq!(usable(serde_json::json!(["not", "a", "map"])), None);
    }

    #[test]
    fn subfolders_are_within_their_parent() {
        assert!(within("Work", "Work"));
        assert!(within("Work.A", "Work"));
        assert!(!within("Workshop", "Work"));
        assert!(within("INBOX.IT", "inbox"));
        // Below INBOX names are case-sensitive, like the Maildir directories.
        assert!(!within("inbox.IT", "INBOX.IT"));
    }

    #[test]
    fn policies_follow_renames_and_deletes_like_the_maildir() {
        let mut policies = BTreeMap::from([
            ("Work".to_owned(), policy("", 0, "never", 0)),
            ("Work.A".to_owned(), policy("", 0, "inherit", 0)),
            ("Workshop".to_owned(), policy("", 0, "never", 0)),
        ]);
        // A rename takes the subfolders along, under the trimmed name.
        assert!(follow(&mut policies, "Work", Some(" Job ")));
        assert_eq!(
            policies.keys().collect::<Vec<_>>(),
            ["Job", "Job.A", "Workshop"]
        );
        // A delete removes only the folder: its subfolders stay on disk.
        assert!(follow(&mut policies, "Job", None));
        assert_eq!(policies.keys().collect::<Vec<_>>(), ["Job.A", "Workshop"]);
        assert!(!follow(&mut policies, "Nothing", None));
    }

    #[test]
    fn an_empty_expunge_list_keeps_flagged_mail() {
        let dir = tempfile::tempdir().unwrap();
        let (mut mailbox, _) = mailbox_with(dir.path(), &[("Trash", 1)]);
        let uid = mailbox.snapshot("Trash").unwrap().unwrap().messages[0].uid;
        let deleted = FlagUpdate {
            mode: StoreMode::Add,
            flags: vec!["\\Deleted".into()],
        };
        mailbox.store_flags("Trash", uid, &deleted).unwrap();
        // Nothing marked (the first mark failed): the user's \Deleted mail stays.
        assert_eq!(expunge_marked(&mut mailbox, "Trash", &[]).unwrap(), 0);
        assert_eq!(count(&mailbox, "Trash"), Some(1));
        assert_eq!(expunge_marked(&mut mailbox, "Trash", &[uid]).unwrap(), 1);
        assert_eq!(count(&mailbox, "Trash"), Some(0));
    }

    #[test]
    fn a_folder_renamed_over_another_gets_no_policy() {
        let dir = tempfile::tempdir().unwrap();
        let (mut mailbox, root) = mailbox_with(dir.path(), &[("Old", 1), ("New", 1)]);
        let mut policies = bind(&mailbox, &root, vec![("Old", policy("", 0, "days", 30))]);
        // In a mail app: delete Old, rename New to Old. Even with the same
        // UIDVALIDITY (both made in one second) New has no ID marker.
        mailbox.delete_mailbox("Old").unwrap();
        mailbox.rename_mailbox("New", "Old").unwrap();
        policies.get_mut("Old").unwrap().uid_validity =
            mailbox.uid_validity("Old").unwrap().unwrap();
        assert_eq!(folder_id(&root, "Old", false), None);
        let later = SystemTime::now() + years(3);
        let summary = apply(&mut mailbox, &root, &policies, later, &|| false).unwrap();
        assert_eq!(summary, Summary::default());
        assert_eq!(count(&mailbox, "Old"), Some(1));
    }

    #[test]
    fn a_replaced_folder_yields_no_uids() {
        let dir = tempfile::tempdir().unwrap();
        let (mailbox, _) = mailbox_with(dir.path(), &[("Old", 1)]);
        let validity = mailbox.uid_validity("Old").unwrap().unwrap();
        let later = SystemTime::now() + years(3);
        let old = |validity| older_than(&mailbox, "Old", validity, 30, false, later, 10).unwrap();
        assert_eq!(old(validity).len(), 1);
        assert!(old(validity.wrapping_add(1)).is_empty());
    }

    #[test]
    fn an_unknown_entry_time_is_never_old() {
        let mut message = crate::imap::Message {
            uid: 1,
            flags: Vec::new(),
            internal_date: "07-Feb-2000 12:00:00 +0000".into(),
            raw: Vec::new(),
            size: 0,
            source: None,
            modseq: 0,
        };
        assert_eq!(entered(&message), None);
        message.source = Some(PathBuf::from("/nonexistent/rmail-message"));
        assert_eq!(entered(&message), None);
    }

    #[test]
    fn the_job_archives_and_deletes_only_old_mail() {
        let dir = tempfile::tempdir().unwrap();
        let (mut mailbox, root) = mailbox_with(
            dir.path(),
            &[
                ("Work", 2),
                ("Old", 1),
                ("Junk", 1),
                ("Trash", 1),
                ("Trash.Sub", 1),
            ],
        );
        // File ctimes cannot be set: run "three years from now", where all
        // mail is old by arrival and by entry, except what is dated then.
        let real_now = SystemTime::now();
        let later = real_now + years(3);
        let work = mailbox.snapshot("Work").unwrap().unwrap().messages[0].uid;
        mailbox.set_internal_date("Work", work, later).unwrap();
        let policies = bind(
            &mailbox,
            &root,
            vec![
                ("Work", policy("days", 365, "", 0)),
                ("Old", policy("", 0, "days", 30)),
                ("Junk", policy("", 0, "days", 30)),
                ("Trash", policy("", 0, "days", 30)),
                ("Trash.Sub", policy("", 0, "days", 30)),
            ],
        );
        let summary = apply(&mut mailbox, &root, &policies, later, &|| false).unwrap();
        assert_eq!(
            summary,
            Summary {
                archived: 1,
                trashed: 2,
                expunged: 2,
                failed: 0
            }
        );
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
        mailbox
            .set_internal_date("Trash", moved, real_now - years(2))
            .unwrap();
        let summary = apply(&mut mailbox, &root, &policies, real_now, &|| false).unwrap();
        assert_eq!(summary, Summary::default());
        assert_eq!(count(&mailbox, "Trash"), Some(2));
    }
}
