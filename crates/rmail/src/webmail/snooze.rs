//! Snooze: a message moves to the "Snoozed" folder (a plain IMAP folder)
//! and comes back to the Inbox, unread, when its time is up. Due times live
//! in a small JSON file in the account's own Maildir, keyed by the Maildir
//! unique name, which survives moves and UIDVALIDITY changes. A message an
//! IMAP client moved out of Snoozed simply loses its entry.

use super::*;

pub(crate) const SNOOZED: &str = "Snoozed";
pub(super) const SNOOZE_FILE: &str = "rmail-snooze.json";
/// How far ahead a message can be snoozed.
const MAX_SNOOZE_SECS: u64 = 366 * 24 * 60 * 60;

/// One read-modify-write of the account's snooze file at a time, also
/// across instances sharing `/data`: an exclusive flock on its Maildir
/// directory, released when the returned handle drops.
fn lock_account(maildir: &std::path::Path) -> std::io::Result<std::fs::File> {
    let dir = std::fs::File::open(maildir)?;
    dir.lock()?;
    Ok(dir)
}

/// Maildir unique name -> due time (Unix seconds).
type Snoozes = BTreeMap<String, u64>;

fn load(maildir: &std::path::Path) -> Snoozes {
    std::fs::read(maildir.join(SNOOZE_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save(maildir: &std::path::Path, snoozes: &Snoozes) -> std::io::Result<()> {
    let path = maildir.join(SNOOZE_FILE);
    if snoozes.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        };
    }
    let bytes = serde_json::to_vec(snoozes).map_err(std::io::Error::other)?;
    crate::util::write_atomic(&path, &bytes, 0o600)
}

/// `(UID, unique name)` of the messages in `folder`.
fn uniques(mailbox: &UserMailbox, folder: &str) -> Result<Vec<(u32, String)>, MailboxError> {
    Ok(mailbox
        .snapshot(folder)?
        .map(|snapshot| {
            snapshot
                .messages
                .iter()
                .filter_map(|m| Some((m.uid, m.source.as_deref().and_then(maildir_unique)?)))
                .collect()
        })
        .unwrap_or_default())
}

/// Back to the Inbox, unread; returns how many moved.
fn wake(mailbox: &mut UserMailbox, uids: &[u32]) -> Result<usize, MailboxError> {
    if uids.is_empty() {
        return Ok(0);
    }
    let (moved, landed) = move_and_learn(mailbox, None, SNOOZED, uids, "INBOX")?;
    for uid in landed {
        let _ = mailbox.store_flags(
            "INBOX",
            uid,
            &FlagUpdate {
                mode: StoreMode::Remove,
                flags: vec!["\\Seen".into()],
            },
        );
    }
    Ok(moved)
}

/// The account's own mailbox: snooze never touches a shared one.
fn own_mailbox(
    state: &WebmailState,
    headers: &HeaderMap,
) -> Result<(UserMailbox, PathBuf), Response> {
    let address = state
        .users
        .signed_in(headers)
        .ok_or_else(|| reply(StatusCode::UNAUTHORIZED, "sign in first"))?;
    let mailbox = state.open_address(&address)?;
    let maildir = mailbox
        .own_maildir()
        .map(std::path::Path::to_path_buf)
        .ok_or_else(|| mailbox_error(MailboxError::Unavailable))?;
    Ok((mailbox, maildir))
}

#[derive(Deserialize)]
pub(super) struct SnoozeRequest {
    folder: String,
    uids: Vec<u32>,
    /// Unix seconds; absent with `unsnooze`.
    until: Option<u64>,
}

/// Snooze `uids` of `folder` until `until`.
pub(super) async fn snooze(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<SnoozeRequest>,
) -> Response {
    let (mut mailbox, maildir) = match own_mailbox(&state, &headers) {
        Ok(found) => found,
        Err(response) => return response,
    };
    let now = crate::util::unix_now();
    let Some(until) = request
        .until
        .filter(|&at| at > now && at <= now + MAX_SNOOZE_SECS)
    else {
        return reply(StatusCode::BAD_REQUEST, "choose a time in the next year");
    };
    if request.uids.is_empty()
        || request.uids.len() > MAX_UIDS
        || request.folder.eq_ignore_ascii_case(SNOOZED)
        || mailbox.is_shared_folder(&request.folder)
    {
        return reply(StatusCode::BAD_REQUEST, "these messages cannot be snoozed");
    }
    blocking(move || {
        let exists = mailbox
            .entries()
            .map_err(mailbox_error)?
            .iter()
            .any(|entry| entry.name == SNOOZED);
        if !exists {
            mailbox.create_mailbox(SNOOZED).map_err(mailbox_error)?;
        }
        let wanted: std::collections::HashSet<u32> = request.uids.iter().copied().collect();
        let names: Vec<String> = uniques(&mailbox, &request.folder)
            .map_err(mailbox_error)?
            .into_iter()
            .filter(|(uid, _)| wanted.contains(uid))
            .map(|(_, name)| name)
            .collect();
        let _guard =
            lock_account(&maildir).map_err(|_| mailbox_error(MailboxError::Unavailable))?;
        // Recorded first: a crash in between leaves an entry that is dropped,
        // never a message stuck in Snoozed without a time.
        let mut snoozes = load(&maildir);
        for name in &names {
            snoozes.insert(name.clone(), until);
        }
        save(&maildir, &snoozes).map_err(|_| mailbox_error(MailboxError::Unavailable))?;
        let moved = mailbox
            .copy(&request.folder, &request.uids, SNOOZED, true)
            .map_err(mailbox_error)?;
        Ok(Json(json!({ "snoozed": moved.len(), "until": until })).into_response())
    })
    .await
}

/// Bring snoozed `uids` back to the Inbox now.
pub(super) async fn unsnooze(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<SnoozeRequest>,
) -> Response {
    let (mut mailbox, maildir) = match own_mailbox(&state, &headers) {
        Ok(found) => found,
        Err(response) => return response,
    };
    if request.uids.len() > MAX_UIDS || !request.folder.eq_ignore_ascii_case(SNOOZED) {
        return reply(StatusCode::BAD_REQUEST, "these messages are not snoozed");
    }
    blocking(move || {
        let _guard =
            lock_account(&maildir).map_err(|_| mailbox_error(MailboxError::Unavailable))?;
        let wanted: std::collections::HashSet<u32> = request.uids.iter().copied().collect();
        let mut snoozes = load(&maildir);
        for (uid, name) in uniques(&mailbox, SNOOZED).map_err(mailbox_error)? {
            if wanted.contains(&uid) {
                snoozes.remove(&name);
            }
        }
        let moved = wake(&mut mailbox, &request.uids).map_err(mailbox_error)?;
        let _ = save(&maildir, &snoozes);
        Ok(Json(json!({ "moved": moved })).into_response())
    })
    .await
}

/// Due times of the messages in Snoozed: `{"snoozed": {"<uid>": until}}`.
pub(super) async fn snoozed(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
) -> Response {
    let (mailbox, maildir) = match own_mailbox(&state, &headers) {
        Ok(found) => found,
        Err(response) => return response,
    };
    blocking(move || {
        let snoozes = load(&maildir);
        let due: serde_json::Map<String, Value> = uniques(&mailbox, SNOOZED)
            .map_err(mailbox_error)?
            .into_iter()
            .filter_map(|(uid, name)| Some((uid.to_string(), Value::from(*snoozes.get(&name)?))))
            .collect();
        Ok(Json(json!({ "snoozed": due })).into_response())
    })
    .await
}

/// Wake the account's due messages and drop entries whose message left
/// Snoozed. Returns how many came back.
pub(crate) fn sweep_account(
    mailbox: &mut UserMailbox,
    maildir: &std::path::Path,
    now: u64,
) -> usize {
    let Ok(_guard) = lock_account(maildir) else {
        return 0;
    };
    let snoozes = load(maildir);
    if snoozes.is_empty() {
        return 0;
    }
    let Ok(present) = uniques(mailbox, SNOOZED) else {
        // Unreadable now: try again next minute, keep every entry.
        return 0;
    };
    let mut kept = Snoozes::new();
    let mut due = Vec::new();
    for (uid, name) in present {
        match snoozes.get(&name) {
            Some(&at) if at <= now => due.push(uid),
            Some(&at) => {
                kept.insert(name, at);
            }
            None => {}
        }
    }
    match wake(mailbox, &due) {
        Ok(moved) => {
            let _ = save(maildir, &kept);
            moved
        }
        Err(_) => 0,
    }
}

/// Every account with a snooze file: `mail_root/<domain>/<user>/Maildir`.
/// shortcut: lists every mailbox directory each minute; keep a list of
/// snoozing accounts if installs grow to many thousands of mailboxes.
pub fn sweep_snoozed(mail_root: &std::path::Path, now: u64) -> usize {
    let mut woken = 0;
    let Ok(domains) = std::fs::read_dir(mail_root) else {
        return 0;
    };
    for domain in domains.filter_map(Result::ok) {
        let Ok(users) = std::fs::read_dir(domain.path()) else {
            continue;
        };
        for user in users.filter_map(Result::ok) {
            if !user.path().join("Maildir").join(SNOOZE_FILE).is_file() {
                continue;
            }
            let (Ok(username), Ok(domain)) = (
                user.file_name().into_string(),
                domain.file_name().into_string(),
            ) else {
                continue;
            };
            let Ok(mut mailbox) = UserMailbox::new(mail_root, MaildirMailboxLimits::default())
            else {
                continue;
            };
            let user = AuthenticatedUser {
                username,
                domain: Some(domain),
            };
            if mailbox.activate(&user).is_err() {
                continue;
            }
            let Some(maildir) = mailbox.own_maildir().map(std::path::Path::to_path_buf) else {
                continue;
            };
            woken += sweep_account(&mut mailbox, &maildir, now);
        }
    }
    woken
}

/// Wakes due snoozed mail once a minute.
pub async fn snooze_loop(
    mail_root: PathBuf,
    mut lock: Option<crate::instance_lock::InstanceLock>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = async { let _ = stop.wait_for(|stop| *stop).await; } => return Ok(()),
            _ = tick.tick() => {}
        }
        if !crate::instance_lock::try_acquire(&mut lock).await {
            continue;
        }
        let root = mail_root.clone();
        let _ = tokio::task::spawn_blocking(move || sweep_snoozed(&root, crate::util::unix_now()))
            .await;
    }
}
