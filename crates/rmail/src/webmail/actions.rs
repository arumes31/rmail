//! Flags, move, copy, delete and running a rule over the Inbox.

use super::*;

#[derive(Deserialize)]
pub(super) struct FlagsRequest {
    pub(super) folder: String,
    pub(super) uids: Vec<u32>,
    #[serde(default)]
    pub(super) add: Vec<String>,
    #[serde(default)]
    pub(super) remove: Vec<String>,
}

pub(super) const SETTABLE_FLAGS: [&str; 5] =
    ["\\Seen", "\\Flagged", "\\Answered", "\\Draft", "\\Deleted"];

pub(super) async fn flags(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<FlagsRequest>,
) -> Response {
    let mut mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    if request.uids.len() > MAX_UIDS
        || request.add.iter().chain(&request.remove).any(|flag| {
            !SETTABLE_FLAGS
                .iter()
                .any(|known| known.eq_ignore_ascii_case(flag))
                && (flag.starts_with('\\') || !crate::maildir_mailbox::valid_keyword(flag))
        })
    {
        return reply(StatusCode::BAD_REQUEST, "invalid flags request");
    }
    blocking(move || {
        for (mode, flags) in [
            (StoreMode::Add, &request.add),
            (StoreMode::Remove, &request.remove),
        ] {
            if flags.is_empty() {
                continue;
            }
            for uid in &request.uids {
                mailbox
                    .store_flags(
                        &request.folder,
                        *uid,
                        &FlagUpdate {
                            mode,
                            flags: flags.clone(),
                        },
                    )
                    .map_err(|error| match error {
                        MailboxError::Limit => reply(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "a folder holds at most 26 different labels",
                        ),
                        error => mailbox_error(error),
                    })?;
            }
        }
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

#[derive(Deserialize)]
pub(super) struct MoveRequest {
    pub(super) folder: String,
    pub(super) uids: Vec<u32>,
    pub(super) to: Option<String>,
}

/// The Maildir unique name of a message file (its name without `:2,flags`).
pub(crate) fn maildir_unique(path: &std::path::Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    Some(
        name.rsplit_once(":2,")
            .map_or(name, |(unique, _)| unique)
            .to_owned(),
    )
}

/// Move with auto-learn, like IMAP MOVE: into Junk trains spam, out of Junk ham.
/// Returns how many moved and their UIDs in `to` (for Undo).
pub(crate) fn move_and_learn(
    mailbox: &mut UserMailbox,
    learner: Option<&crate::spam_learn::Learner>,
    from: &str,
    uids: &[u32],
    to: &str,
) -> Result<(usize, Vec<u32>), MailboxError> {
    move_and_learn_opts(mailbox, learner, from, uids, to, true)
}

/// Like [`move_and_learn`], skipping the target (and source, when not learning)
/// folder snapshots when `collect_landed` is false.
pub(crate) fn move_and_learn_opts(
    mailbox: &mut UserMailbox,
    learner: Option<&crate::spam_learn::Learner>,
    from: &str,
    uids: &[u32],
    to: &str,
    collect_landed: bool,
) -> Result<(usize, Vec<u32>), MailboxError> {
    let class = learner.and_then(|_| crate::spam_learn::learn_class(from, to));
    let wanted: std::collections::HashSet<u32> = uids.iter().copied().collect();
    const MAX_LEARN_MESSAGE_BYTES: u64 = 4 * 1024 * 1024;
    const MAX_LEARN_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
    let mut bodies = Vec::new();
    let mut learned_bytes = 0u64;
    // A move keeps the file's unique name: that finds the messages in `to` again.
    let mut names = std::collections::HashSet::new();
    if (class.is_some() || collect_landed)
        && let Some(snapshot) = mailbox.snapshot(from)?
    {
        for mut message in snapshot
            .messages
            .into_iter()
            .filter(|m| wanted.contains(&m.uid))
        {
            if collect_landed {
                names.extend(message.source.as_deref().and_then(maildir_unique));
            }
            if let Some(spam) = class
                && message.size <= MAX_LEARN_MESSAGE_BYTES
                && learned_bytes.saturating_add(message.size) <= MAX_LEARN_TOTAL_BYTES
                && mailbox.load_body(from, &mut message).is_ok()
            {
                learned_bytes = learned_bytes.saturating_add(message.raw.len() as u64);
                bodies.push((spam, message.raw));
            }
        }
    }
    let moved = mailbox.copy(from, uids, to, true)?;
    if let Some(learner) = learner {
        for (spam, raw) in bodies {
            learner.offer(mailbox.login().unwrap_or("?"), spam, &raw);
        }
    }
    if !collect_landed {
        return Ok((moved.len(), Vec::new()));
    }
    // Best effort: the move is done; without the lookup there is just no Undo.
    // shortcut: lists the whole target folder; record the names in copy() if moves get slow.
    let landed = match mailbox.snapshot(to).ok().flatten() {
        Some(snapshot) => snapshot
            .messages
            .iter()
            .filter(|m| {
                m.source
                    .as_deref()
                    .and_then(maildir_unique)
                    .is_some_and(|name| names.contains(&name))
            })
            .map(|m| m.uid)
            .collect(),
        None => Vec::new(),
    };
    Ok((moved.len(), landed))
}

pub(super) async fn move_messages(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<MoveRequest>,
) -> Response {
    let mut mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let Some(to) = request
        .to
        .filter(|to| !to.is_empty() && *to != request.folder)
    else {
        return reply(StatusCode::BAD_REQUEST, "choose another folder");
    };
    if request.uids.len() > MAX_UIDS {
        return reply(StatusCode::BAD_REQUEST, "too many messages");
    }
    let learner = state.learner.clone();
    blocking(move || {
        let (moved, uids) = move_and_learn(
            &mut mailbox,
            learner.as_ref(),
            &request.folder,
            &request.uids,
            &to,
        )
        .map_err(mailbox_error)?;
        Ok(Json(json!({ "moved": moved, "to": to, "uids": uids })).into_response())
    })
    .await
}

pub(super) async fn copy_messages(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<MoveRequest>,
) -> Response {
    let mut mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let Some(to) = request
        .to
        .filter(|to| !to.is_empty() && *to != request.folder)
    else {
        return reply(StatusCode::BAD_REQUEST, "choose another folder");
    };
    if request.uids.len() > MAX_UIDS {
        return reply(StatusCode::BAD_REQUEST, "too many messages");
    }
    blocking(move || {
        let copied = mailbox
            .copy(&request.folder, &request.uids, &to, false)
            .map_err(mailbox_error)?;
        Ok(Json(json!({ "copied": copied.len() })).into_response())
    })
    .await
}

pub(super) async fn delete(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<MoveRequest>,
) -> Response {
    let mut mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    if request.uids.len() > MAX_UIDS {
        return reply(StatusCode::BAD_REQUEST, "too many messages");
    }
    let learner = state.learner.clone();
    blocking(move || {
        let (deleted, trashed) = delete_uids(
            &mut mailbox,
            learner.as_ref(),
            &request.folder,
            &request.uids,
        )
        .map_err(mailbox_error)?;
        let mut body = json!({ "deleted": deleted });
        // Into Trash can be undone; an expunge cannot.
        if let Some(uids) = trashed {
            body["to"] = json!("Trash");
            body["uids"] = json!(uids);
        }
        Ok(Json(body).into_response())
    })
    .await
}

/// Delete like a mail app: into Trash, or for good when already in Trash
/// (or there is none). Returns how many messages went and, when they went to
/// Trash, their UIDs there.
pub(super) fn delete_uids(
    mailbox: &mut UserMailbox,
    learner: Option<&crate::spam_learn::Learner>,
    folder: &str,
    uids: &[u32],
) -> Result<(usize, Option<Vec<u32>>), MailboxError> {
    if uids.is_empty() {
        return Ok((0, None));
    }
    let in_trash = folder.eq_ignore_ascii_case("Trash");
    // Existence only: reads the uidlist header, not the whole Trash folder.
    let trash_exists = mailbox.uid_validity("Trash")?.is_some();
    if !in_trash && trash_exists {
        let (moved, landed) = move_and_learn(mailbox, learner, folder, uids, "Trash")?;
        return Ok((moved, Some(landed)));
    }
    for uid in uids {
        mailbox.store_flags(
            folder,
            *uid,
            &FlagUpdate {
                mode: StoreMode::Add,
                flags: vec!["\\Deleted".into()],
            },
        )?;
    }
    Ok((mailbox.expunge(folder, uids)?.len(), None))
}

#[derive(Deserialize)]
pub(super) struct ApplyRequest {
    pub(super) rule: InboxRule,
}

/// Run one inbox rule over the mail already in INBOX, through the same Sieve
/// interpreter delivery uses. Forwarding is refused: it would re-send old mail.
pub(super) async fn apply_rule(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<ApplyRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let mut mailbox = match state.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let mut rule = request.rule;
    if rule.action == "forward" {
        return reply(
            StatusCode::BAD_REQUEST,
            "forwarding applies only to new mail",
        );
    }
    rule.enabled = true;
    let needs_body = rule.all_conditions().iter().any(|c| c.field == "body");
    let settings = MailSettings {
        rules: vec![rule],
        spam_to_junk: false,
        ..MailSettings::default()
    };
    let script = match settings_script(&settings).and_then(|text| {
        crate::sieve::Validator::new(crate::sieve::Limits::default())
            .ok()
            .and_then(|validator| validator.validate(text.as_bytes()).ok())
            .ok_or("check the rule")
    }) {
        Ok(script) => script,
        Err(problem) => return reply(StatusCode::BAD_REQUEST, problem),
    };
    // Body rules read every message: bound how many runs happen at once.
    static RUNS: BodySlots = BodySlots::new(2, 1);
    let Some(slot) = RUNS.try_acquire(&address) else {
        return reply(
            StatusCode::TOO_MANY_REQUESTS,
            "a rule is already running; try again in a moment",
        );
    };
    let learner = state.learner.clone();
    blocking(move || {
        let _slot = slot;
        let snapshot = mailbox
            .snapshot("INBOX")
            .map_err(mailbox_error)?
            .ok_or_else(|| mailbox_error(MailboxError::NotFound))?;
        let mut budget = SEARCH_TOTAL_BYTES;
        let mut truncated = false;
        let mut matched = 0usize;
        let mut moves: std::collections::BTreeMap<String, Vec<u32>> = Default::default();
        let mut copies: std::collections::BTreeMap<String, Vec<u32>> = Default::default();
        let mut deletes = Vec::new();
        for message in &snapshot.messages {
            // Header rules need only the header block.
            let raw = if needs_body {
                let Some(left) = budget.checked_sub(message.size) else {
                    truncated = true;
                    break;
                };
                budget = left;
                let mut full = message.clone();
                if mailbox.load_body("INBOX", &mut full).is_err() {
                    continue;
                }
                full.raw
            } else {
                head_of(message)
            };
            let Ok(view) = crate::sieve_exec::MessageView::new(&raw, None, &address) else {
                continue;
            };
            let Ok(outcome) = crate::sieve_exec::execute(&script, &view) else {
                continue;
            };
            let mut hit = false;
            for action in outcome.actions {
                use crate::sieve_exec::Action;
                match action {
                    Action::FileInto { mailbox: to, .. } if to.eq_ignore_ascii_case("INBOX") => {
                        hit = true
                    }
                    Action::FileInto { mailbox: to, copy } => {
                        hit = true;
                        let into = if copy { &mut copies } else { &mut moves };
                        into.entry(to).or_default().push(message.uid);
                    }
                    Action::Discard => {
                        hit = true;
                        deletes.push(message.uid);
                    }
                    Action::Keep => hit = true,
                    _ => {}
                }
            }
            matched += usize::from(hit);
        }
        let mut copied = 0;
        for (to, uids) in &copies {
            copied += mailbox
                .copy("INBOX", uids, to, false)
                .map_err(mailbox_error)?
                .len();
        }
        let mut moved = 0;
        for (to, uids) in &moves {
            // Request-sized batches: a move into or out of Junk holds each
            // batch's bodies in memory for spam learning.
            for batch in uids.chunks(MAX_UIDS) {
                moved += move_and_learn(&mut mailbox, learner.as_ref(), "INBOX", batch, to)
                    .map_err(mailbox_error)?
                    .0;
            }
        }
        let deleted = if deletes.is_empty() {
            0
        } else {
            delete_uids(&mut mailbox, learner.as_ref(), "INBOX", &deletes)
                .map_err(mailbox_error)?
                .0
        };
        Ok(Json(json!({
            "matched": matched,
            "moved": moved,
            "copied": copied,
            "deleted": deleted,
            "truncated": truncated,
        }))
        .into_response())
    })
    .await
}
