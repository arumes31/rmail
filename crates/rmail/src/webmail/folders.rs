//! Folder list, folder changes and the push event stream.

use super::*;

pub(super) async fn folders(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    blocking(move || {
        let entries = mailbox.entries().map_err(mailbox_error)?;
        // The IMAP server's subscription list, so both clients agree.
        let subscribed = mailbox.subscriptions().map_err(mailbox_error)?;
        let mut folders = Vec::with_capacity(entries.len());
        for entry in entries {
            let Some((total, unread)) = mailbox.counts(&entry.name).map_err(mailbox_error)? else {
                continue;
            };
            folders.push(json!({
                "name": entry.name,
                "total": total,
                "unread": unread,
                "subscribed": entry.name.eq_ignore_ascii_case("INBOX")
                    || subscribed.contains(&entry.name),
            }));
        }
        Ok(Json(json!({ "folders": folders })).into_response())
    })
    .await
}

/// Change streams the server keeps open, and per account (tabs, devices).
pub(super) const EVENT_STREAMS: usize = 200;
pub(super) const EVENT_STREAMS_PER_USER: usize = 3;
/// How often a stream compares the folders' change tokens.
pub(crate) const EVENT_POLL: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(50)
} else {
    std::time::Duration::from_secs(5)
};
/// A comment line this often keeps proxies from closing a quiet stream.
pub(crate) const EVENT_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(25);
/// Streams end after this long; the reconnect passes the session check
/// (grant re-validation) again.
pub(crate) const EVENT_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(600);
/// Subscribed folders a stream watches besides INBOX.
pub(super) const EVENT_FOLDERS: usize = 100;

/// One open change stream; dropping it frees the account's share.
pub(super) struct EventSlot {
    pub(super) state: Arc<WebmailState>,
    pub(super) user: String,
}

impl EventSlot {
    pub(super) fn acquire(state: &Arc<WebmailState>, user: &str) -> Option<Self> {
        let user = user.to_ascii_lowercase();
        let mut open = state
            .event_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if open.len() >= EVENT_STREAMS
            || open.iter().filter(|u| **u == user).count() >= EVENT_STREAMS_PER_USER
        {
            return None;
        }
        open.push(user.clone());
        Some(Self {
            state: state.clone(),
            user,
        })
    }
}

impl Drop for EventSlot {
    fn drop(&mut self) {
        let mut open = self
            .state
            .event_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(i) = open.iter().position(|u| *u == self.user) {
            open.swap_remove(i);
        }
    }
}

/// Last change token and counts per watched folder.
pub(super) type FolderMarks =
    BTreeMap<String, (Option<Vec<std::time::SystemTime>>, (usize, usize))>;

pub(super) struct EventStream {
    pub(super) slot: EventSlot,
    pub(super) headers: HeaderMap,
    pub(super) mailbox: Option<UserMailbox>,
    pub(super) marks: FolderMarks,
    /// The first check (sent at once) is done; later ones wait EVENT_POLL.
    pub(super) polled: bool,
    /// Checks in a row whose INBOX could not be read.
    pub(super) failures: u8,
    pub(super) last_sent: tokio::time::Instant,
    pub(super) deadline: tokio::time::Instant,
}

/// A stream ends after this many checks in a row with an unreadable INBOX.
pub(super) const EVENT_FAILURES: u8 = 3;

/// Folders (INBOX and subscribed ones) whose counts changed since `marks`;
/// counts are only read for a folder whose change token moved. `None` when
/// the INBOX could not be read.
pub(super) fn changed_counts(mailbox: &UserMailbox, marks: &mut FolderMarks) -> Option<Vec<Value>> {
    let mut names = vec!["INBOX".to_owned()];
    names.extend(
        mailbox
            .subscriptions()
            .unwrap_or_default()
            .into_iter()
            .filter(|name| !name.eq_ignore_ascii_case("INBOX"))
            .take(EVENT_FOLDERS),
    );
    let mut changed = Vec::new();
    for name in names {
        // Taken before the counts: a change in between shows next time.
        let token = mailbox.change_token(&name);
        if token.is_some() && marks.get(&name).is_some_and(|(t, _)| *t == token) {
            continue;
        }
        let Ok(Some(counts)) = mailbox.counts(&name) else {
            if name == "INBOX" {
                return None;
            }
            continue;
        };
        if marks.get(&name).map(|(_, c)| *c) != Some(counts) {
            changed.push(json!({ "name": name, "total": counts.0, "unread": counts.1 }));
        }
        marks.insert(name, (token, counts));
    }
    Some(changed)
}

/// The next SSE chunk, or `None` when the stream ends (signed out, session
/// expired, too old). The session is checked again before every chunk.
pub(super) async fn next_event(stream: &mut EventStream) -> Option<String> {
    loop {
        if stream.polled {
            tokio::time::sleep(EVENT_POLL).await;
        }
        stream.polled = true;
        if tokio::time::Instant::now() >= stream.deadline
            || stream
                .slot
                .state
                .users
                .signed_in(&stream.headers)
                .as_deref()
                != Some(stream.slot.user.as_str())
        {
            return None;
        }
        let mailbox = stream.mailbox.take()?;
        let mut marks = std::mem::take(&mut stream.marks);
        let (mailbox, marks, changed) = tokio::task::spawn_blocking(move || {
            let changed = changed_counts(&mailbox, &mut marks);
            (mailbox, marks, changed)
        })
        .await
        .ok()?;
        stream.mailbox = Some(mailbox);
        stream.marks = marks;
        let Some(changed) = changed else {
            stream.failures += 1;
            if stream.failures >= EVENT_FAILURES {
                return None;
            }
            continue;
        };
        stream.failures = 0;
        if !changed.is_empty() {
            stream.last_sent = tokio::time::Instant::now();
            return Some(format!("data: {}\n\n", json!({ "folders": changed })));
        }
        if stream.last_sent.elapsed() >= EVENT_KEEPALIVE {
            stream.last_sent = tokio::time::Instant::now();
            return Some(": keepalive\n\n".to_owned());
        }
    }
}

/// Server-Sent Events of folder count changes for the signed-in user (read
/// with `fetch`, so the token stays in the Authorization header). Counts
/// only, never mail content. At most [`EVENT_STREAMS_PER_USER`] per account
/// and [`EVENT_STREAMS`] in all.
pub(super) async fn mail_events(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let user = state.users.signed_in(&headers).unwrap_or_default();
    let Some(slot) = EventSlot::acquire(&state, &user) else {
        return reply(
            StatusCode::TOO_MANY_REQUESTS,
            "too many open mail update streams",
        );
    };
    let now = tokio::time::Instant::now();
    let stream = EventStream {
        slot,
        headers,
        mailbox: Some(mailbox),
        marks: FolderMarks::new(),
        polled: false,
        failures: 0,
        last_sent: now,
        deadline: now + EVENT_MAX_AGE,
    };
    let body = futures_util::stream::unfold(stream, |mut stream| async move {
        let chunk = next_event(&mut stream).await?;
        Some((Ok::<_, std::convert::Infallible>(chunk), stream))
    });
    (
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-store"),
            // Nginx (Proxy Manager) would otherwise hold the events back.
            (header::HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        axum::body::Body::from_stream(body),
    )
        .into_response()
}

#[derive(Deserialize)]
pub(super) struct FolderRequest {
    #[serde(default)]
    pub(super) name: String,
    #[serde(default)]
    pub(super) from: String,
    #[serde(default)]
    pub(super) to: String,
    #[serde(default)]
    pub(super) subscribed: bool,
}

pub(super) async fn folder_change(
    state: Arc<WebmailState>,
    headers: HeaderMap,
    change: impl FnOnce(&mut UserMailbox) -> Result<(), MailboxError> + Send + 'static,
) -> Response {
    let mut mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    blocking(move || {
        change(&mut mailbox).map_err(|error| match error {
            MailboxError::ReadOnly => reply(StatusCode::FORBIDDEN, "the Inbox cannot be changed"),
            MailboxError::NotFound => reply(StatusCode::BAD_REQUEST, "check the folder name"),
            other => mailbox_error(other),
        })?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

pub(super) async fn create_folder(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<FolderRequest>,
) -> Response {
    folder_change(state, headers, move |m| m.create_mailbox(&request.name)).await
}

pub(super) async fn rename_folder(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<FolderRequest>,
) -> Response {
    let (from, to) = (request.from.clone(), request.to.clone());
    let response = folder_change(state.clone(), headers.clone(), move |m| {
        m.rename_mailbox(&request.from, &request.to)
    })
    .await;
    if response.status().is_success() {
        follow_policies(&state, &headers, &from, Some(&to)).await;
    }
    response
}

pub(super) async fn delete_folder(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<FolderRequest>,
) -> Response {
    let name = request.name.clone();
    let response = folder_change(state.clone(), headers.clone(), move |m| {
        m.delete_mailbox(&request.name)
    })
    .await;
    if response.status().is_success() {
        follow_policies(&state, &headers, &name, None).await;
    }
    response
}

pub(super) async fn subscribe_folder(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<FolderRequest>,
) -> Response {
    folder_change(state, headers, move |m| {
        if m.snapshot(&request.name)?.is_none() {
            return Err(MailboxError::NotFound);
        }
        m.set_subscribed(&request.name, request.subscribed)
    })
    .await
}

/// Remove every message of Trash or Junk for good.
pub(super) async fn empty_folder(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<FolderRequest>,
) -> Response {
    if !["Trash", "Junk"]
        .iter()
        .any(|f| f.eq_ignore_ascii_case(&request.name))
    {
        return reply(
            StatusCode::BAD_REQUEST,
            "only Trash and Junk can be emptied",
        );
    }
    folder_change(state, headers, move |m| {
        let snapshot = m.snapshot(&request.name)?.ok_or(MailboxError::NotFound)?;
        let uids: Vec<u32> = snapshot.messages.iter().map(|m| m.uid).collect();
        for uid in &uids {
            m.store_flags(
                &request.name,
                *uid,
                &FlagUpdate {
                    mode: StoreMode::Add,
                    flags: vec!["\\Deleted".into()],
                },
            )?;
        }
        m.expunge(&request.name, &uids).map(|_| ())
    })
    .await
}

pub(super) async fn read_folder(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<FolderRequest>,
) -> Response {
    folder_change(state, headers, move |m| {
        let snapshot = m.snapshot(&request.name)?.ok_or(MailboxError::NotFound)?;
        let seen = FlagUpdate {
            mode: StoreMode::Add,
            flags: vec!["\\Seen".into()],
        };
        // By the snapshot path: no folder listing per message.
        for message in snapshot
            .messages
            .iter()
            .filter(|message| !has(&message.flags, "\\Seen"))
        {
            m.store_flags_at(&request.name, message, &seen)?;
        }
        Ok(())
    })
    .await
}
