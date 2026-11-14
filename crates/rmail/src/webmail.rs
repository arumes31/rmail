//! Webmail API for the `/web/` client, signed in through the user session
//! (`POST /api/v1/user/session`). Mail is read straight from the user's
//! Maildir through the same [`Mailbox`] backend the IMAP server uses.
//!
//! ```text
//! GET  /api/v1/user/mail/folders
//! POST /api/v1/user/mail/folders        {"name"}             create
//! POST /api/v1/user/mail/folders/rename {"from","to"}
//! POST /api/v1/user/mail/folders/delete {"name"}             with its messages
//! GET  /api/v1/user/mail/messages?folder=INBOX&offset=0&limit=50   newest first
//! GET  /api/v1/user/mail/message?folder=INBOX&uid=7                marks it read
//! GET  /api/v1/user/mail/search?folder=INBOX&q=invoice              headers + small bodies
//! GET  /api/v1/user/mail/attachment?folder=INBOX&uid=7&index=1     download
//! POST /api/v1/user/mail/flags   {"folder","uids":[..],"add":[..],"remove":[..]}
//! POST /api/v1/user/mail/move    {"folder","uids":[..],"to":"Archive"}
//! POST /api/v1/user/mail/delete  {"folder","uids":[..]}   to Trash; in Trash: gone
//! POST /api/v1/user/mail/send    {"to":[..],"cc","bcc","subject","text",
//!                                 "in_reply_to","references","attachments":[{name,type,data}]}
//! POST /api/v1/user/mail/draft   same body; saved to Drafts
//! GET  /api/v1/user/mail/settings  {"vacation":{..},"rules":[..],"custom_script":false}
//! PUT  /api/v1/user/mail/settings  out-of-office + inbox rules -> the user's Sieve script
//! GET/PUT /api/v1/user/mail/prefs   {"display_name","signature"}
//! GET  /api/v1/user/mail/identities  own address + aliases that deliver to it
//! POST /api/v1/user/password        {"current","new"}
//! ```
//! Sending goes through [`crate::submit::SubmitServices::submit_as`] with the
//! session's authentication grant: the same sender rules, sending limits,
//! outbound mail flow rules and DKIM as SMTP submission. A copy goes to Sent.
//! shortcut: per-login home overrides (`identity_userdb.home`) are not applied
//! here; webmail reads `<mail-root>/<domain>/<user>/Maildir` like delivery
//! does without overrides. Wire HomeLookup in when overrides are in use.

// Handlers return axum's `Response` as the error: it is the refusal to send.
#![allow(clippy::result_large_err)]

use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::imap::{AuthenticatedUser, FlagUpdate, Mailbox, MailboxError, Message, StoreMode};
use crate::maildir_mailbox::MaildirMailboxLimits;
use crate::user_mailbox::UserMailbox;
use crate::user_quarantine::UserQuarantineState;

const MAX_PAGE: usize = 200;
const MAX_UIDS: usize = 1000;
/// Enough of a message to read its headers for the list view.
const HEADER_PREFIX_BYTES: u64 = 64 * 1024;
/// Text/HTML bodies larger than this are cut in the reading pane.
const MAX_BODY_CHARS: usize = 2 * 1024 * 1024;

pub struct WebmailState {
    users: Arc<UserQuarantineState>,
    mail_root: PathBuf,
    learner: Option<crate::spam_learn::Learner>,
    /// Set once submission is configured; sending is refused until then.
    submit: std::sync::OnceLock<(crate::submit::SubmitServices, tokio::runtime::Handle)>,
    /// The users' Sieve scripts (`SIEVE_STORE_DIR`); settings need it.
    sieve: Option<Arc<crate::sieve_store::SieveLibrary>>,
    /// Preferences and password changes.
    pool: Option<sqlx::PgPool>,
}

impl WebmailState {
    pub fn new(
        users: Arc<UserQuarantineState>,
        mail_root: PathBuf,
        learner: Option<crate::spam_learn::Learner>,
    ) -> Self {
        Self {
            users,
            mail_root,
            learner,
            submit: std::sync::OnceLock::new(),
            sieve: None,
            pool: None,
        }
    }

    /// Enable preferences and password changes (PostgreSQL).
    pub fn with_pool(mut self, pool: sqlx::PgPool) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Enable out-of-office and inbox rules (stored as the user's Sieve script).
    pub fn with_sieve(mut self, sieve: Option<Arc<crate::sieve_store::SieveLibrary>>) -> Self {
        self.sieve = sieve;
        self
    }

    /// Allow sending. Must be called inside the server runtime. The session
    /// grants come from the sign-in authenticator, so it replaces `auth`.
    pub fn enable_sending(&self, mut services: crate::submit::SubmitServices) {
        services.auth = self.users.authenticator().clone();
        let _ = self
            .submit
            .set((services, tokio::runtime::Handle::current()));
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(
                "/api/v1/user/mail/folders",
                get(folders).post(create_folder),
            )
            .route("/api/v1/user/mail/folders/rename", post(rename_folder))
            .route("/api/v1/user/mail/folders/delete", post(delete_folder))
            .route("/api/v1/user/mail/messages", get(messages))
            .route("/api/v1/user/mail/message", get(message))
            .route("/api/v1/user/mail/search", get(search))
            .route("/api/v1/user/mail/attachment", get(attachment))
            .route("/api/v1/user/mail/flags", post(flags))
            .route("/api/v1/user/mail/move", post(move_messages))
            .route("/api/v1/user/mail/delete", post(delete))
            .route("/api/v1/user/mail/send", post(send))
            .route("/api/v1/user/mail/draft", post(draft))
            .route(
                "/api/v1/user/mail/settings",
                get(get_settings).put(put_settings),
            )
            .route("/api/v1/user/mail/prefs", get(get_prefs).put(put_prefs))
            .route("/api/v1/user/mail/identities", get(identities))
            .route("/api/v1/user/password", post(change_password))
            // Base64 attachments: 25 MiB of files is about 34 MiB of JSON.
            .layer(axum::extract::DefaultBodyLimit::max(52 * 1024 * 1024))
            .with_state(self)
    }

    /// The signed-in user's mailbox, or the refusal to send.
    fn open(&self, headers: &HeaderMap) -> Result<UserMailbox, Response> {
        let address = self
            .users
            .signed_in(headers)
            .ok_or_else(|| reply(StatusCode::UNAUTHORIZED, "sign in first"))?;
        let (username, domain) = address
            .split_once('@')
            .ok_or_else(|| reply(StatusCode::UNAUTHORIZED, "sign in first"))?;
        let mut mailbox = UserMailbox::new(&self.mail_root, MaildirMailboxLimits::default())
            .map_err(mailbox_error)?;
        mailbox
            .activate(&AuthenticatedUser {
                username: username.to_owned(),
                domain: Some(domain.to_owned()),
            })
            .map_err(mailbox_error)?;
        Ok(mailbox)
    }
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn mailbox_error(error: MailboxError) -> Response {
    match error {
        MailboxError::NotFound => reply(StatusCode::NOT_FOUND, "no such folder"),
        MailboxError::Exists => reply(StatusCode::CONFLICT, "a folder with that name exists"),
        MailboxError::ReadOnly => reply(StatusCode::FORBIDDEN, "folder is read-only"),
        MailboxError::Limit => reply(StatusCode::PAYLOAD_TOO_LARGE, "folder or message too large"),
        MailboxError::Unavailable => reply(StatusCode::SERVICE_UNAVAILABLE, "mailbox unavailable"),
    }
}

/// Run blocking mailbox work off the async runtime.
async fn blocking<F>(work: F) -> Response
where
    F: FnOnce() -> Result<Response, Response> + Send + 'static,
{
    match tokio::task::spawn_blocking(work).await {
        Ok(Ok(response) | Err(response)) => response,
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "mailbox unavailable"),
    }
}

fn has(flags: &[String], flag: &str) -> bool {
    flags.iter().any(|f| f.eq_ignore_ascii_case(flag))
}

async fn folders(State(state): State<Arc<WebmailState>>, headers: HeaderMap) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    blocking(move || {
        let entries = mailbox.entries().map_err(mailbox_error)?;
        let mut folders = Vec::with_capacity(entries.len());
        for entry in entries {
            let Some(snapshot) = mailbox.snapshot(&entry.name).map_err(mailbox_error)? else {
                continue;
            };
            let unread = snapshot
                .messages
                .iter()
                .filter(|m| !has(&m.flags, "\\Seen"))
                .count();
            folders.push(json!({
                "name": entry.name,
                "total": snapshot.messages.len(),
                "unread": unread,
            }));
        }
        Ok(Json(json!({ "folders": folders })).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct FolderRequest {
    #[serde(default)]
    name: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
}

async fn folder_change(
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

async fn create_folder(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<FolderRequest>,
) -> Response {
    folder_change(state, headers, move |m| m.create_mailbox(&request.name)).await
}

async fn rename_folder(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<FolderRequest>,
) -> Response {
    folder_change(state, headers, move |m| {
        m.rename_mailbox(&request.from, &request.to)
    })
    .await
}

async fn delete_folder(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<FolderRequest>,
) -> Response {
    folder_change(state, headers, move |m| m.delete_mailbox(&request.name)).await
}

#[derive(Deserialize)]
struct ListQuery {
    folder: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

/// Header block of a message without reading all of it.
fn head_of(message: &Message) -> Vec<u8> {
    if !message.raw.is_empty() {
        return crate::mime::split(&message.raw).0.to_vec();
    }
    let Some(path) = &message.source else {
        return Vec::new();
    };
    let mut prefix = Vec::new();
    if let Ok(file) = std::fs::File::open(path) {
        let _ = file.take(HEADER_PREFIX_BYTES).read_to_end(&mut prefix);
    }
    crate::mime::split(&prefix).0.to_vec()
}

fn summary(message: &Message) -> Value {
    let fields = crate::mime::header_fields(&head_of(message));
    let field = |name: &str| {
        crate::mime::header(&fields, name)
            .map(crate::mime::decode_words)
            .unwrap_or_default()
    };
    let content_type = field("content-type").to_ascii_lowercase();
    json!({
        "uid": message.uid,
        "from": field("from"),
        "to": field("to"),
        "subject": field("subject"),
        "date": field("date"),
        "internal_date": message.internal_date,
        "size": message.size,
        "seen": has(&message.flags, "\\Seen"),
        "flagged": has(&message.flags, "\\Flagged"),
        "answered": has(&message.flags, "\\Answered"),
        "attachments": content_type.starts_with("multipart/mixed"),
    })
}

async fn messages(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let folder = query.folder.unwrap_or_else(|| "INBOX".into());
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(50).clamp(1, MAX_PAGE);
    blocking(move || {
        let snapshot = mailbox
            .snapshot(&folder)
            .map_err(mailbox_error)?
            .ok_or_else(|| mailbox_error(MailboxError::NotFound))?;
        let total = snapshot.messages.len();
        let page: Vec<Value> = snapshot
            .messages
            .iter()
            .rev()
            .skip(offset)
            .take(limit)
            .map(summary)
            .collect();
        Ok(Json(json!({ "folder": folder, "total": total, "messages": page })).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct SearchQuery {
    folder: Option<String>,
    q: String,
}

/// Bodies above this size are matched on their headers only.
const SEARCH_BODY_BYTES: u64 = 256 * 1024;
const SEARCH_RESULTS: usize = 200;

async fn search(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<SearchQuery>,
) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let needle = query.q.trim().to_lowercase();
    if needle.is_empty() || needle.len() > 200 {
        return reply(StatusCode::BAD_REQUEST, "enter what to search for");
    }
    let folder = query.folder.unwrap_or_else(|| "INBOX".into());
    blocking(move || {
        let snapshot = mailbox
            .snapshot(&folder)
            .map_err(mailbox_error)?
            .ok_or_else(|| mailbox_error(MailboxError::NotFound))?;
        let mut found = Vec::new();
        for message in snapshot.messages.iter().rev() {
            let head = String::from_utf8_lossy(&head_of(message)).to_lowercase();
            let fields = crate::mime::header_fields(head.as_bytes());
            let decoded: String = ["from", "to", "cc", "subject"]
                .iter()
                .filter_map(|name| crate::mime::header(&fields, name))
                .map(crate::mime::decode_words)
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();
            let mut hit = decoded.contains(&needle);
            if !hit && message.size <= SEARCH_BODY_BYTES {
                let mut full = message.clone();
                if mailbox.load_body(&folder, &mut full).is_ok() {
                    hit = crate::mime::parts(&full.raw)
                        .iter()
                        .filter(|p| !p.attachment && p.media_type.starts_with("text/"))
                        .any(|p| p.text().to_lowercase().contains(&needle));
                }
            }
            if hit {
                found.push(summary(message));
                if found.len() >= SEARCH_RESULTS {
                    break;
                }
            }
        }
        Ok(
            Json(json!({ "folder": folder, "total": found.len(), "messages": found }))
                .into_response(),
        )
    })
    .await
}

#[derive(Deserialize)]
struct MessageQuery {
    folder: String,
    uid: u32,
    index: Option<usize>,
}

/// One message with its content loaded, or 404.
fn load(mailbox: &UserMailbox, folder: &str, uid: u32) -> Result<Message, Response> {
    let snapshot = mailbox
        .snapshot(folder)
        .map_err(mailbox_error)?
        .ok_or_else(|| mailbox_error(MailboxError::NotFound))?;
    let mut message = snapshot
        .messages
        .into_iter()
        .find(|m| m.uid == uid)
        .ok_or_else(|| reply(StatusCode::NOT_FOUND, "no such message"))?;
    mailbox
        .load_body(folder, &mut message)
        .map_err(mailbox_error)?;
    Ok(message)
}

async fn message(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<MessageQuery>,
) -> Response {
    let mut mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    blocking(move || {
        let message = load(&mailbox, &query.folder, query.uid)?;
        let (head, _) = crate::mime::split(&message.raw);
        let fields = crate::mime::header_fields(head);
        let field = |name: &str| {
            crate::mime::header(&fields, name)
                .map(crate::mime::decode_words)
                .unwrap_or_default()
        };
        let parts = crate::mime::parts(&message.raw);
        let body = |media_type: &str| {
            parts
                .iter()
                .find(|p| !p.attachment && p.media_type == media_type)
                .map(|p| p.text().chars().take(MAX_BODY_CHARS).collect::<String>())
        };
        let attachments: Vec<Value> = parts
            .iter()
            .enumerate()
            .filter(|(_, p)| p.attachment || (p.filename.is_some() && p.content_id.is_none()))
            .map(|(index, p)| {
                json!({
                    "index": index,
                    "name": p.filename.clone().unwrap_or_else(|| format!("part-{index}")),
                    "type": p.media_type,
                    "size": p.body.len(),
                })
            })
            .collect();
        if !has(&message.flags, "\\Seen") {
            let _ = mailbox.store_flags(
                &query.folder,
                message.uid,
                &FlagUpdate {
                    mode: StoreMode::Add,
                    flags: vec!["\\Seen".into()],
                },
            );
        }
        Ok(Json(json!({
            "uid": message.uid,
            "folder": query.folder,
            "from": field("from"),
            "to": field("to"),
            "cc": field("cc"),
            "reply_to": field("reply-to"),
            "subject": field("subject"),
            "date": field("date"),
            "message_id": field("message-id"),
            "flagged": has(&message.flags, "\\Flagged"),
            "text": body("text/plain"),
            "html": body("text/html"),
            "attachments": attachments,
            "security": security_of(&message.raw),
        }))
        .into_response())
    })
    .await
}

async fn attachment(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<MessageQuery>,
) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    blocking(move || {
        let message = load(&mailbox, &query.folder, query.uid)?;
        let index = query.index.unwrap_or(usize::MAX);
        let part = crate::mime::parts(&message.raw)
            .into_iter()
            .nth(index)
            .ok_or_else(|| reply(StatusCode::NOT_FOUND, "no such attachment"))?;
        let name: String = part
            .filename
            .unwrap_or_else(|| format!("attachment-{index}"))
            .chars()
            .filter(|c| !c.is_control() && *c != '"' && *c != '\\')
            .collect();
        // Never let the browser render mail content on our origin.
        let disposition = format!(
            "attachment; filename=\"{}\"; filename*=UTF-8''{}",
            name.replace(|c: char| !c.is_ascii(), "_"),
            percent_encode(&name)
        );
        let mut response = part.body.into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        if let Ok(value) = HeaderValue::from_str(&disposition) {
            headers.insert(header::CONTENT_DISPOSITION, value);
        }
        Ok(response)
    })
    .await
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[derive(Deserialize)]
struct FlagsRequest {
    folder: String,
    uids: Vec<u32>,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

const SETTABLE_FLAGS: [&str; 5] = ["\\Seen", "\\Flagged", "\\Answered", "\\Draft", "\\Deleted"];

async fn flags(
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
                    .map_err(mailbox_error)?;
            }
        }
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

#[derive(Deserialize)]
struct MoveRequest {
    folder: String,
    uids: Vec<u32>,
    to: Option<String>,
}

/// Move with auto-learn, like IMAP MOVE: into Junk trains spam, out of Junk ham.
fn move_and_learn(
    mailbox: &mut UserMailbox,
    learner: Option<&crate::spam_learn::Learner>,
    from: &str,
    uids: &[u32],
    to: &str,
) -> Result<Vec<u32>, MailboxError> {
    let class = learner.and_then(|_| crate::spam_learn::learn_class(from, to));
    let mut bodies = Vec::new();
    if let (Some(spam), Some(snapshot)) = (class, mailbox.snapshot(from)?) {
        for mut message in snapshot
            .messages
            .into_iter()
            .filter(|m| uids.contains(&m.uid))
        {
            if mailbox.load_body(from, &mut message).is_ok() {
                bodies.push((spam, message.raw));
            }
        }
    }
    let moved = mailbox.copy(from, uids, to, true)?;
    if let Some(learner) = learner {
        for (spam, raw) in bodies {
            learner.offer(spam, &raw);
        }
    }
    Ok(moved)
}

async fn move_messages(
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
        let moved = move_and_learn(
            &mut mailbox,
            learner.as_ref(),
            &request.folder,
            &request.uids,
            &to,
        )
        .map_err(mailbox_error)?;
        Ok(Json(json!({ "moved": moved.len() })).into_response())
    })
    .await
}

async fn delete(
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
        let in_trash = request.folder.eq_ignore_ascii_case("Trash");
        let trash_exists = mailbox.snapshot("Trash").map_err(mailbox_error)?.is_some();
        if !in_trash && trash_exists {
            let moved = move_and_learn(
                &mut mailbox,
                learner.as_ref(),
                &request.folder,
                &request.uids,
                "Trash",
            )
            .map_err(mailbox_error)?;
            return Ok(Json(json!({ "deleted": moved.len() })).into_response());
        }
        for uid in &request.uids {
            mailbox
                .store_flags(
                    &request.folder,
                    *uid,
                    &FlagUpdate {
                        mode: StoreMode::Add,
                        flags: vec!["\\Deleted".into()],
                    },
                )
                .map_err(mailbox_error)?;
        }
        let removed = mailbox
            .expunge(&request.folder, &request.uids)
            .map_err(mailbox_error)?;
        Ok(Json(json!({ "deleted": removed.len() })).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct Upload {
    name: String,
    #[serde(rename = "type")]
    content_type: Option<String>,
    /// Base64 file content.
    data: String,
}

#[derive(Deserialize)]
struct SendRequest {
    #[serde(default)]
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    #[serde(default)]
    bcc: Vec<String>,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    text: String,
    in_reply_to: Option<String>,
    references: Option<String>,
    #[serde(default)]
    attachments: Vec<Upload>,
    /// Send as one of the user's identities (default: the mailbox address).
    from: Option<String>,
}

const MAX_RECIPIENTS: usize = 100;
// Base64 grows attachments by ~37 %, so 35 MiB stays inside the 50 MiB message limit.
const MAX_ATTACHMENT_BYTES: usize = 35 * 1024 * 1024;

fn valid_address(address: &str) -> bool {
    let address = address.trim();
    address.len() <= 320
        && address.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && domain.contains('.') && !domain.starts_with('.')
        })
        && !address.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';' | '"')
        })
}

/// One header line value: no CR/LF (header injection), bounded.
fn clean_header(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(998)
        .collect()
}

/// RFC 2047 for non-ASCII header text.
fn encode_header(value: &str) -> String {
    let value = clean_header(value);
    if value.is_ascii() {
        return value;
    }
    use base64::Engine as _;
    // Short encoded words keep lines under the limit.
    let mut out = Vec::new();
    let mut chunk = String::new();
    for c in value.chars() {
        if chunk.len() + c.len_utf8() > 45 {
            out.push(format!(
                "=?UTF-8?B?{}?=",
                base64::engine::general_purpose::STANDARD.encode(chunk.as_bytes())
            ));
            chunk.clear();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        out.push(format!(
            "=?UTF-8?B?{}?=",
            base64::engine::general_purpose::STANDARD.encode(chunk.as_bytes())
        ));
    }
    out.join("\r\n ")
}

fn random_token() -> String {
    let mut raw = [0u8; 16];
    let _ = rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut raw);
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

fn base64_lines(bytes: &[u8]) -> String {
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 76 * 2 + 2);
    for line in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(line).unwrap_or(""));
        out.push_str("\r\n");
    }
    out
}

/// Build the RFC 5322 message; returns it with its envelope recipients.
fn compose(
    from: &str,
    request: &SendRequest,
    now: u64,
) -> Result<(Vec<u8>, Vec<String>), &'static str> {
    use base64::Engine as _;
    let recipients: Vec<String> = request
        .to
        .iter()
        .chain(&request.cc)
        .chain(&request.bcc)
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| !a.is_empty())
        .collect();
    if recipients.len() > MAX_RECIPIENTS || recipients.iter().any(|a| !valid_address(a)) {
        return Err("check the recipient addresses");
    }
    let domain = from
        .rsplit_once('@')
        .map_or("localhost", |(_, d)| d.trim_end_matches('>'));
    let mut head = String::new();
    head.push_str(&format!("From: {from}\r\n"));
    if !request.to.is_empty() {
        head.push_str(&format!("To: {}\r\n", clean_header(&request.to.join(", "))));
    }
    if !request.cc.is_empty() {
        head.push_str(&format!("Cc: {}\r\n", clean_header(&request.cc.join(", "))));
    }
    head.push_str(&format!("Subject: {}\r\n", encode_header(&request.subject)));
    head.push_str(&format!(
        "Date: {}\r\n",
        crate::queue_dsn::rfc5322_date(now)
    ));
    head.push_str(&format!("Message-ID: <{}@{domain}>\r\n", random_token()));
    for (name, value) in [
        ("In-Reply-To", &request.in_reply_to),
        ("References", &request.references),
    ] {
        if let Some(value) = value.as_deref().map(clean_header).filter(|v| !v.is_empty()) {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("MIME-Version: 1.0\r\nUser-Agent: Rmail Web\r\n");
    let text = request.text.replace("\r\n", "\n").replace('\n', "\r\n");
    let text_part = format!(
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
        base64_lines(text.as_bytes())
    );
    let mut message = head.into_bytes();
    if request.attachments.is_empty() {
        message.extend_from_slice(text_part.as_bytes());
        return Ok((message, recipients));
    }
    let boundary = format!("=_rmail_{}", random_token());
    message.extend_from_slice(
        format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n{text_part}")
            .as_bytes(),
    );
    let mut total = 0usize;
    for upload in &request.attachments {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(upload.data.as_bytes())
            .map_err(|_| "an attachment could not be read")?;
        total = total.saturating_add(bytes.len());
        if total > MAX_ATTACHMENT_BYTES {
            return Err("attachments are larger than 35 MB");
        }
        let name: String = clean_header(&upload.name)
            .chars()
            .filter(|c| !matches!(c, '"' | '\\' | '/'))
            .collect();
        let media_type = upload
            .content_type
            .as_deref()
            .filter(|t| {
                t.len() <= 100
                    && t.contains('/')
                    && t.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "/.+-".contains(c))
            })
            .unwrap_or("application/octet-stream");
        message.extend_from_slice(
            format!(
                "\r\n--{boundary}\r\nContent-Type: {media_type}; name=\"{0}\"\r\n\
Content-Disposition: attachment; filename=\"{0}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{1}",
                encode_header(&name),
                base64_lines(&bytes)
            )
            .as_bytes(),
        );
    }
    message.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Ok((message, recipients))
}

/// Store a copy in `folder` (created if missing) with `flags` letters.
pub(crate) fn file_copy(
    mailbox_root: &std::path::Path,
    folder: &str,
    message: &[u8],
    flags: &[char],
) -> Result<(), MailboxError> {
    let path = mailbox_root.join(format!(".{folder}"));
    let maildir = if path.is_dir() {
        crate::maildir::Maildir::open(&path)
    } else {
        crate::maildir::Maildir::create(&path)
    }
    .map_err(|_| MailboxError::Unavailable)?;
    let limits = crate::maildir::MaildirLimits::default();
    let entry = maildir
        .deliver(message, limits)
        .map_err(|_| MailboxError::Limit)?;
    maildir
        .set_flags(&entry, flags, limits)
        .map_err(|_| MailboxError::Unavailable)?;
    Ok(())
}

impl WebmailState {
    fn maildir_root(&self, address: &str) -> Option<PathBuf> {
        let (user, domain) = address.split_once('@')?;
        crate::user_mailbox::user_maildir_path(
            &self.mail_root,
            &AuthenticatedUser {
                username: user.to_owned(),
                domain: Some(domain.to_owned()),
            },
        )
        .ok()
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

async fn send(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<SendRequest>,
) -> Response {
    let Some((address, grant)) = state.users.session_grant(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some((services, runtime)) = state.submit.get().cloned() else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "sending is not configured");
    };
    if request.to.is_empty() && request.cc.is_empty() && request.bcc.is_empty() {
        return reply(StatusCode::BAD_REQUEST, "add at least one recipient");
    }
    // The chosen identity must be the user's; submission re-checks send-as.
    let mut sender = address.clone();
    if let (Some(chosen), Some(pool)) = (request.from.as_deref(), &state.pool) {
        let chosen = chosen.trim().to_ascii_lowercase();
        if !identity_list(pool, &address).await.contains(&chosen) {
            return reply(StatusCode::FORBIDDEN, "you cannot send as that address");
        }
        sender = chosen;
    }
    let prefs = match &state.pool {
        Some(pool) => load_prefs(pool, &address).await,
        None => Prefs::default(),
    };
    let from = if prefs.display_name.trim().is_empty() {
        sender.clone()
    } else {
        format!("{} <{sender}>", encode_header(prefs.display_name.trim()))
    };
    let (message, recipients) = match compose(&from, &request, now_secs()) {
        Ok((message, recipients)) => match autocrypt_header(&sender, &prefs.pgp_public_key) {
            // Only the mailbox's own key: never advertise it for an alias.
            Some(header) if sender == address => {
                let mut with_key = header.into_bytes();
                with_key.extend_from_slice(&message);
                (with_key, recipients)
            }
            _ => (message, recipients),
        },
        Err(problem) => return reply(StatusCode::BAD_REQUEST, problem),
    };
    let root = state.maildir_root(&address);
    blocking(move || {
        services
            .submit_as(runtime, grant, &sender, &recipients, &message)
            .map_err(|failure| {
                let status = if failure.code >= 500 {
                    StatusCode::UNPROCESSABLE_ENTITY
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                reply(status, &failure.text)
            })?;
        // The mail is queued; a failed Sent copy must not report failure.
        if let Some(root) = root
            && file_copy(&root, "Sent", &message, &['S']).is_err()
        {
            eprintln!("webmail: could not file the Sent copy");
        }
        Ok(Json(json!({ "sent": true })).into_response())
    })
    .await
}

async fn draft(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<SendRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let (message, _) = match compose(&address, &request, now_secs()) {
        Ok(built) => built,
        Err(problem) => return reply(StatusCode::BAD_REQUEST, problem),
    };
    let Some(root) = state.maildir_root(&address) else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "mailbox unavailable");
    };
    blocking(move || {
        file_copy(&root, "Drafts", &message, &['D', 'S']).map_err(mailbox_error)?;
        Ok(Json(json!({ "saved": true })).into_response())
    })
    .await
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
struct Prefs {
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    signature: String,
    /// ASCII-armored OpenPGP public key, sent as an Autocrypt header.
    #[serde(default)]
    pgp_public_key: String,
}

/// Base64 key data of an armored OpenPGP public key, or `None`.
fn pgp_keydata(armored: &str) -> Option<String> {
    use base64::Engine as _;
    let mut lines = armored.lines().map(str::trim);
    lines.find(|l| *l == "-----BEGIN PGP PUBLIC KEY BLOCK-----")?;
    let mut data = String::new();
    let mut in_headers = true;
    for line in lines {
        if line.starts_with("-----END PGP PUBLIC KEY BLOCK-----") {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&data)
                .ok()?;
            // First packet must be a public key (tag 6, old or new format).
            let tag = bytes.first().map(|b| {
                if b & 0x40 != 0 {
                    b & 0x3f
                } else {
                    (b >> 2) & 0x0f
                }
            });
            return (tag == Some(6)).then_some(data);
        }
        if in_headers {
            if line.is_empty() {
                in_headers = false;
            } else if !line.contains(": ") {
                in_headers = false;
                data.push_str(line);
            }
            continue;
        }
        if line.starts_with('=') {
            continue; // CRC24 checksum
        }
        data.push_str(line);
    }
    None
}

/// `Autocrypt` header (RFC-like Level 1) carrying the sender's key, folded.
fn autocrypt_header(address: &str, armored: &str) -> Option<String> {
    let keydata = pgp_keydata(armored)?;
    let mut header = format!("Autocrypt: addr={address}; prefer-encrypt=mutual; keydata=");
    for chunk in keydata.as_bytes().chunks(76) {
        header.push_str("\r\n ");
        header.push_str(std::str::from_utf8(chunk).ok()?);
    }
    header.push_str("\r\n");
    Some(header)
}

/// Signed / encrypted state of a message (not verified or decrypted here).
fn security_of(message: &[u8]) -> Option<&'static str> {
    let (head, body) = crate::mime::split(message);
    let fields = crate::mime::header_fields(head);
    let content_type = crate::mime::header(&fields, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let protocol = crate::mime::parameter(&content_type, "protocol").unwrap_or_default();
    if content_type.starts_with("multipart/encrypted") {
        return Some("pgp-encrypted");
    }
    if content_type.starts_with("multipart/signed") {
        return Some(if protocol.contains("pgp") {
            "pgp-signed"
        } else {
            "smime-signed"
        });
    }
    if content_type.starts_with("application/pkcs7-mime")
        || content_type.starts_with("application/x-pkcs7-mime")
    {
        let kind = crate::mime::parameter(&content_type, "smime-type").unwrap_or_default();
        return Some(if kind.contains("signed") {
            "smime-signed"
        } else {
            "smime-encrypted"
        });
    }
    let start = &body[..body.len().min(64 * 1024)];
    let text = String::from_utf8_lossy(start);
    if text.contains("-----BEGIN PGP MESSAGE-----") {
        return Some("pgp-encrypted");
    }
    if text.contains("-----BEGIN PGP SIGNED MESSAGE-----") {
        return Some("pgp-signed");
    }
    None
}

fn prefs_key(address: &str) -> String {
    format!("user-prefs:{}", address.to_ascii_lowercase())
}

async fn load_prefs(pool: &sqlx::PgPool, address: &str) -> Prefs {
    sqlx::query_scalar::<_, serde_json::Value>(
        "SELECT value FROM rmail.server_settings WHERE key = $1",
    )
    .bind(prefs_key(address))
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .and_then(|v| serde_json::from_value(v).ok())
    .unwrap_or_default()
}

async fn get_prefs(State(state): State<Arc<WebmailState>>, headers: HeaderMap) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = &state.pool else {
        return Json(Prefs::default()).into_response();
    };
    Json(load_prefs(pool, &address).await).into_response()
}

async fn put_prefs(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(prefs): Json<Prefs>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = &state.pool else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    };
    if prefs.display_name.len() > 120
        || prefs
            .display_name
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '"'))
        || prefs.signature.len() > 4000
    {
        return reply(StatusCode::BAD_REQUEST, "check the name and signature");
    }
    if !prefs.pgp_public_key.trim().is_empty()
        && (prefs.pgp_public_key.len() > 32 * 1024 || pgp_keydata(&prefs.pgp_public_key).is_none())
    {
        return reply(
            StatusCode::BAD_REQUEST,
            "paste an ASCII-armored PGP public key (BEGIN PGP PUBLIC KEY BLOCK)",
        );
    }
    let value = serde_json::to_value(&prefs).unwrap_or_default();
    match sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(prefs_key(&address))
    .bind(value)
    .execute(pool)
    .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable"),
    }
}

/// The mailbox address plus forward-only aliases (groups) that deliver to it.
async fn identity_list(pool: &sqlx::PgPool, address: &str) -> Vec<String> {
    let mut list = vec![address.to_owned()];
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT address, redirect_to FROM rmail.admin_mailbox_list(NULL) WHERE redirect_only",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    for (alias, targets) in rows {
        let delivers_here = targets
            .unwrap_or_default()
            .split(',')
            .any(|t| t.trim().eq_ignore_ascii_case(address));
        if delivers_here && !list.contains(&alias) {
            list.push(alias);
        }
    }
    list
}

async fn identities(State(state): State<Arc<WebmailState>>, headers: HeaderMap) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let list = match &state.pool {
        Some(pool) => identity_list(pool, &address).await,
        None => vec![address],
    };
    Json(json!({ "identities": list })).into_response()
}

#[derive(Deserialize)]
struct PasswordChange {
    current: String,
    new: String,
}

async fn change_password(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    client: Option<axum::extract::Extension<crate::http_guard::ClientAddr>>,
    Json(change): Json<PasswordChange>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = state.pool.clone() else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "password changes are unavailable",
        );
    };
    let current = zeroize::Zeroizing::new(change.current.into_bytes());
    let new = zeroize::Zeroizing::new(change.new.into_bytes());
    if let Err(problem) = crate::admin_users::check_new_password(&new) {
        return reply(StatusCode::BAD_REQUEST, problem);
    }
    // A stolen session must not become a password-guessing oracle: the
    // current-password check shares the sign-in failure budget.
    let throttle = state.users.throttle();
    let keys = crate::failure_throttle::LoginKeys::new(
        client.map(|axum::extract::Extension(addr)| addr.0),
        &address,
    );
    if throttle
        .reserve_login(&keys, crate::failure_throttle::now_ms())
        .is_err()
    {
        return reply(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts, try again later",
        );
    }
    match state
        .users
        .authenticator()
        .authenticate_grant(&address, &current)
        .await
    {
        Ok(Some(_)) => throttle.succeed_login(&keys),
        Ok(None) | Err(crate::smtp_auth::SmtpAuthError::InvalidInput) => {
            return reply(StatusCode::FORBIDDEN, "the current password is wrong");
        }
        Err(_) => {
            throttle.release_login(&keys);
            return reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "password check unavailable",
            );
        }
    }
    let hash_input = new.clone();
    let hash =
        match tokio::task::spawn_blocking(move || crate::admin_users::hash_password(&hash_input))
            .await
        {
            Ok(Ok(hash)) => hash,
            _ => return reply(StatusCode::SERVICE_UNAVAILABLE, "password change failed"),
        };
    // The same narrow function the admin center uses; the 0029 trigger also
    // ends imported WebAuthn session passwords.
    match sqlx::query("SELECT rmail.admin_mailbox_upsert($1, NULL, $2, NULL, NULL, NULL, NULL)")
        .bind(&address)
        .bind(hash)
        .execute(&pool)
        .await
    {
        Ok(_) => {
            // Other sessions end now; this one continues with a grant for
            // the new password (or ends at its next re-check without one).
            let grant = state
                .users
                .authenticator()
                .authenticate_grant(&address, &new)
                .await
                .ok()
                .flatten();
            state.users.password_changed(&headers, grant);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "password change failed"),
    }
}

/// Marks a script written from these settings (and carries them back).
const SETTINGS_MARKER: &str = "# rmail-settings: ";

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
struct Vacation {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    message: String,
    #[serde(default = "default_days")]
    days: u64,
}

fn default_days() -> u64 {
    7
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
struct InboxRule {
    /// `from`, `to` or `subject`.
    field: String,
    contains: String,
    /// `move`, `delete` or `forward`.
    action: String,
    #[serde(default)]
    target: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
struct MailSettings {
    #[serde(default)]
    vacation: Vacation,
    #[serde(default)]
    rules: Vec<InboxRule>,
}

fn sieve_string(value: &str) -> String {
    let escaped: String = value
        .chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// The Sieve script for `settings`, or the reason it cannot be built.
fn settings_script(settings: &MailSettings) -> Result<Option<String>, &'static str> {
    if settings.rules.len() > 50 {
        return Err("at most 50 rules");
    }
    let mut body = String::new();
    let mut fileinto = false;
    for rule in &settings.rules {
        let needle = rule.contains.trim();
        if needle.is_empty() || needle.len() > 200 {
            return Err("every rule needs a text to look for");
        }
        let test = match rule.field.as_str() {
            "from" => format!("address :contains \"from\" {}", sieve_string(needle)),
            "to" => format!(
                "address :contains [\"to\", \"cc\"] {}",
                sieve_string(needle)
            ),
            "subject" => format!("header :contains \"subject\" {}", sieve_string(needle)),
            _ => return Err("unknown rule condition"),
        };
        let target = rule.target.trim();
        let action = match rule.action.as_str() {
            "move"
                if !target.is_empty() && target.len() <= 128 && !target.contains(['/', '\\']) =>
            {
                fileinto = true;
                format!("fileinto {}; stop;", sieve_string(target))
            }
            "delete" => "discard; stop;".to_owned(),
            "forward" if valid_address(target) => format!("redirect {};", sieve_string(target)),
            _ => return Err("check the rule actions and targets"),
        };
        body.push_str(&format!("if {test} {{ {action} }}\n"));
    }
    let vacation = &settings.vacation;
    if vacation.enabled {
        let message = vacation.message.trim();
        if message.is_empty() || message.len() > 8000 {
            return Err("write an out-of-office message");
        }
        let subject = vacation.subject.trim();
        let subject = if subject.is_empty() {
            String::new()
        } else {
            format!(":subject {} ", sieve_string(subject))
        };
        body.push_str(&format!(
            "vacation :days {} {subject}{};\n",
            vacation.days.clamp(1, 30),
            sieve_string(message)
        ));
    }
    if body.is_empty() {
        return Ok(None);
    }
    let mut extensions = Vec::new();
    if fileinto {
        extensions.push("\"fileinto\"");
    }
    if vacation.enabled {
        extensions.push("\"vacation\"");
    }
    let json = serde_json::to_string(settings).map_err(|_| "settings cannot be stored")?;
    let mut script = format!("{SETTINGS_MARKER}{json}\n");
    if !extensions.is_empty() {
        script.push_str(&format!("require [{}];\n", extensions.join(", ")));
    }
    script.push_str(&body);
    Ok(Some(script))
}

/// Settings stored in a script we wrote; `None` for a hand-written script.
fn settings_of(script: &str) -> Option<MailSettings> {
    let json = script.lines().next()?.strip_prefix(SETTINGS_MARKER)?;
    serde_json::from_str(json).ok()
}

async fn get_settings(State(state): State<Arc<WebmailState>>, headers: HeaderMap) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(sieve) = state.sieve.clone() else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "mail rules are not configured",
        );
    };
    blocking(move || {
        let script = sieve
            .read(&address)
            .map_err(|_| reply(StatusCode::SERVICE_UNAVAILABLE, "mail rules unavailable"))?;
        let (settings, custom) = match script.as_deref() {
            None => (MailSettings::default(), false),
            Some(text) => match settings_of(text) {
                Some(settings) => (settings, false),
                None => (MailSettings::default(), true),
            },
        };
        Ok(Json(json!({
            "vacation": settings.vacation,
            "rules": settings.rules,
            "custom_script": custom,
        }))
        .into_response())
    })
    .await
}

async fn put_settings(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(settings): Json<MailSettings>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(sieve) = state.sieve.clone() else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "mail rules are not configured",
        );
    };
    let script = match settings_script(&settings) {
        Ok(script) => script,
        Err(problem) => return reply(StatusCode::BAD_REQUEST, problem),
    };
    blocking(move || {
        let result = match script {
            Some(text) => sieve.write(&address, &text),
            None => sieve.remove(&address),
        };
        result.map_err(|_| {
            reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "mail rules could not be saved",
            )
        })?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maildir::{Maildir, MaildirLimits};

    #[test]
    fn pgp_keys_autocrypt_and_security_detection() {
        // Old-format packet header 0x99 = public key (tag 6).
        let armored = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: test\n\nmQABBA==\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n";
        assert_eq!(pgp_keydata(armored).as_deref(), Some("mQABBA=="));
        assert!(pgp_keydata("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nlQABBA==\n-----END PGP PUBLIC KEY BLOCK-----").is_none(), "secret key refused");
        assert!(pgp_keydata("not a key").is_none());
        let header = autocrypt_header("ann@example.test", armored).unwrap();
        assert!(header.starts_with(
            "Autocrypt: addr=ann@example.test; prefer-encrypt=mutual; keydata=\r\n mQABBA==\r\n"
        ));
        assert_eq!(
            security_of(b"Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=x\r\n\r\n"),
            Some("pgp-signed")
        );
        assert_eq!(
            security_of(
                b"Content-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n\r\nMIA"
            ),
            Some("smime-encrypted")
        );
        assert_eq!(
            security_of(b"Subject: x\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n"),
            Some("pgp-encrypted")
        );
        assert_eq!(security_of(b"Subject: x\r\n\r\nhello"), None);
    }
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn setup() -> (tempfile::TempDir, Router, String, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let mail_root = dir.path().join("mail");
        let maildir_path = mail_root.join("example.test").join("alice").join("Maildir");
        let inbox = Maildir::create(&maildir_path).unwrap();
        Maildir::create(maildir_path.join(".Junk")).unwrap();
        Maildir::create(maildir_path.join(".Trash")).unwrap();
        inbox
            .deliver(
                b"From: Bob <bob@example.org>\r\nSubject: First\r\nDate: Mon, 9 Nov 2026 10:00:00 +0000\r\n\r\nHello Alice\r\n",
                MaildirLimits::default(),
            )
            .unwrap();
        inbox
            .deliver(
                b"From: =?UTF-8?Q?J=C3=BCrgen?= <j@example.org>\r\nSubject: Invoice\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSee attached.\r\n\
--b\r\nContent-Type: application/pdf; name=\"inv.pdf\"\r\n\
Content-Disposition: attachment; filename=\"inv.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b--\r\n",
                MaildirLimits::default(),
            )
            .unwrap();
        let queue = Arc::new(
            crate::alias_forward::QueueForwarder::new(
                crate::queue_spool::QueueSpool::create(dir.path().join("queue")).unwrap(),
                crate::queue_spool::QueuePolicy::default(),
            )
            .unwrap(),
        );
        let users = Arc::new(UserQuarantineState::new(
            Arc::new(
                crate::quarantine_store::QuarantineStore::open(&dir.path().join("q"), queue)
                    .unwrap(),
            ),
            crate::smtp_auth::SmtpAuthenticator::new(
                "postgres://u:p@127.0.0.1:1/x",
                crate::smtp_auth::SmtpAuthPolicy::default(),
            )
            .unwrap(),
            crate::submit::default_throttle(),
        ));
        let token = users.session_for_test("alice@example.test");
        let router = Arc::new(WebmailState::new(users, mail_root, None)).router();
        (dir, router, token, maildir_path)
    }

    async fn call(
        router: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Option<&str>,
    ) -> (StatusCode, Vec<u8>, HeaderMap) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let request = builder
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_owned())))
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec();
        (status, bytes, headers)
    }

    fn json_of(bytes: &[u8]) -> Value {
        serde_json::from_slice(bytes).unwrap()
    }

    #[test]
    fn settings_become_a_valid_round_tripping_script() {
        let settings: MailSettings = serde_json::from_str(
            r#"{"vacation":{"enabled":true,"subject":"Away \"now\"","message":"Back on Monday.\nRegards","days":5},
                "rules":[{"field":"from","contains":"boss@example.org","action":"move","target":"Important"},
                         {"field":"subject","contains":"[spam]","action":"delete"}]}"#,
        )
        .unwrap();
        let script = settings_script(&settings).unwrap().unwrap();
        assert_eq!(settings_of(&script), Some(settings));
        // The text must parse and be executable by the delivery interpreter.
        let parsed = crate::sieve::Validator::new(crate::sieve::Limits::default())
            .unwrap()
            .validate(script.as_bytes())
            .unwrap();
        crate::sieve_exec::check_supported(&parsed).unwrap();
        assert!(settings_of("keep;").is_none());
        assert_eq!(settings_script(&MailSettings::default()).unwrap(), None);
        let bad: MailSettings = serde_json::from_str(
            r#"{"rules":[{"field":"from","contains":"x","action":"forward","target":"nope"}]}"#,
        )
        .unwrap();
        assert!(settings_script(&bad).is_err());
    }

    #[test]
    fn compose_builds_safe_mime() {
        let request: SendRequest = serde_json::from_str(
            r#"{"to":["Bob@Example.org"],"bcc":["hidden@example.net"],"subject":"Grüße\r\nBcc: evil@x.test",
                "text":"line1\nline2","attachments":[{"name":"a\"b.txt","type":"text/plain","data":"aGk="}]}"#,
        )
        .unwrap();
        let (message, recipients) = compose("alice@example.test", &request, 0).unwrap();
        let text = String::from_utf8(message).unwrap();
        assert_eq!(recipients, vec!["bob@example.org", "hidden@example.net"]);
        assert!(text.starts_with("From: alice@example.test\r\nTo: Bob@Example.org\r\n"));
        assert!(!text.contains("hidden@example.net"), "Bcc must not appear");
        assert!(!text.contains("\r\nBcc:"), "no header injection");
        assert!(text.contains("Subject: =?UTF-8?B?"));
        assert!(text.contains("filename=\"ab.txt\""));
        let parts = crate::mime::parts(text.as_bytes());
        assert_eq!(parts[0].text(), "line1\r\nline2");
        assert_eq!(parts[1].body, b"hi");
        let subject = crate::mime::header_fields(crate::mime::split(text.as_bytes()).0)
            .into_iter()
            .find(|(k, _)| k == "subject")
            .unwrap()
            .1;
        assert_eq!(crate::mime::decode_words(&subject), "GrüßeBcc: evil@x.test");

        let bad: SendRequest = serde_json::from_str(r#"{"to":["not an address"]}"#).unwrap();
        assert!(compose("alice@example.test", &bad, 0).is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn drafts_are_saved_and_send_needs_configuration() {
        let (_dir, router, token, maildir_path) = setup();
        let token = Some(token.as_str());
        let body = r#"{"to":["bob@example.org"],"subject":"Later","text":"draft"}"#;
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/draft",
            token,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            std::fs::read_dir(maildir_path.join(".Drafts").join("cur"))
                .unwrap()
                .count(),
            1
        );
        // The test session has no grant: sending refuses.
        let (status, _, _) =
            call(&router, "POST", "/api/v1/user/mail/send", token, Some(body)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn read_flag_move_and_delete_through_the_api() {
        let (_dir, router, token, maildir_path) = setup();
        let token = Some(token.as_str());
        let (status, _, _) = call(&router, "GET", "/api/v1/user/mail/folders", None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, body, _) =
            call(&router, "GET", "/api/v1/user/mail/folders", token, None).await;
        assert_eq!(status, StatusCode::OK);
        let folders = json_of(&body);
        assert_eq!(folders["folders"][0]["name"], "INBOX");
        assert_eq!(folders["folders"][0]["total"], 2);
        assert_eq!(folders["folders"][0]["unread"], 2);

        let (_, body, _) = call(
            &router,
            "GET",
            "/api/v1/user/mail/messages?folder=INBOX",
            token,
            None,
        )
        .await;
        let list = json_of(&body);
        assert_eq!(list["total"], 2);
        let invoice = list["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["subject"] == "Invoice")
            .unwrap()
            .clone();
        assert_eq!(invoice["from"], "Jürgen <j@example.org>");
        assert_eq!(invoice["attachments"], true);
        let uid = invoice["uid"].as_u64().unwrap();

        let (status, body, _) = call(
            &router,
            "GET",
            &format!("/api/v1/user/mail/message?folder=INBOX&uid={uid}"),
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let message = json_of(&body);
        assert_eq!(message["text"], "See attached.");
        assert_eq!(message["attachments"][0]["name"], "inv.pdf");
        let index = message["attachments"][0]["index"].as_u64().unwrap();

        let (status, bytes, headers) = call(
            &router,
            "GET",
            &format!("/api/v1/user/mail/attachment?folder=INBOX&uid={uid}&index={index}"),
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, b"hello");
        assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
        assert!(
            headers[header::CONTENT_DISPOSITION]
                .to_str()
                .unwrap()
                .contains("inv.pdf")
        );

        // Opening it marked it read.
        let (_, body, _) = call(&router, "GET", "/api/v1/user/mail/folders", token, None).await;
        assert_eq!(json_of(&body)["folders"][0]["unread"], 1);

        let move_body = format!(r#"{{"folder":"INBOX","uids":[{uid}],"to":"Junk"}}"#);
        let (status, body, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/move",
            token,
            Some(&move_body),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json_of(&body)["moved"], 1);
        assert_eq!(
            std::fs::read_dir(maildir_path.join(".Junk").join("cur"))
                .unwrap()
                .count()
                + std::fs::read_dir(maildir_path.join(".Junk").join("new"))
                    .unwrap()
                    .count(),
            1
        );

        let (_, body, _) = call(
            &router,
            "GET",
            "/api/v1/user/mail/messages?folder=INBOX",
            token,
            None,
        )
        .await;
        let first = json_of(&body)["messages"][0]["uid"].as_u64().unwrap();
        let delete_body = format!(r#"{{"folder":"INBOX","uids":[{first}]}}"#);
        let (status, body, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/delete",
            token,
            Some(&delete_body),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json_of(&body)["deleted"], 1);
        let (_, body, _) = call(
            &router,
            "GET",
            "/api/v1/user/mail/messages?folder=Trash",
            token,
            None,
        )
        .await;
        assert_eq!(json_of(&body)["total"], 1);
        let trashed = json_of(&body)["messages"][0]["uid"].as_u64().unwrap();
        // Deleting inside Trash removes it for good.
        let purge = format!(r#"{{"folder":"Trash","uids":[{trashed}]}}"#);
        let (_, body, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/delete",
            token,
            Some(&purge),
        )
        .await;
        assert_eq!(json_of(&body)["deleted"], 1);
        let (_, body, _) = call(
            &router,
            "GET",
            "/api/v1/user/mail/messages?folder=Trash",
            token,
            None,
        )
        .await;
        assert_eq!(json_of(&body)["total"], 0);

        let bad = r#"{"folder":"INBOX","uids":[1],"add":["$Evil"]}"#;
        let (status, _, _) =
            call(&router, "POST", "/api/v1/user/mail/flags", token, Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}
