//! Webmail API for the `/web/` client, signed in through the user session
//! (`POST /api/v1/user/session`). Mail is read straight from the user's
//! Maildir through the same [`Mailbox`] backend the IMAP server uses.
//!
//! ```text
//! GET  /api/v1/user/mail/folders
//! POST /api/v1/user/mail/folders        {"name"}             create
//! POST /api/v1/user/mail/folders/rename {"from","to"}
//! POST /api/v1/user/mail/folders/delete {"name"}             with its messages
//! POST /api/v1/user/mail/folders/subscribe {"name","subscribed"}  shared with IMAP
//! POST /api/v1/user/mail/folders/empty  {"name"}             Trash and Junk only
//! POST /api/v1/user/mail/folders/policy {"name","archive","archive_days","retention","retention_days"}
//!                                 see crate::folder_policy
//! POST /api/v1/user/mail/folders/read   {"name"}             marks every message read
//! GET  /api/v1/user/mail/messages?folder=INBOX&offset=0&limit=50   newest first, with "thread"
//! GET  /api/v1/user/mail/message?folder=INBOX&uid=7                marks it read;
//!                                 "auth" (own Authentication-Results), "unsubscribe"
//! GET  /api/v1/user/mail/source?folder=INBOX&uid=7  raw message as text (first 5 MB)
//! GET  /api/v1/user/mail/source?folder=INBOX&uid=7&download=true   the whole .eml
//! GET  /api/v1/user/mail/events   text/event-stream: `data: {"folders":[{name,total,unread}]}`
//!                                 for INBOX and subscribed folders whose counts changed
//!                                 (all of them first); `: keepalive` every 25 s
//! GET  /api/v1/user/mail/search?folder=INBOX&q=invoice              headers + small bodies
//! GET  /api/v1/user/mail/search?all=true&q=invoice   every folder; each hit has "folder"
//!                                 q: words, "phrases", from: to: subject: body:
//!                                 has:attachment is:unread is:flagged before:/after:YYYY-MM-DD;
//!                                 -> "terms" (words to highlight), "in_attachment" on hits
//! GET  /api/v1/user/mail/attachment?folder=INBOX&uid=7&index=1     download
//! GET  /api/v1/user/mail/attachments.zip?folder=INBOX&uid=7        all of them as one ZIP
//! POST /api/v1/user/mail/flags   {"folder","uids":[..],"add":[..],"remove":[..]}
//! POST /api/v1/user/mail/move    {"folder","uids":[..],"to":"Archive"}
//!                                 -> {"moved","to","uids":[..]}  uids in "to", for Undo
//! POST /api/v1/user/mail/copy    {"folder","uids":[..],"to":"Archive"}
//! POST /api/v1/user/mail/delete  {"folder","uids":[..]}   to Trash; in Trash: gone
//!                                 -> {"deleted"} plus "to","uids" when moved to Trash
//! POST /api/v1/user/mail/send    {"to":[..],"cc","bcc","subject","text","html",
//!                                 "in_reply_to","references","attachments":[{name,type,data,cid}],
//!                                 "forward":{"folder","uid"}}  adds the original's attachments
//!                                 "send_at": unix time (send later, up to 30 days),
//!                                 "draft_uid": the draft deleted once sent
//! POST /api/v1/user/mail/draft   same body; saved to Drafts -> {"uid"}; "replace_uid"
//!                                 removes the previous autosave
//! GET  /api/v1/user/mail/scheduled          the user's scheduled sends
//! POST /api/v1/user/mail/scheduled/cancel {"id"}  back to Drafts
//! GET  /api/v1/user/mail/settings  {"vacation":{..},"rules":[..],"spam_to_junk",
//!                                   "custom_script":false,"script":".."}
//! PUT  /api/v1/user/mail/settings  out-of-office + inbox rules -> the user's Sieve script
//! POST /api/v1/user/mail/rules/apply {"rule":{..}}  run one rule over the mail
//!                                   already in INBOX (move, copy, delete, keep)
//! PUT  /api/v1/user/mail/sieve     {"script"}  hand-written script; replaces the form's
//! GET/PUT /api/v1/user/mail/prefs   {"display_name","signature","canned":[{name,text}]}
//! GET  /api/v1/user/mail/identities  own address + aliases that deliver to it
//! GET  /api/v1/user/mail/shared      shared mailboxes this user may open
//! POST /api/v1/user/password        {"current","new"}
//! GET  /api/v1/user/app-passwords   own app passwords: id, name, created, last_used
//! POST /api/v1/user/app-passwords   {"name","current"} -> {"id","name","password"} once
//! DELETE /api/v1/user/app-passwords/{id}
//!                                 app passwords sign in mail clients (IMAP, SMTP, DAV,
//!                                 ActiveSync), never the webmail; creating one needs the
//!                                 account password, like a password change
//! GET  /api/v1/user/mail/invite?folder=INBOX&uid=7   the invitation in a message
//! POST /api/v1/user/mail/invite  {"folder","uid","partstat"}  ACCEPTED|TENTATIVE|DECLINED:
//!                                 iTIP REPLY to the organiser, event to the calendar
//! ```
//! Shared mailboxes: with `X-Rmail-Mailbox: <address>` the read routes
//! (folders, message list, message, search, source, attachments) open that
//! mailbox instead, when an admin shared it with the signed-in user
//! (`rmail.mailbox_shares`). Every other route refuses the header: shared
//! access is read-only and never sends as the shared address.
//! Sending goes through [`crate::submit::SubmitServices::submit_as`] with the
//! session's authentication grant: the same sender rules, sending limits,
//! outbound mail flow rules and DKIM as SMTP submission. A copy goes to Sent.
//! `html` from the rich editor is reduced to an allowlist ([`sanitize_html`])
//! before it is sent or saved. A scheduled send is submitted (checked,
//! counted, signed) at once and held in the queue until its time.
//! shortcut: per-login home overrides (`identity_userdb.home`) are not applied
//! here; webmail reads `<mail-root>/<domain>/<user>/Maildir` like delivery
//! does without overrides. Wire HomeLookup in when overrides are in use.

// Handlers return axum's `Response` as the error: it is the refusal to send.
#![allow(clippy::result_large_err)]

use std::collections::BTreeMap;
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
    /// CalDAV data root: answered invitations go to the default calendar.
    dav_root: Option<PathBuf>,
    /// authserv-id of the MX's own `Authentication-Results`; only those are
    /// shown as the sender check.
    authserv: Option<String>,
    /// The outbound queue, for the user's scheduled sends (list and cancel).
    queue: std::sync::OnceLock<crate::queue_spool::QueueSpool>,
    /// Each search may read up to SEARCH_TOTAL_BYTES: how many run at once,
    /// server-wide and per account.
    searches: BodySlots,
    /// Accounts with an open change stream (`mail/events`), one entry each.
    event_streams: std::sync::Mutex<Vec<String>>,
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
            dav_root: None,
            authserv: None,
            queue: std::sync::OnceLock::new(),
            searches: BodySlots::new(4, 1),
            event_streams: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Show the sender check from the MX's own `Authentication-Results`.
    pub fn with_authserv(mut self, authserv_id: Option<String>) -> Self {
        self.authserv = authserv_id;
        self
    }

    /// Enable answering calendar invitations ([`crate::itip`]).
    pub fn with_dav_root(mut self, dav_root: PathBuf) -> Self {
        self.dav_root = Some(dav_root);
        self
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

    /// List and cancel scheduled sends in the outbound queue `spool`.
    pub fn enable_scheduled(&self, spool: crate::queue_spool::QueueSpool) {
        let _ = self.queue.set(spool);
    }

    pub fn router(self: Arc<Self>) -> Router {
        // Send and draft share one set of large-body slots per router.
        let slots = Arc::new(BodySlots::new(LARGE_BODY_PERMITS, LARGE_BODY_PER_USER));
        Router::new()
            .route(
                "/api/v1/user/mail/folders",
                get(folders).post(create_folder),
            )
            .route("/api/v1/user/mail/folders/rename", post(rename_folder))
            .route("/api/v1/user/mail/folders/delete", post(delete_folder))
            .route(
                "/api/v1/user/mail/folders/subscribe",
                post(subscribe_folder),
            )
            .route("/api/v1/user/mail/folders/empty", post(empty_folder))
            .route("/api/v1/user/mail/folders/policy", post(set_folder_policy))
            .route("/api/v1/user/mail/folders/read", post(read_folder))
            .route("/api/v1/user/mail/messages", get(messages))
            .route("/api/v1/user/mail/message", get(message))
            .route("/api/v1/user/mail/search", get(search))
            .route("/api/v1/user/mail/events", get(mail_events))
            .route("/api/v1/user/mail/attachment", get(attachment))
            .route("/api/v1/user/mail/attachments.zip", get(attachments_zip))
            .route("/api/v1/user/mail/source", get(source))
            .route("/api/v1/user/mail/flags", post(flags))
            .route("/api/v1/user/mail/move", post(move_messages))
            .route("/api/v1/user/mail/copy", post(copy_messages))
            .route("/api/v1/user/mail/delete", post(delete))
            .route("/api/v1/user/mail/rules/apply", post(apply_rule))
            .route(
                "/api/v1/user/mail/send",
                large_body(&self.users, &slots, post(send)),
            )
            .route(
                "/api/v1/user/mail/draft",
                large_body(&self.users, &slots, post(draft)),
            )
            .route(
                "/api/v1/user/mail/settings",
                get(get_settings).put(put_settings),
            )
            .route("/api/v1/user/mail/sieve", axum::routing::put(put_sieve))
            .route("/api/v1/user/mail/prefs", get(get_prefs).put(put_prefs))
            .route("/api/v1/user/mail/trusted", post(set_trusted))
            .route("/api/v1/user/mail/styles", post(set_styles))
            .route("/api/v1/user/mail/identities", get(identities))
            .route("/api/v1/user/mail/scheduled", get(scheduled))
            .route("/api/v1/user/mail/scheduled/cancel", post(cancel_scheduled))
            .route("/api/v1/user/password", post(change_password))
            .route(
                "/api/v1/user/app-passwords",
                get(app_passwords).post(add_app_password),
            )
            .route(
                "/api/v1/user/app-passwords/{id}",
                axum::routing::delete(revoke_app_password),
            )
            .route("/api/v1/user/mail/invite", get(invite).post(answer_invite))
            // Only send and draft carry attachments (see `large_body`).
            .layer(axum::extract::DefaultBodyLimit::max(SMALL_BODY_BYTES))
            .route("/api/v1/user/mail/shared", get(shared_mailboxes))
            .route_layer(axum::middleware::from_fn_with_state(
                self.clone(),
                delegation,
            ))
            .route_layer(axum::middleware::from_fn_with_state(
                self.users.clone(),
                crate::user_quarantine::require_session,
            ))
            // Outside the session layer: the reading pane's sandboxed frame
            // cannot send the token; the link's own HMAC authorizes it.
            .route("/api/v1/user/mail/view", get(view))
            .with_state(self)
    }

    /// The signed-in user's mailbox, or the refusal to send.
    fn open(&self, headers: &HeaderMap) -> Result<UserMailbox, Response> {
        let address = self
            .mailbox_address(headers)
            .ok_or_else(|| reply(StatusCode::UNAUTHORIZED, "sign in first"))?;
        self.open_address(&address)
    }

    /// The mailbox this request reads: the shared mailbox [`delegation`]
    /// admitted, otherwise the signed-in user's own.
    fn mailbox_address(&self, headers: &HeaderMap) -> Option<String> {
        let own = self.users.signed_in(headers)?;
        Some(
            headers
                .get(DELEGATE_HEADER)
                .and_then(|value| value.to_str().ok())
                .map_or(own, str::to_owned),
        )
    }

    fn open_address(&self, address: &str) -> Result<UserMailbox, Response> {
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

/// Request header naming a shared mailbox to read instead of the own one.
pub const DELEGATE_HEADER: &str = "x-rmail-mailbox";

/// The only routes (all GET) that may read a shared mailbox.
const DELEGATED_READS: [&str; 7] = [
    "/api/v1/user/mail/folders",
    "/api/v1/user/mail/messages",
    "/api/v1/user/mail/message",
    "/api/v1/user/mail/search",
    "/api/v1/user/mail/source",
    "/api/v1/user/mail/attachment",
    "/api/v1/user/mail/attachments.zip",
];

/// Admit [`DELEGATE_HEADER`] only on [`DELEGATED_READS`] and only for a
/// mailbox shared with the signed-in user; refuse the request otherwise. A
/// header naming the own address is dropped. Handlers trust the header only
/// behind this layer.
async fn delegation(
    State(state): State<Arc<WebmailState>>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Some(value) = request.headers().get(DELEGATE_HEADER) else {
        return next.run(request).await;
    };
    let mailbox = value
        .to_str()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let Some(own) = state.users.signed_in(request.headers()) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if mailbox == own {
        request.headers_mut().remove(DELEGATE_HEADER);
        return next.run(request).await;
    }
    if request.method() != axum::http::Method::GET
        || !DELEGATED_READS.contains(&request.uri().path())
    {
        return reply(StatusCode::FORBIDDEN, "a shared mailbox can only be read");
    }
    let shared = match &state.pool {
        Some(pool) => shared_with(pool, &own)
            .await
            .is_ok_and(|list| list.contains(&mailbox)),
        None => false,
    };
    let Ok(value) = HeaderValue::from_str(&mailbox) else {
        return reply(StatusCode::FORBIDDEN, "this mailbox is not shared with you");
    };
    if !shared {
        return reply(StatusCode::FORBIDDEN, "this mailbox is not shared with you");
    }
    request.headers_mut().insert(DELEGATE_HEADER, value);
    next.run(request).await
}

/// Enabled mailboxes (with storage) shared with `member`.
async fn shared_with(pool: &sqlx::PgPool, member: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT s.mailbox FROM rmail.mailbox_shares s \
         JOIN rmail.identity_recipient_users u ON lower(u.address) = s.mailbox \
         WHERE s.member = $1 AND u.disabled IS NOT TRUE AND u.redirect_only IS NOT TRUE \
         ORDER BY s.mailbox",
    )
    .bind(member)
    .fetch_all(pool)
    .await
}

async fn shared_mailboxes(State(state): State<Arc<WebmailState>>, headers: HeaderMap) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let list = match &state.pool {
        Some(pool) => match shared_with(pool, &address).await {
            Ok(list) => list,
            Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "try again later"),
        },
        None => Vec::new(),
    };
    Json(json!({ "mailboxes": list })).into_response()
}

/// Body cap for every route except send and draft.
const SMALL_BODY_BYTES: usize = 1024 * 1024;
/// Base64 attachments: 25 MiB of files is about 34 MiB of JSON.
const LARGE_BODY_BYTES: usize = 52 * 1024 * 1024;
/// Send/draft requests buffered at once; each holds its body about three
/// times over while the message is composed.
const LARGE_BODY_PERMITS: usize = 8;
/// Large bodies one account may have in flight, so one user cannot take
/// every permit.
const LARGE_BODY_PER_USER: usize = 2;
/// A trickled upload loses its permit after this long, plus its declared
/// size at 64 KiB/s (see `activesync::read_body`).
pub(crate) const BODY_READ_DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);

/// Global plus per-account cap on concurrently buffered large request bodies.
pub(crate) struct BodySlots {
    global: tokio::sync::Semaphore,
    held: std::sync::Mutex<Vec<String>>,
    per_user: usize,
}

/// One held slot; dropping it frees the global permit and the account's share.
pub(crate) struct BodySlot<'a> {
    slots: &'a BodySlots,
    user: String,
    _permit: tokio::sync::SemaphorePermit<'a>,
}

impl BodySlots {
    pub(crate) const fn new(global: usize, per_user: usize) -> Self {
        Self {
            global: tokio::sync::Semaphore::const_new(global),
            held: std::sync::Mutex::new(Vec::new()),
            per_user,
        }
    }

    pub(crate) fn try_acquire(&self, user: &str) -> Option<BodySlot<'_>> {
        let user = user.to_ascii_lowercase();
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if held.iter().filter(|u| **u == user).count() >= self.per_user {
            return None;
        }
        let permit = self.global.try_acquire().ok()?;
        held.push(user.clone());
        Some(BodySlot {
            slots: self,
            user,
            _permit: permit,
        })
    }
}

impl Drop for BodySlot<'_> {
    fn drop(&mut self) {
        let mut held = self
            .slots
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(i) = held.iter().position(|u| *u == self.user) {
            held.swap_remove(i);
        }
    }
}

/// The large body limit plus a global and per-account cap on concurrent
/// large bodies. The slot is taken and the body read (within
/// [`BODY_READ_DEADLINE`]) before the `Json` extractor sees it.
fn large_body(
    users: &Arc<UserQuarantineState>,
    slots: &Arc<BodySlots>,
    route: axum::routing::MethodRouter<Arc<WebmailState>>,
) -> axum::routing::MethodRouter<Arc<WebmailState>> {
    route
        .layer::<_, std::convert::Infallible>(axum::middleware::from_fn_with_state(
            (users.clone(), slots.clone()),
            |State((users, slots)): State<(Arc<UserQuarantineState>, Arc<BodySlots>)>,
             request: axum::extract::Request,
             next: axum::middleware::Next| async move {
                // Never buffer a large body for someone who is not signed in.
                let Some(user) = users.signed_in(request.headers()) else {
                    return reply(StatusCode::UNAUTHORIZED, "sign in first");
                };
                let Some(_slot) = slots.try_acquire(&user) else {
                    return reply(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the server is busy sending other messages; try again",
                    );
                };
                let (parts, body) = request.into_parts();
                let body = match crate::activesync::read_body(
                    &parts.headers,
                    body,
                    LARGE_BODY_BYTES,
                    BODY_READ_DEADLINE,
                )
                .await
                {
                    Ok(body) => body,
                    Err(status) => return reply(status, "the message could not be uploaded"),
                };
                next.run(axum::extract::Request::from_parts(parts, body.into()))
                    .await
            },
        ))
        .layer(axum::extract::DefaultBodyLimit::max(LARGE_BODY_BYTES))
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
        MailboxError::OverQuota => reply(
            StatusCode::INSUFFICIENT_STORAGE,
            "mailbox is full (quota exceeded)",
        ),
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
const EVENT_STREAMS: usize = 200;
const EVENT_STREAMS_PER_USER: usize = 3;
/// How often a stream compares the folders' change tokens.
const EVENT_POLL: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(50)
} else {
    std::time::Duration::from_secs(5)
};
/// A comment line this often keeps proxies from closing a quiet stream.
const EVENT_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(25);
/// Streams end after this long; the reconnect passes the session check
/// (grant re-validation) again.
const EVENT_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(600);
/// Subscribed folders a stream watches besides INBOX.
const EVENT_FOLDERS: usize = 100;

/// One open change stream; dropping it frees the account's share.
struct EventSlot {
    state: Arc<WebmailState>,
    user: String,
}

impl EventSlot {
    fn acquire(state: &Arc<WebmailState>, user: &str) -> Option<Self> {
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
type FolderMarks = BTreeMap<String, (Option<Vec<std::time::SystemTime>>, (usize, usize))>;

struct EventStream {
    slot: EventSlot,
    headers: HeaderMap,
    mailbox: Option<UserMailbox>,
    marks: FolderMarks,
    /// The first check (sent at once) is done; later ones wait EVENT_POLL.
    polled: bool,
    /// Checks in a row whose INBOX could not be read.
    failures: u8,
    last_sent: tokio::time::Instant,
    deadline: tokio::time::Instant,
}

/// A stream ends after this many checks in a row with an unreadable INBOX.
const EVENT_FAILURES: u8 = 3;

/// Folders (INBOX and subscribed ones) whose counts changed since `marks`;
/// counts are only read for a folder whose change token moved. `None` when
/// the INBOX could not be read.
fn changed_counts(mailbox: &UserMailbox, marks: &mut FolderMarks) -> Option<Vec<Value>> {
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
async fn next_event(stream: &mut EventStream) -> Option<String> {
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
async fn mail_events(State(state): State<Arc<WebmailState>>, headers: HeaderMap) -> Response {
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
struct FolderRequest {
    #[serde(default)]
    name: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    subscribed: bool,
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

async fn delete_folder(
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

async fn subscribe_folder(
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
async fn empty_folder(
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

async fn read_folder(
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
    summarize(message).0
}

/// What conversation grouping needs from one message.
#[derive(Debug, Default)]
struct ThreadHeaders {
    id: Option<String>,
    /// In-Reply-To and References message IDs.
    parents: Vec<String>,
    subject: String,
    is_reply: bool,
    /// Lowercased From address and all From/To/Cc addresses.
    from: Option<String>,
    people: Vec<String>,
}

/// The `<...>` message IDs in a header value (bounded).
fn message_ids(value: &str) -> Vec<String> {
    value
        .split('<')
        .skip(1)
        .filter_map(|rest| rest.split_once('>'))
        .map(|(id, _)| id.trim().to_owned())
        .filter(|id| !id.is_empty() && id.len() <= 250)
        .take(50)
        .collect()
}

/// Subject without reply/forward prefixes, lowercased; and whether it had one.
fn base_subject(subject: &str) -> (String, bool) {
    let mut rest = subject.trim();
    let mut prefixed = false;
    loop {
        let lower = rest.to_ascii_lowercase();
        let Some(len) = ["re:", "fw:", "fwd:", "aw:", "wg:"]
            .iter()
            .find(|p| lower.starts_with(*p))
            .map(|p| p.len())
        else {
            break;
        };
        rest = rest[len..].trim_start();
        prefixed = true;
    }
    (rest.to_lowercase(), prefixed)
}

/// For each message, the index of the first (newest, the list is newest
/// first) message of its conversation: linked by Message-ID, In-Reply-To and
/// References; replies without those headers join the newest same-subject
/// message they share a correspondent with (their sender is among its
/// addresses or the other way round; the mailbox `owner` addresses (own
/// address and send-as identities, lowercase) are in every message and do not
/// count), so strangers' mail never merges.
fn thread_groups(items: &[ThreadHeaders], owner: &[String]) -> Vec<usize> {
    fn root(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    fn join(parent: &mut [usize], a: usize, b: usize) {
        let (a, b) = (root(parent, a), root(parent, b));
        parent[a.max(b)] = a.min(b);
    }
    let mut parent: Vec<usize> = (0..items.len()).collect();
    let mut seen: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for (i, item) in items.iter().enumerate() {
        for id in item.id.iter().chain(&item.parents) {
            match seen.get(id.as_str()) {
                Some(&j) => join(&mut parent, i, j),
                None => {
                    seen.insert(id.as_str(), i);
                }
            }
        }
    }
    let knows = |a: &ThreadHeaders, b: &ThreadHeaders| {
        a.from
            .as_ref()
            .is_some_and(|from| !owner.contains(from) && b.people.contains(from))
    };
    for (i, item) in items.iter().enumerate() {
        if !item.is_reply || !item.parents.is_empty() || item.subject.is_empty() {
            continue;
        }
        if let Some(j) = (0..items.len()).find(|&j| {
            j != i
                && items[j].subject == item.subject
                && (knows(item, &items[j]) || knows(&items[j], item))
        }) {
            join(&mut parent, i, j);
        }
    }
    (0..items.len()).map(|i| root(&mut parent, i)).collect()
}

/// Keyword flags (`$Pinned`, labels), without the `\` system flags.
fn keywords(flags: &[String]) -> Vec<&str> {
    flags
        .iter()
        .filter(|flag| !flag.starts_with('\\'))
        .map(String::as_str)
        .collect()
}

/// Keyword the webmail pins messages with; pinned mail lists first.
const PINNED: &str = "$Pinned";

fn summarize(message: &Message) -> (Value, ThreadHeaders) {
    let fields = crate::mime::header_fields(&head_of(message));
    let field = |name: &str| {
        crate::mime::header(&fields, name)
            .map(crate::mime::decode_words)
            .unwrap_or_default()
    };
    let (subject, is_reply) = base_subject(&field("subject"));
    let raw = |name: &str| crate::mime::header(&fields, name).unwrap_or("");
    let mut parents = message_ids(raw("in-reply-to"));
    parents.extend(message_ids(raw("references")));
    let from = crate::activesync::addresses(raw("from")).into_iter().next();
    let mut people = crate::activesync::addresses(raw("from"));
    people.extend(crate::activesync::addresses(raw("to")));
    people.extend(crate::activesync::addresses(raw("cc")));
    let thread = ThreadHeaders {
        id: message_ids(raw("message-id")).into_iter().next(),
        parents,
        subject,
        is_reply,
        from,
        people,
    };
    let content_type = field("content-type").to_ascii_lowercase();
    let value = json!({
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
        "keywords": keywords(&message.flags),
    });
    (value, thread)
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
    let address = state.users.signed_in(&headers).unwrap_or_default();
    let mut owner = match &state.pool {
        Some(pool) => identity_list(pool, &address).await,
        None => vec![address],
    };
    owner.iter_mut().for_each(|a| a.make_ascii_lowercase());
    blocking(move || {
        let snapshot = mailbox
            .snapshot(&folder)
            .map_err(mailbox_error)?
            .ok_or_else(|| mailbox_error(MailboxError::NotFound))?;
        let total = snapshot.messages.len();
        // Newest first with pinned mail ahead, one order for every page, so
        // offsets stay consistent and pinned mail never repeats.
        let (pinned, rest): (Vec<&Message>, Vec<&Message>) = snapshot
            .messages
            .iter()
            .rev()
            .partition(|m| has(&m.flags, PINNED));
        let (mut page, threads): (Vec<Value>, Vec<ThreadHeaders>) = pinned
            .into_iter()
            .chain(rest)
            .skip(offset)
            .take(limit)
            .map(summarize)
            .unzip();
        // shortcut: conversations are grouped within one page, not across
        // the whole folder; the client asks for large pages in that view.
        let groups = thread_groups(&threads, &owner);
        let uids: Vec<Value> = page.iter().map(|m| m["uid"].clone()).collect();
        for (row, group) in page.iter_mut().zip(groups) {
            row["thread"] = uids[group].clone();
        }
        Ok(Json(json!({ "folder": folder, "total": total, "messages": page })).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct SearchQuery {
    folder: Option<String>,
    q: String,
    /// Search every folder (one shared byte budget) instead of `folder`.
    #[serde(default)]
    all: bool,
}

/// Bodies above this size are matched on their headers only.
const SEARCH_BODY_BYTES: u64 = 256 * 1024;
const SEARCH_RESULTS: usize = 200;
/// Message bytes one search may read; past it the hits so far come back
/// with `truncated: true`.
const SEARCH_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

/// Longest query and most terms (words, phrases, operators) one search takes.
const SEARCH_QUERY_BYTES: usize = 500;
const SEARCH_TERMS: usize = 20;

/// A parsed search query: every term must match (AND). Values are lowercase.
#[derive(Debug, Default, PartialEq)]
struct SearchTerms {
    from: Vec<String>,
    /// To or Cc.
    to: Vec<String>,
    subject: Vec<String>,
    /// Message text or text attachments.
    body: Vec<String>,
    /// Plain words and "phrases": headers, text or text attachments.
    words: Vec<String>,
    attachment: bool,
    unread: bool,
    flagged: bool,
    /// Arrival (internal date) on or after this day, Unix seconds UTC.
    after: Option<i64>,
    /// Arrival strictly before this day, Unix seconds UTC.
    before: Option<i64>,
}

/// `from:a to:b subject:"two words" body:x has:attachment is:unread
/// is:flagged before:2026-01-31 after:2026-01-01 plain "a phrase"`;
/// unknown `x:` tokens are plain words.
fn parse_search(q: &str) -> Result<SearchTerms, &'static str> {
    if q.len() > SEARCH_QUERY_BYTES {
        return Err("the search is too long");
    }
    let mut terms = SearchTerms::default();
    let mut rest = q.trim();
    let mut count = 0;
    while !rest.is_empty() {
        // One token: up to whitespace outside double quotes.
        let mut quoted = false;
        let end = rest
            .char_indices()
            .find(|&(_, c)| {
                if c == '"' {
                    quoted = !quoted;
                }
                c.is_whitespace() && !quoted
            })
            .map_or(rest.len(), |(i, _)| i);
        let token = &rest[..end];
        rest = rest[end..].trim_start();
        count += 1;
        if count > SEARCH_TERMS {
            return Err("too many search terms");
        }
        let unquote = |value: &str| value.replace('"', "").trim().to_lowercase();
        let (key, value) = match token.split_once(':') {
            Some((key, value)) if !key.contains('"') => (key.to_ascii_lowercase(), unquote(value)),
            _ => (String::new(), String::new()),
        };
        match (key.as_str(), value.as_str()) {
            ("from", v) if !v.is_empty() => terms.from.push(v.to_owned()),
            ("to", v) if !v.is_empty() => terms.to.push(v.to_owned()),
            ("subject", v) if !v.is_empty() => terms.subject.push(v.to_owned()),
            ("body", v) if !v.is_empty() => terms.body.push(v.to_owned()),
            ("has", "attachment") => terms.attachment = true,
            ("is", "unread") => terms.unread = true,
            ("is", "flagged") => terms.flagged = true,
            ("before" | "after", v) => {
                let day = search_day(v).ok_or("write dates as YYYY-MM-DD")?;
                if key == "before" {
                    terms.before = Some(day);
                } else {
                    terms.after = Some(day);
                }
            }
            _ => {
                let word = unquote(token);
                if !word.is_empty() {
                    terms.words.push(word);
                }
            }
        }
    }
    if terms == SearchTerms::default() {
        return Err("enter what to search for");
    }
    Ok(terms)
}

/// `YYYY-MM-DD` as Unix seconds at 00:00 UTC.
fn search_day(value: &str) -> Option<i64> {
    let mut parts = value.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (y, m, d) = (parts.next()??, parts.next()??, parts.next()??);
    let days = crate::util::days_from_civil(y, m, d);
    // A real calendar day: 2026-02-30 would come back as 2026-03-02.
    let real =
        crate::util::civil_from_days(days) == (y, u32::try_from(m).ok()?, u32::try_from(d).ok()?);
    (value.len() == 10 && real).then_some(days * 86_400)
}

/// IMAP internal date (arrival) as Unix seconds; 0 if unreadable.
fn arrival_secs(internal_date: &str) -> i64 {
    crate::imap::parse_internal_date(internal_date)
        .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

async fn search(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<SearchQuery>,
) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let terms = match parse_search(&query.q) {
        Ok(terms) => terms,
        Err(problem) => return reply(StatusCode::BAD_REQUEST, problem),
    };
    let folder = query.folder.unwrap_or_else(|| "INBOX".into());
    let user = state.users.signed_in(&headers).unwrap_or_default();
    let all = query.all;
    blocking(move || {
        let Some(_slot) = state.searches.try_acquire(&user) else {
            return Err(reply(
                StatusCode::TOO_MANY_REQUESTS,
                "a search is already running; try again in a moment",
            ));
        };
        let (found, truncated) = if all {
            search_all(&mailbox, &terms, SEARCH_TOTAL_BYTES)?
        } else {
            search_folder(&mailbox, &folder, &terms, SEARCH_TOTAL_BYTES)?
        };
        Ok(Json(json!({
            "folder": if all { Value::Null } else { Value::from(folder) },
            "total": found.len(),
            "messages": found,
            "truncated": truncated,
            "terms": terms.words.iter().chain(&terms.body).collect::<Vec<_>>(),
        }))
        .into_response())
    })
    .await
}

/// Hits in every folder, newest first overall, each with its `folder`;
/// one byte budget for all of them.
fn search_all(
    mailbox: &UserMailbox,
    terms: &SearchTerms,
    mut budget: u64,
) -> Result<(Vec<Value>, bool), Response> {
    let mut found = Vec::new();
    let mut truncated = false;
    for entry in mailbox.entries().map_err(mailbox_error)? {
        let (hits, cut) = search_budgeted(mailbox, &entry.name, terms, &mut budget)?;
        found.extend(hits.into_iter().map(|mut hit| {
            hit["folder"] = Value::from(entry.name.clone());
            hit
        }));
        // Every folder is searched (each yields at most SEARCH_RESULTS) so the
        // newest hits win whatever the folder order; only the budget stops early.
        if cut {
            truncated = true;
            break;
        }
    }
    truncated |= found.len() >= SEARCH_RESULTS;
    found.sort_by_key(|hit| {
        std::cmp::Reverse(arrival_secs(hit["internal_date"].as_str().unwrap_or("")))
    });
    found.truncate(SEARCH_RESULTS);
    Ok((found, truncated))
}

/// Newest-first hits for `terms`, and whether `budget` (message bytes
/// read) ran out before the folder was fully searched.
fn search_folder(
    mailbox: &UserMailbox,
    folder: &str,
    terms: &SearchTerms,
    mut budget: u64,
) -> Result<(Vec<Value>, bool), Response> {
    search_budgeted(mailbox, folder, terms, &mut budget)
}

/// [`search_folder`] drawing on a budget shared with other folders. Flags
/// and dates are checked first, then headers; a body is read only for words
/// the headers lack and for `body:` terms.
fn search_budgeted(
    mailbox: &UserMailbox,
    folder: &str,
    terms: &SearchTerms,
    budget: &mut u64,
) -> Result<(Vec<Value>, bool), Response> {
    let snapshot = mailbox
        .snapshot(folder)
        .map_err(mailbox_error)?
        .ok_or_else(|| mailbox_error(MailboxError::NotFound))?;
    let all_in = |wanted: &[String], text: &str| wanted.iter().all(|w| text.contains(w.as_str()));
    let mut found = Vec::new();
    for message in snapshot.messages.iter().rev() {
        if (terms.unread && has(&message.flags, "\\Seen"))
            || (terms.flagged && !has(&message.flags, "\\Flagged"))
        {
            continue;
        }
        if terms.after.is_some() || terms.before.is_some() {
            let at = arrival_secs(&message.internal_date);
            if terms.after.is_some_and(|day| at < day) || terms.before.is_some_and(|day| at >= day)
            {
                continue;
            }
        }
        let head = head_of(message);
        let Some(left) = budget.checked_sub(head.len() as u64) else {
            return Ok((found, true));
        };
        *budget = left;
        let fields = crate::mime::header_fields(&head);
        let field = |name: &str| {
            crate::mime::header(&fields, name)
                .map(crate::mime::decode_words)
                .unwrap_or_default()
                .to_lowercase()
        };
        let (from, subject) = (field("from"), field("subject"));
        let to = format!("{} {}", field("to"), field("cc"));
        if !all_in(&terms.from, &from)
            || !all_in(&terms.to, &to)
            || !all_in(&terms.subject, &subject)
        {
            continue;
        }
        let headers = format!("{from} {to} {subject}");
        let open: Vec<String> = terms
            .words
            .iter()
            .filter(|w| !headers.contains(w.as_str()))
            .chain(&terms.body)
            .cloned()
            .collect();
        let mut in_attachment = false;
        if message.size > SEARCH_BODY_BYTES {
            // shortcut: too large to parse; has:attachment falls back to the
            // top-level type, the row paperclip's own test.
            if !open.is_empty()
                || (terms.attachment && !field("content-type").starts_with("multipart/mixed"))
            {
                continue;
            }
        } else if !open.is_empty() || terms.attachment {
            let Some(left) = budget.checked_sub(message.size) else {
                return Ok((found, true));
            };
            *budget = left;
            let mut full = message.clone();
            if mailbox.load_body(folder, &mut full).is_err() {
                continue;
            }
            let parts = crate::mime::parts(&full.raw);
            // The reading pane's attachment list: what has:attachment means.
            if terms.attachment && !parts.iter().any(listed_attachment) {
                continue;
            }
            let (text, attached) = searchable_text(&parts);
            if !all_in(&open, &text) {
                if !open
                    .iter()
                    .all(|w| text.contains(w.as_str()) || attached.contains(w.as_str()))
                {
                    continue;
                }
                in_attachment = true;
            }
        }
        let mut hit = summary(message);
        if in_attachment {
            hit["in_attachment"] = Value::Bool(true);
        }
        found.push(hit);
        if found.len() >= SEARCH_RESULTS {
            break;
        }
    }
    Ok((found, false))
}

/// Lowercase text of a message's text parts, and of its text attachments
/// (HTML as visible text; a forwarded message's headers and text).
/// shortcut: PDFs and office files are not read (no parser in the tree).
fn searchable_text(parts: &[crate::mime::Part]) -> (String, String) {
    fn attachment_text(part: &crate::mime::Part) -> String {
        if part.media_type == "text/html" {
            crate::sieve_exec::html_text(&part.text())
        } else {
            part.text()
        }
    }
    let (mut text, mut attached) = (String::new(), String::new());
    for part in parts {
        if !part.attachment && part.media_type.starts_with("text/") {
            text.push_str(&attachment_text(part));
            text.push(' ');
        } else if part.media_type == "message/rfc822" {
            let fields = crate::mime::header_fields(crate::mime::split(&part.body).0);
            for name in ["from", "to", "cc", "subject"] {
                if let Some(value) = crate::mime::header(&fields, name) {
                    attached.push_str(&crate::mime::decode_words(value));
                    attached.push(' ');
                }
            }
            for inner in crate::mime::parts(&part.body) {
                if !inner.attachment && inner.media_type.starts_with("text/") {
                    attached.push_str(&attachment_text(&inner));
                    attached.push(' ');
                }
            }
        } else if part.media_type.starts_with("text/") {
            attached.push_str(&attachment_text(part));
            attached.push(' ');
        }
    }
    (text.to_lowercase(), attached.to_lowercase())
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
    let (Some(own), Some(address)) = (
        state.users.signed_in(&headers),
        state.mailbox_address(&headers),
    ) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let mut mailbox = match state.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    // The reader's own trusted senders, also in a shared mailbox.
    let trusted_senders = match &state.pool {
        Some(pool) => load_prefs(pool, &own).await.trusted_senders,
        None => Vec::new(),
    };
    // Reading a shared mailbox leaves its owner's unread mail unread.
    let delegated = own != address;
    let authserv = state.authserv.clone();
    blocking(move || {
        let message = load(&mailbox, &query.folder, query.uid)?;
        let (head, _) = crate::mime::split(&message.raw);
        let fields = crate::mime::header_fields(head);
        // Only our own results count: the MX strips inbound copies of our id.
        let auth = authserv
            .as_deref()
            .and_then(|id| crate::itip::own_auth(&message.raw, id))
            .map(|[spf, dkim, dmarc]| json!({"spf": spf, "dkim": dkim, "dmarc": dmarc}));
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
        let (html, inline_images) = match body("text/html") {
            Some(html) => {
                let (html, count) = inline_cid_images(&html, &parts);
                (Some(html), count)
            }
            None => (None, 0),
        };
        let html_view = html
            .as_ref()
            .and_then(|_| view_link(&address, &query.folder, message.uid));
        let remote_images = html.as_deref().is_some_and(has_remote_images);
        let attachments: Vec<Value> = parts
            .iter()
            .enumerate()
            .filter(|(_, p)| listed_attachment(p))
            .map(|(index, p)| {
                json!({
                    "index": index,
                    "name": p.filename.clone().unwrap_or_else(|| format!("part-{index}")),
                    "type": p.media_type,
                    "size": p.body.len(),
                })
            })
            .collect();
        if !delegated && !has(&message.flags, "\\Seen") {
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
            "in_reply_to": field("in-reply-to"),
            "references": field("references"),
            // A mailing list: replying to all of it deserves a second thought.
            "list": crate::mime::header(&fields, "list-id").is_some()
                || crate::mime::header(&fields, "list-post").is_some(),
            "flagged": has(&message.flags, "\\Flagged"),
            "keywords": keywords(&message.flags),
            "text": body("text/plain"),
            "html": html,
            "html_view": html_view,
            "remote_images": remote_images,
            "from_address": sender_address(&field("from")),
            "trusted": is_trusted(&trusted_senders, &sender_address(&field("from"))),
            "inline_images": inline_images,
            "attachments": attachments,
            "security": security_of(&message.raw),
            "invite": parts.iter().any(crate::itip::is_invite),
            "auth": auth,
            "unsubscribe": crate::mime::header(&fields, "list-unsubscribe").and_then(unsubscribe_links),
        }))
        .into_response())
    })
    .await
}

/// How long a formatted-view link works after the message was opened.
const VIEW_LINK_SECS: u64 = 600;

fn view_key() -> &'static ring::hmac::Key {
    static KEY: std::sync::LazyLock<ring::hmac::Key> = std::sync::LazyLock::new(|| {
        let mut secret = [0u8; 32];
        crate::util::fill_random(&mut secret).expect("system RNG");
        ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret)
    });
    &KEY
}

fn view_signed(address: &str, folder: &str, uid: u32, expires: u64) -> String {
    format!("{address}\n{folder}\n{uid}\n{expires}")
}

/// A link that shows one message's HTML in the reading pane's frame. The
/// sandboxed frame cannot send the session token, so the link carries an
/// HMAC (per-process key) over who, which message and until when.
fn view_link(address: &str, folder: &str, uid: u32) -> Option<String> {
    let expires = crate::util::unix_now().checked_add(VIEW_LINK_SECS)?;
    let tag = ring::hmac::sign(
        view_key(),
        view_signed(address, folder, uid, expires).as_bytes(),
    );
    let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Some(format!(
        "/api/v1/user/mail/view?{}",
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("a", address)
            .append_pair("f", folder)
            .append_pair("u", &uid.to_string())
            .append_pair("e", &expires.to_string())
            .append_pair("s", &hex)
            .finish()
    ))
}

/// `src`/`background`/`url(...)` pointing at http(s): images the formatted
/// view blocks until the reader asks for them.
fn has_remote_images(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    [
        "src=\"http",
        "src='http",
        "src=http",
        "background=\"http",
        "url(http",
        "url(\"http",
        "url('http",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[derive(Deserialize)]
struct ViewQuery {
    a: String,
    f: String,
    u: u32,
    e: u64,
    s: String,
    remote: Option<u8>,
}

/// The message HTML as its own document, for the reading pane's sandboxed
/// frame. Its policy allows the inline styles and `data:` images and fonts
/// email depends on (the page's own policy, which a `srcdoc` frame inherits,
/// blocks them), never scripts, and remote images only with `remote=1`.
async fn view(State(state): State<Arc<WebmailState>>, Query(query): Query<ViewQuery>) -> Response {
    let signature = (0..query.s.len())
        .step_by(2)
        .map(|i| {
            query
                .s
                .get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect::<Option<Vec<u8>>>();
    let valid = query.e >= crate::util::unix_now()
        && signature.is_some_and(|signature| {
            ring::hmac::verify(
                view_key(),
                view_signed(&query.a, &query.f, query.u, query.e).as_bytes(),
                &signature,
            )
            .is_ok()
        });
    if !valid {
        return reply(
            StatusCode::FORBIDDEN,
            "this view link has expired; open the message again",
        );
    }
    let mailbox = match state.open_address(&query.a) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let remote = query.remote == Some(1);
    blocking(move || {
        let message = load(&mailbox, &query.f, query.u)?;
        let parts = crate::mime::parts(&message.raw);
        let html = parts
            .iter()
            .find(|p| !p.attachment && p.media_type == "text/html")
            .map(|p| p.text().chars().take(MAX_BODY_CHARS).collect::<String>())
            .ok_or_else(|| reply(StatusCode::NOT_FOUND, "no formatted version"))?;
        let (html, _) = inline_cid_images(&html, &parts);
        let html = strip_navigation_tags(&html);
        // Links open in a new tab (the frame may open popups, nothing else).
        let document =
            format!("<!doctype html><meta charset=\"utf-8\"><base target=\"_blank\">{html}");
        let images = if remote {
            "data: https: http:"
        } else {
            "data:"
        };
        let policy = format!(
            "default-src 'none'; style-src 'unsafe-inline'; img-src {images}; font-src data:; \
             media-src data:; form-action 'none'; frame-ancestors 'self'; \
             sandbox allow-popups allow-popups-to-escape-sandbox"
        );
        let mut response = document.into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        headers.insert(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("SAMEORIGIN"),
        );
        if let Ok(policy) = HeaderValue::from_str(&policy) {
            headers.insert(header::CONTENT_SECURITY_POLICY, policy);
        }
        Ok(response)
    })
    .await
}

/// Parts shown as attachments: inline images referenced by Content-ID are not.
fn listed_attachment(part: &crate::mime::Part) -> bool {
    part.attachment || (part.filename.is_some() && part.content_id.is_none())
}

/// Inline images in one message may add at most this much to the HTML.
const MAX_INLINE_IMAGE_BYTES: usize = 10 * 1024 * 1024;

/// Replace `cid:` references with `data:` URIs of the matching image parts.
/// The sandboxed frame cannot send the session token, so the images travel
/// inside the HTML; the page's CSP already allows `data:` images and nothing
/// remote. Returns the HTML and how many images were embedded.
fn inline_cid_images(html: &str, parts: &[crate::mime::Part]) -> (String, usize) {
    use base64::Engine as _;
    let mut out = html.to_owned();
    let mut count = 0;
    let mut budget = MAX_INLINE_IMAGE_BYTES;
    for part in parts {
        let Some(id) = part.content_id.as_deref().filter(|id| !id.is_empty()) else {
            continue;
        };
        let safe_type = part.media_type.starts_with("image/")
            && part.media_type != "image/svg+xml"
            && part
                .media_type
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/.+-".contains(&b));
        if !safe_type || part.body.len() > budget {
            continue;
        }
        let needle = format!("cid:{id}");
        let mut replaced = String::with_capacity(out.len());
        let mut rest = out.as_str();
        let mut data_uri = None;
        while let Some(at) = rest.find(&needle) {
            let after = &rest[at + needle.len()..];
            // Whole references only: `cid:a` must not match `cid:ab`.
            let whole = after
                .chars()
                .next()
                .is_none_or(|c| matches!(c, '"' | '\'' | ')' | '>') || c.is_whitespace());
            replaced.push_str(&rest[..at]);
            // Charge every inserted copy: one image referenced many times must not
            // multiply past the budget. Once spent, leave the `cid:` reference as-is.
            if whole && part.body.len() <= budget {
                budget -= part.body.len();
                replaced.push_str(data_uri.get_or_insert_with(|| {
                    format!(
                        "data:{};base64,{}",
                        part.media_type,
                        base64::engine::general_purpose::STANDARD.encode(&part.body)
                    )
                }));
            } else {
                replaced.push_str(&needle);
            }
            rest = after;
        }
        replaced.push_str(rest);
        if data_uri.is_some() {
            count += 1;
            out = replaced;
        }
    }
    (out, count)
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

/// The `mailto:` and `https:` links of a `List-Unsubscribe` header (RFC
/// 2369: `<uri>, <uri>`); anything else is dropped. The server never fetches
/// them: the reader's browser opens them.
fn unsubscribe_links(header: &str) -> Option<Value> {
    const MAX_URI: usize = 2048;
    let (mut mailto, mut https) = (None, None);
    for entry in header.split('<').skip(1).take(8) {
        let Some((uri, _)) = entry.split_once('>') else {
            continue;
        };
        // The URL parser would quietly drop whitespace; refuse it instead.
        if uri.len() > MAX_URI || uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
            continue;
        }
        let Ok(url) = url::Url::parse(uri) else {
            continue;
        };
        let slot = match url.scheme() {
            "mailto" => &mut mailto,
            "https" => &mut https,
            _ => continue,
        };
        slot.get_or_insert_with(|| url.to_string());
    }
    (mailto.is_some() || https.is_some()).then(|| json!({"mailto": mailto, "https": https}))
}

/// "View source" shows at most this much of the raw message.
const MAX_SOURCE_BYTES: usize = 5 * 1024 * 1024;

#[derive(Deserialize)]
struct SourceQuery {
    folder: String,
    uid: u32,
    #[serde(default)]
    download: bool,
}

/// The first `cap` bytes of `raw` as text, with a note when it was cut.
fn source_text(raw: &[u8], cap: usize) -> String {
    let text = String::from_utf8_lossy(&raw[..raw.len().min(cap)]);
    if raw.len() <= cap {
        return text.into_owned();
    }
    format!(
        "{text}\n\n[Cut after {cap} of {} bytes. Download the .eml file for the whole message.]",
        raw.len()
    )
}

/// `<subject>.eml` without characters that break a file name or the header.
fn eml_name(subject: &str) -> String {
    let name: String = subject
        .chars()
        .filter(|c| !c.is_control() && !"\"\\/:*?<>|".contains(*c))
        .take(100)
        .collect();
    let name = name.trim().trim_matches('.');
    format!("{}.eml", if name.is_empty() { "message" } else { name })
}

async fn source(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<SourceQuery>,
) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    blocking(move || {
        let message = load(&mailbox, &query.folder, query.uid)?;
        let mut response = if query.download {
            let (head, _) = crate::mime::split(&message.raw);
            let fields = crate::mime::header_fields(head);
            let subject = crate::mime::header(&fields, "subject")
                .map(crate::mime::decode_words)
                .unwrap_or_default();
            let name = eml_name(&subject);
            let disposition = format!(
                "attachment; filename=\"{}\"; filename*=UTF-8''{}",
                name.replace(|c: char| !c.is_ascii(), "_"),
                percent_encode(&name)
            );
            let mut response = message.raw.into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("message/rfc822"),
            );
            if let Ok(value) = HeaderValue::from_str(&disposition) {
                response
                    .headers_mut()
                    .insert(header::CONTENT_DISPOSITION, value);
            }
            response
        } else {
            let mut response = source_text(&message.raw, MAX_SOURCE_BYTES).into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            response
        };
        response.headers_mut().insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        Ok(response)
    })
    .await
}

/// All attachments of a message as one uncompressed ZIP.
/// `name`, or `{index}-name` (then `{index}-{n}-name`) when an earlier file
/// already took it: the same name twice would overwrite on extraction.
fn unique_name(used: &mut std::collections::HashSet<String>, index: usize, name: String) -> String {
    let mut candidate = name.clone();
    let mut n = 0;
    while !used.insert(candidate.clone()) {
        n += 1;
        candidate = if n == 1 {
            format!("{index}-{name}")
        } else {
            format!("{index}-{n}-{name}")
        };
    }
    candidate
}

async fn attachments_zip(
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
        let parts = crate::mime::parts(&message.raw);
        let mut used = std::collections::HashSet::new();
        let files: Vec<(String, &[u8])> = parts
            .iter()
            .enumerate()
            .filter(|(_, p)| listed_attachment(p))
            .map(|(index, p)| {
                let name: String = p
                    .filename
                    .as_deref()
                    .unwrap_or("")
                    .chars()
                    .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | ':'))
                    .take(200)
                    .collect();
                let name = name.trim_start_matches('.').trim().to_owned();
                let name = if name.is_empty() {
                    format!("attachment-{index}")
                } else {
                    name
                };
                (unique_name(&mut used, index, name), p.body.as_slice())
            })
            .collect();
        if files.is_empty() {
            return Err(reply(StatusCode::NOT_FOUND, "no attachments"));
        }
        let mut response = zip_store(&files).into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/zip"),
        );
        headers.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"attachments.zip\""),
        );
        Ok(response)
    })
    .await
}

/// CRC-32 (IEEE), as ZIP needs it.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A STORE-only (no compression) ZIP archive. Mail attachments are bounded
/// by the message size limit, far below ZIP's 4 GiB and 65535-entry limits.
fn zip_store(files: &[(String, &[u8])]) -> Vec<u8> {
    let u32_of = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    let u16_of = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let offset = u32_of(out.len());
        // Shared by the local and central headers: version needed 2.0,
        // UTF-8 names, stored, 1980-01-01 00:00, CRC, sizes, name length.
        let mut common = Vec::with_capacity(26);
        for value in [20u16, 0x0800, 0, 0, 0x21] {
            common.extend_from_slice(&value.to_le_bytes());
        }
        common.extend_from_slice(&crc32(data).to_le_bytes());
        common.extend_from_slice(&u32_of(data.len()).to_le_bytes());
        common.extend_from_slice(&u32_of(data.len()).to_le_bytes());
        common.extend_from_slice(&u16_of(name.len()).to_le_bytes());
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&common);
        out.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&common);
        // Extra, comment, disk number, internal and external attributes.
        central.extend_from_slice(&[0u8; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = u32_of(out.len());
    let central_size = u32_of(central.len());
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]); // this disk, disk with the directory
    out.extend_from_slice(&u16_of(files.len()).to_le_bytes());
    out.extend_from_slice(&u16_of(files.len()).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment length
    out
}

/// RFC 2231 `key*=UTF-8''…` for a non-ASCII parameter value, split into
/// folded `key*N*=` continuations so no header line gets long.
fn rfc2231_parameter(key: &str, value: &str) -> String {
    const CHUNK: usize = 60;
    let mut chunks: Vec<String> = vec![String::new()];
    for character in value.chars() {
        let mut bytes = [0u8; 4];
        let encoded = percent_encode(character.encode_utf8(&mut bytes));
        // Never split one character's %XX sequence across two chunks.
        if chunks
            .last()
            .is_some_and(|c| c.len() + encoded.len() > CHUNK)
        {
            chunks.push(String::new());
        }
        if let Some(last) = chunks.last_mut() {
            last.push_str(&encoded);
        }
    }
    if chunks.len() == 1 {
        return format!("{key}*=UTF-8''{}", chunks[0]);
    }
    chunks
        .iter()
        .enumerate()
        .map(|(index, chunk)| match index {
            0 => format!("\r\n {key}*0*=UTF-8''{chunk}"),
            _ => format!("\r\n {key}*{index}*={chunk}"),
        })
        .collect::<Vec<_>>()
        .join(";")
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
struct MoveRequest {
    folder: String,
    uids: Vec<u32>,
    to: Option<String>,
}

/// The Maildir unique name of a message file (its name without `:2,flags`).
fn maildir_unique(path: &std::path::Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    Some(
        name.rsplit_once(":2,")
            .map_or(name, |(unique, _)| unique)
            .to_owned(),
    )
}

/// Move with auto-learn, like IMAP MOVE: into Junk trains spam, out of Junk ham.
/// Returns how many moved and their UIDs in `to` (for Undo).
fn move_and_learn(
    mailbox: &mut UserMailbox,
    learner: Option<&crate::spam_learn::Learner>,
    from: &str,
    uids: &[u32],
    to: &str,
) -> Result<(usize, Vec<u32>), MailboxError> {
    let class = learner.and_then(|_| crate::spam_learn::learn_class(from, to));
    let wanted: std::collections::HashSet<u32> = uids.iter().copied().collect();
    let mut bodies = Vec::new();
    // A move keeps the file's unique name: that finds the messages in `to` again.
    let mut names = std::collections::HashSet::new();
    if let Some(snapshot) = mailbox.snapshot(from)? {
        for mut message in snapshot
            .messages
            .into_iter()
            .filter(|m| wanted.contains(&m.uid))
        {
            names.extend(message.source.as_deref().and_then(maildir_unique));
            if let Some(spam) = class
                && mailbox.load_body(from, &mut message).is_ok()
            {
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

async fn copy_messages(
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
fn delete_uids(
    mailbox: &mut UserMailbox,
    learner: Option<&crate::spam_learn::Learner>,
    folder: &str,
    uids: &[u32],
) -> Result<(usize, Option<Vec<u32>>), MailboxError> {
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
struct ApplyRequest {
    rule: InboxRule,
}

/// Run one inbox rule over the mail already in INBOX, through the same Sieve
/// interpreter delivery uses. Forwarding is refused: it would re-send old mail.
async fn apply_rule(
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

#[derive(Deserialize)]
struct Upload {
    name: String,
    #[serde(rename = "type")]
    content_type: Option<String>,
    /// Base64 file content.
    data: String,
    /// An image the HTML shows inline (`<img src="cid:...">`), not an attachment.
    cid: Option<String>,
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
    /// The formatted version from the rich editor; sanitised by `compose`.
    html: Option<String>,
    in_reply_to: Option<String>,
    references: Option<String>,
    #[serde(default)]
    attachments: Vec<Upload>,
    /// Send as one of the user's identities (default: the mailbox address).
    from: Option<String>,
    /// Forwarding: the original message, whose attachments are added.
    forward: Option<MessageRef>,
    /// Set by `add_forwarded`: the formatted version of a forwarded HTML mail.
    #[serde(skip)]
    forwarded_html: Option<ForwardedHtml>,
    /// Send later (unix seconds); see [`schedule_time`].
    send_at: Option<u64>,
    /// Draft: the previous autosave of this message, replaced by the new one.
    /// Send: the draft to delete once the message is sent.
    #[serde(alias = "replace_uid")]
    draft_uid: Option<u32>,
}

#[derive(Deserialize)]
struct MessageRef {
    folder: String,
    uid: u32,
    /// Whether the original's attachments go along (the compose checkbox).
    #[serde(default = "default_true")]
    attachments: bool,
}

fn default_true() -> bool {
    true
}

/// The HTML body of a forward and the inline images it references.
struct ForwardedHtml {
    html: String,
    inline: Vec<crate::mime::Part>,
}

/// The line the compose window puts above the quoted original.
const FORWARD_MARKER: &str = "---------- Forwarded message ----------";

/// The original's HTML with the user's text and the forward header placed at
/// the top of its body (so its own styles still apply). `None` when the user
/// removed the forward marker, which leaves a plain-text forward.
fn forward_html(text: &str, original: &str) -> Option<String> {
    use crate::activesync::escape_html;
    let at = text.find(FORWARD_MARKER)?;
    let (mine, rest) = text.split_at(at);
    let header: Vec<String> = rest
        .lines()
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .map(escape_html)
        .collect();
    let mine = escape_html(mine.trim_end()).replace('\n', "<br>\n");
    let block = format!(
        "<div style=\"font-family:sans-serif;font-size:14px\">{mine}</div><br>\
<div style=\"font-family:sans-serif;font-size:13px;color:#555;border-top:1px solid #ccc;\
padding-top:8px;margin-bottom:16px\">{FORWARD_MARKER}<br>{}</div>",
        header.join("<br>")
    );
    // ASCII lowercasing keeps byte offsets, so positions map back to `original`.
    let lower = original.to_ascii_lowercase();
    let body_end = lower
        .find("<body")
        .and_then(|start| lower[start..].find('>').map(|end| start + end + 1));
    Some(match body_end {
        Some(at) => format!("{}{block}{}", &original[..at], &original[at..]),
        None => format!("{block}{original}"),
    })
}

/// Add the attachments of the message being forwarded to `request`.
async fn add_forwarded(
    state: &WebmailState,
    headers: &HeaderMap,
    request: &mut SendRequest,
) -> Result<(), Response> {
    use base64::Engine as _;
    let Some(source) = request.forward.take() else {
        return Ok(());
    };
    let mailbox = state.open(headers)?;
    let (uploads, html, inline) = tokio::task::spawn_blocking(move || {
        let message = load(&mailbox, &source.folder, source.uid)?;
        let mut uploads = Vec::new();
        let mut html = None;
        let mut inline = Vec::new();
        let mut inline_bytes = 0usize;
        for (index, part) in crate::mime::parts(&message.raw).into_iter().enumerate() {
            if listed_attachment(&part) {
                if source.attachments {
                    uploads.push(Upload {
                        name: part
                            .filename
                            .unwrap_or_else(|| format!("attachment-{index}")),
                        content_type: Some(part.media_type),
                        data: base64::engine::general_purpose::STANDARD.encode(&part.body),
                        cid: None,
                    });
                }
            } else if part.content_id.is_some() && part.media_type.starts_with("image/") {
                inline_bytes = inline_bytes.saturating_add(part.body.len());
                if inline_bytes <= MAX_INLINE_IMAGE_BYTES {
                    inline.push(part);
                }
            } else if html.is_none() && !part.attachment && part.media_type == "text/html" {
                html = Some(part.text().chars().take(MAX_BODY_CHARS).collect::<String>());
            }
        }
        Ok::<_, Response>((uploads, html, inline))
    })
    .await
    .map_err(|_| reply(StatusCode::SERVICE_UNAVAILABLE, "mailbox unavailable"))??;
    request.attachments.extend(uploads);
    // The rich editor already carries the original in its own HTML.
    request.forwarded_html = html
        .filter(|_| request.html.is_none())
        .and_then(|original| forward_html(&request.text, &original))
        .map(|html| ForwardedHtml {
            // Only the images the HTML still refers to.
            inline: inline
                .into_iter()
                .filter(|p| {
                    p.content_id
                        .as_deref()
                        .is_some_and(|id| html.contains(&format!("cid:{id}")))
                })
                .collect(),
            html,
        });
    Ok(())
}

/// `multipart/alternative` of the plain text and the forwarded HTML (with its
/// inline images in `multipart/related`).
fn alternative_body(text_part: &str, forwarded: &ForwardedHtml) -> Result<String, &'static str> {
    let boundary = || {
        crate::util::random_hex(16)
            .map(|hex| format!("=_rmail_{hex}"))
            .ok_or("random numbers are unavailable")
    };
    let mut html_part = format!(
        "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
        base64_lines(forwarded.html.as_bytes())
    );
    if !forwarded.inline.is_empty() {
        let related = boundary()?;
        let mut out = format!(
            "Content-Type: multipart/related; boundary=\"{related}\"\r\n\r\n--{related}\r\n{html_part}"
        );
        for part in &forwarded.inline {
            let id: String = clean_header(part.content_id.as_deref().unwrap_or_default())
                .chars()
                .filter(|c| !matches!(c, '<' | '>' | '"'))
                .collect();
            let media_type = if part
                .media_type
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/.+-".contains(&b))
            {
                part.media_type.as_str()
            } else {
                "application/octet-stream"
            };
            out.push_str(&format!(
                "\r\n--{related}\r\nContent-Type: {media_type}\r\nContent-ID: <{id}>\r\n\
Content-Disposition: inline\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
                base64_lines(&part.body)
            ));
        }
        out.push_str(&format!("\r\n--{related}--\r\n"));
        html_part = out;
    }
    let alternative = boundary()?;
    Ok(format!(
        "Content-Type: multipart/alternative; boundary=\"{alternative}\"\r\n\r\n\
--{alternative}\r\n{text_part}\r\n--{alternative}\r\n{html_part}\r\n--{alternative}--\r\n"
    ))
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

/// A display name for an address header: a quoted string, so `Doe, Jane`
/// stays one mailbox, or RFC 2047 words when it is not ASCII.
fn display_name(value: &str) -> String {
    let value = clean_header(value);
    if !value.is_ascii() {
        return encode_header(&value);
    }
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// RFC 2047 for non-ASCII header text.
pub(crate) fn encode_header(value: &str) -> String {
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

pub(crate) fn base64_lines(bytes: &[u8]) -> String {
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
    head.push_str(&format!(
        "Message-ID: <{}@{domain}>\r\n",
        crate::util::random_hex(16).ok_or("random numbers are unavailable")?
    ));
    for (name, value) in [
        ("In-Reply-To", &request.in_reply_to),
        ("References", &request.references),
    ] {
        if let Some(value) = value.as_deref().map(clean_header).filter(|v| !v.is_empty()) {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("MIME-Version: 1.0\r\nUser-Agent: Rmail Web\r\n");
    let html = request.html.as_deref().map(sanitize_html);
    // Inline images (with `html`) and attachments share the 35 MB limit.
    let mut inline = Vec::new();
    let mut files = Vec::new();
    let mut total = 0usize;
    for upload in &request.attachments {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(upload.data.as_bytes())
            .map_err(|_| "an attachment could not be read")?;
        total = total.saturating_add(bytes.len());
        if total > MAX_ATTACHMENT_BYTES {
            return Err("attachments are larger than 35 MB");
        }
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
        let Some(cid) = upload.cid.as_deref().filter(|_| html.is_some()) else {
            files.push((upload, media_type, bytes));
            continue;
        };
        if cid.is_empty()
            || cid.len() > 100
            || !cid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".@_-".contains(&b))
            || !media_type.starts_with("image/")
        {
            return Err("an inline image could not be read");
        }
        inline.push(crate::mime::Part {
            media_type: media_type.to_owned(),
            charset: None,
            filename: None,
            attachment: false,
            content_id: Some(cid.to_owned()),
            body: bytes,
        });
    }
    let text = request.text.replace("\r\n", "\n").replace('\n', "\r\n");
    let text_part = format!(
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
        base64_lines(text.as_bytes())
    );
    let text_part = match (html, &request.forwarded_html) {
        (Some(html), _) => alternative_body(
            &text_part,
            &ForwardedHtml {
                html: format!(
                    "<!doctype html><html><head><meta charset=\"utf-8\"></head><body>{html}</body></html>"
                ),
                inline,
            },
        )?,
        (None, Some(forwarded)) => alternative_body(&text_part, forwarded)?,
        (None, None) => text_part,
    };
    let mut message = head.into_bytes();
    if files.is_empty() {
        message.extend_from_slice(text_part.as_bytes());
        return Ok((message, recipients));
    }
    let boundary = format!(
        "=_rmail_{}",
        crate::util::random_hex(16).ok_or("random numbers are unavailable")?
    );
    message.extend_from_slice(
        format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n{text_part}")
            .as_bytes(),
    );
    for (upload, media_type, bytes) in files {
        let name: String = clean_header(&upload.name)
            .chars()
            .filter(|c| !matches!(c, '"' | '\\' | '/'))
            .collect();
        // RFC 2047 forbids encoded words in quoted parameters (section 5), so
        // a non-ASCII file name goes out as RFC 2231 `filename*=`; the
        // encoded-word `name=` stays on Content-Type for older readers
        // (Outlook), as Thunderbird sends it.
        let (name_parameter, filename_parameter) = if name.is_ascii() {
            (format!("name=\"{name}\""), format!("filename=\"{name}\""))
        } else {
            (
                format!("name=\"{}\"", encode_header(&name)),
                rfc2231_parameter("filename", &name),
            )
        };
        message.extend_from_slice(
            format!(
                "\r\n--{boundary}\r\nContent-Type: {media_type}; {name_parameter}\r\n\
Content-Disposition: attachment; {filename_parameter}\r\nContent-Transfer-Encoding: base64\r\n\r\n{0}",
                base64_lines(&bytes)
            )
            .as_bytes(),
        );
    }
    message.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Ok((message, recipients))
}

/// Store a copy in `address`'s `folder` (created if missing) with `flags`
/// letters, within the operator quota.
pub(crate) fn file_copy(
    mail_root: &std::path::Path,
    address: &str,
    folder: &str,
    message: &[u8],
    flags: &[char],
) -> Result<(), MailboxError> {
    file_copy_named(mail_root, address, folder, message, flags).map(|_| ())
}

/// [`file_copy`], returning the Maildir unique name of the new message.
fn file_copy_named(
    mail_root: &std::path::Path,
    address: &str,
    folder: &str,
    message: &[u8],
    flags: &[char],
) -> Result<String, MailboxError> {
    let (user, domain) = address.split_once('@').ok_or(MailboxError::Unavailable)?;
    let mailbox_root = crate::user_mailbox::user_maildir_path(
        mail_root,
        &AuthenticatedUser {
            username: user.to_owned(),
            domain: Some(domain.to_owned()),
        },
    )
    .map_err(|_| MailboxError::Unavailable)?;
    let bytes = message.len() as u64;
    crate::maildir_sink::check_store_quota(mail_root, address, &mailbox_root, || Ok(bytes))?;
    let path = if folder.eq_ignore_ascii_case("INBOX") {
        mailbox_root.clone()
    } else {
        mailbox_root.join(format!(".{folder}"))
    };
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
    crate::maildir_sink::charge_store_quota(mail_root, address, &mailbox_root, bytes);
    maildir
        .set_flags(&entry, flags, limits)
        .map_err(|_| MailboxError::Unavailable)?;
    Ok(entry.unique)
}

/// The UID of the message with Maildir unique name `unique` in `folder`.
fn uid_of(mailbox: &UserMailbox, folder: &str, unique: &str) -> Option<u32> {
    // Just filed, so it is near the end.
    mailbox
        .snapshot(folder)
        .ok()??
        .messages
        .iter()
        .rev()
        .find_map(|m| {
            (m.source.as_deref().and_then(maildir_unique).as_deref() == Some(unique))
                .then_some(m.uid)
        })
}

/// Remove draft `uid` for good (an autosave it replaced, or a sent draft).
/// Best effort: a draft already gone is fine.
fn drop_draft(mailbox: &mut UserMailbox, uid: u32) {
    let marked = mailbox.store_flags(
        "Drafts",
        uid,
        &FlagUpdate {
            mode: StoreMode::Add,
            flags: vec!["\\Deleted".into()],
        },
    );
    if marked.is_ok() {
        let _ = mailbox.expunge("Drafts", &[uid]);
    }
}

/// How far ahead "Send later" may go (the queue's expiry then starts).
const MAX_SCHEDULE_SECS: u64 = 30 * 24 * 60 * 60;

/// A requested send time: `None` sends now; past times and times more than
/// [`MAX_SCHEDULE_SECS`] ahead are refused.
fn schedule_time(send_at: Option<u64>, now: u64) -> Result<Option<u64>, &'static str> {
    match send_at {
        None => Ok(None),
        Some(at) if at <= now => Err("choose a time in the future"),
        Some(at) if at > now.saturating_add(MAX_SCHEDULE_SECS) => {
            Err("messages can be scheduled up to 30 days ahead")
        }
        Some(at) => Ok(Some(at)),
    }
}

async fn send(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(mut request): Json<SendRequest>,
) -> Response {
    let now = crate::util::unix_now();
    let send_at = match schedule_time(request.send_at, now) {
        Ok(at) => at,
        Err(problem) => return reply(StatusCode::BAD_REQUEST, problem),
    };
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
    if let Err(response) = add_forwarded(&state, &headers, &mut request).await {
        return response;
    }
    let prefs = match &state.pool {
        Some(pool) => load_prefs(pool, &address).await,
        None => Prefs::default(),
    };
    let from = if prefs.display_name.trim().is_empty() {
        sender.clone()
    } else {
        format!("{} <{sender}>", display_name(prefs.display_name.trim()))
    };
    // A scheduled message is dated when it goes out (and so is its Sent copy).
    let (message, recipients) = match compose(&from, &request, send_at.unwrap_or(now)) {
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
    let mail_root = state.mail_root.clone();
    let mailbox = state.open_address(&address);
    let draft_uid = request.draft_uid;
    blocking(move || {
        services
            .submit_scheduled(runtime, grant, &sender, &recipients, &message, send_at)
            .map_err(|failure| {
                let status = if failure.code >= 500 {
                    StatusCode::UNPROCESSABLE_ENTITY
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                reply(status, &failure.text)
            })?;
        // The mail is queued; a failed Sent copy must not report failure.
        if file_copy(&mail_root, &address, "Sent", &message, &['S']).is_err() {
            eprintln!("webmail: could not file the Sent copy");
        }
        if let (Some(uid), Ok(mut mailbox)) = (draft_uid, mailbox) {
            drop_draft(&mut mailbox, uid);
        }
        Ok(Json(json!({ "sent": true, "send_at": send_at })).into_response())
    })
    .await
}

async fn draft(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(mut request): Json<SendRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if let Err(response) = add_forwarded(&state, &headers, &mut request).await {
        return response;
    }
    let (message, _) = match compose(&address, &request, crate::util::unix_now()) {
        Ok(built) => built,
        Err(problem) => return reply(StatusCode::BAD_REQUEST, problem),
    };
    let mail_root = state.mail_root.clone();
    let mut mailbox = match state.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    blocking(move || {
        let unique = file_copy_named(&mail_root, &address, "Drafts", &message, &['D', 'S'])
            .map_err(mailbox_error)?;
        let uid = uid_of(&mailbox, "Drafts", &unique);
        // Autosave: the new copy is filed first, so a failure never loses the draft.
        if let Some(previous) = request.draft_uid.filter(|p| Some(*p) != uid) {
            drop_draft(&mut mailbox, previous);
        }
        Ok(Json(json!({ "saved": true, "uid": uid })).into_response())
    })
    .await
}

/// A scheduled send of the signed-in user still waiting in the queue.
fn own_scheduled(job: &crate::queue_spool::QueueJob, address: &str, now: u64) -> bool {
    job.held(now)
        && job
            .owner
            .as_deref()
            .is_some_and(|owner| owner.eq_ignore_ascii_case(address))
}

/// The user's scheduled messages, soonest first.
async fn scheduled(State(state): State<Arc<WebmailState>>, headers: HeaderMap) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(spool) = state.queue.get().cloned() else {
        return Json(json!({ "scheduled": [] })).into_response();
    };
    blocking(move || {
        let now = crate::util::unix_now();
        // shortcut: reads every job header in the spool; index scheduled jobs per owner if queues get large.
        let listing = spool
            .list_heads(100, |job| own_scheduled(job, &address, now))
            .map_err(|_| reply(StatusCode::SERVICE_UNAVAILABLE, "queue unavailable"))?;
        let mut jobs: Vec<Value> = listing
            .jobs
            .iter()
            .map(|(_, job)| {
                let fields = crate::mime::header_fields(crate::mime::split(&job.payload).0);
                let field = |name: &str| {
                    crate::mime::header(&fields, name)
                        .map(crate::mime::decode_words)
                        .unwrap_or_default()
                };
                json!({
                    "id": job.id,
                    "send_at": job.created_at,
                    "to": field("to"),
                    "subject": field("subject"),
                })
            })
            .collect();
        jobs.sort_by_key(|job| job["send_at"].as_u64());
        Ok(Json(json!({ "scheduled": jobs })).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct CancelRequest {
    id: String,
}

/// Cancel one of the user's scheduled messages: it goes back to Drafts and
/// its Sent copy (filed when it was scheduled) is removed. Another user's job,
/// or one already due, is "not found".
async fn cancel_scheduled(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<CancelRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(spool) = state.queue.get().cloned() else {
        return reply(StatusCode::NOT_FOUND, "no such scheduled message");
    };
    let mut mailbox = match state.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let mail_root = state.mail_root.clone();
    blocking(move || {
        let gone = || reply(StatusCode::NOT_FOUND, "no such scheduled message");
        let job = spool.load(&request.id).map_err(|_| gone())?;
        if !own_scheduled(&job, &address, crate::util::unix_now()) {
            return Err(gone());
        }
        spool.remove(&job.id).map_err(|_| gone())?;
        if file_copy(&mail_root, &address, "Drafts", &job.payload, &['D', 'S']).is_err() {
            eprintln!("webmail: could not file a cancelled message in Drafts");
        }
        let fields = crate::mime::header_fields(crate::mime::split(&job.payload).0);
        if let Some(id) = crate::mime::header(&fields, "message-id") {
            remove_sent_copy(&mut mailbox, id);
        }
        Ok(Json(json!({ "cancelled": true })).into_response())
    })
    .await
}

/// Delete the Sent copy with Message-ID `id` among the newest Sent mail.
fn remove_sent_copy(mailbox: &mut UserMailbox, id: &str) {
    let Ok(Some(snapshot)) = mailbox.snapshot("Sent") else {
        return;
    };
    let found = snapshot.messages.iter().rev().take(500).find(|m| {
        let head = head_of(m);
        crate::mime::header(&crate::mime::header_fields(&head), "message-id")
            .is_some_and(|value| value.trim() == id.trim())
    });
    if let Some(uid) = found.map(|m| m.uid) {
        let marked = mailbox.store_flags(
            "Sent",
            uid,
            &FlagUpdate {
                mode: StoreMode::Add,
                flags: vec!["\\Deleted".into()],
            },
        );
        if marked.is_ok() {
            let _ = mailbox.expunge("Sent", &[uid]);
        }
    }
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
    /// Saved text snippets to insert while writing.
    #[serde(default)]
    canned: Vec<Canned>,
    /// Senders (`user@example.com`) or domains (`@example.com`) whose
    /// messages show remote images. Changed only through `/mail/trusted`.
    #[serde(default)]
    trusted_senders: Vec<String>,
    /// Label (keyword) name -> colour from [`STYLE_COLORS`]. Changed only
    /// through `/mail/styles`, like the folder styles.
    #[serde(default)]
    label_colors: BTreeMap<String, String>,
    /// Folder name -> colour and icon shown in the folder list.
    #[serde(default)]
    folder_styles: BTreeMap<String, FolderStyle>,
    /// Folder name -> archive and retention policy, applied by
    /// [`crate::folder_policy::run`]. Changed only through `/mail/folders/policy`.
    #[serde(default)]
    folder_policies: BTreeMap<String, crate::folder_policy::FolderPolicy>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
struct FolderStyle {
    #[serde(default)]
    color: String,
    #[serde(default)]
    icon: String,
    /// Also listed under Favorites at the top of the folder list.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    favorite: bool,
    /// Position among the sibling folders (1 first); 0 keeps the default order.
    #[serde(default, skip_serializing_if = "is_zero")]
    order: u32,
    /// The count the folder list shows: "" (unread) or "total".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    count: String,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// The colours labels and folders can have (the webmail shows the same list).
const STYLE_COLORS: [&str; 8] = [
    "#d13438", "#ca5010", "#c19c00", "#498205", "#038387", "#0078d4", "#8764b8", "#69797e",
];
/// Icons a folder can have, from the shared icon font.
const FOLDER_STYLE_ICONS: [&str; 12] = [
    "Folder",
    "FavoriteStar",
    "Work",
    "Home",
    "People",
    "Airplane",
    "Calendar",
    "Tag",
    "Lock",
    "Bookmarks",
    "Mail",
    "Archive",
];
const MAX_LABEL_COLORS: usize = 100;
const MAX_FOLDER_STYLES: usize = 200;
/// Highest sibling position a folder style can hold.
const MAX_FOLDER_ORDER: u32 = 10_000;

#[derive(Deserialize)]
struct StylesRequest {
    label_colors: Option<BTreeMap<String, String>>,
    folder_styles: Option<BTreeMap<String, FolderStyle>>,
}

/// Labels are keywords without a leading `$`, each with a palette colour;
/// folder styles use the palette (or none) and a known icon (or none).
fn valid_styles(request: &StylesRequest) -> bool {
    let color = |c: &str| STYLE_COLORS.contains(&c);
    request.label_colors.as_ref().is_none_or(|labels| {
        labels.len() <= MAX_LABEL_COLORS
            && labels.iter().all(|(name, c)| {
                crate::maildir_mailbox::valid_keyword(name) && !name.starts_with('$') && color(c)
            })
    }) && request.folder_styles.as_ref().is_none_or(|folders| {
        folders.len() <= MAX_FOLDER_STYLES
            && folders.iter().all(|(name, style)| {
                !name.is_empty()
                    && name.len() <= 128
                    && !name.chars().any(char::is_control)
                    && (style.color.is_empty() || color(&style.color))
                    && (style.icon.is_empty() || FOLDER_STYLE_ICONS.contains(&style.icon.as_str()))
                    && style.order <= MAX_FOLDER_ORDER
                    && matches!(style.count.as_str(), "" | "unread" | "total")
            })
    })
}

const MAX_TRUSTED_SENDERS: usize = 1000;

/// `sender` (address or `@domain`) normalized, or `None` when it is not one.
fn trusted_entry(sender: &str) -> Option<String> {
    let entry = sender.trim().to_ascii_lowercase();
    let (local, domain) = entry.rsplit_once('@')?;
    let ok = entry.len() <= 254
        && !domain.is_empty()
        && domain.contains('.')
        && !local.contains('@')
        && !entry
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | '"' | ','));
    ok.then_some(entry)
}

fn is_trusted(list: &[String], sender: &str) -> bool {
    let sender = sender.to_ascii_lowercase();
    let domain = sender.rsplit_once('@').map(|(_, d)| format!("@{d}"));
    list.iter()
        .any(|t| *t == sender || Some(t) == domain.as_ref())
}

/// The bare address of a From header (`Name <a@b>` or `a@b`), lowercased.
fn sender_address(from: &str) -> String {
    // Drop comments and quoted strings first: `evil@x.example
    // (<trusted@bank.example>)` must not read as the trusted address.
    let mut plain = String::with_capacity(from.len());
    let (mut depth, mut quoted, mut escaped) = (0usize, false, false);
    for c in from.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted || depth > 0 => escaped = true,
            '"' if depth == 0 => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted && depth > 0 => depth -= 1,
            _ if quoted || depth > 0 => {}
            _ => plain.push(c),
        }
    }
    let inner = match (plain.find('<'), plain.find('>')) {
        (Some(open), Some(close)) if open < close => &plain[open + 1..close],
        _ => plain.as_str(),
    };
    inner.trim().to_ascii_lowercase()
}

/// `<meta http-equiv=...>` (refresh would navigate the frame to a remote
/// page, a tracker past the image block) and `<base>` removed from mail HTML.
fn strip_navigation_tags(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len());
    let mut rest = 0;
    let mut at = 0;
    while let Some(found) = lower[at..].find('<').map(|i| at + i) {
        let tag = &lower[found + 1..];
        let named = |name: &str| {
            tag.starts_with(name)
                && tag[name.len()..]
                    .starts_with(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        };
        let Some(end) = lower[found..].find('>').map(|i| found + i + 1) else {
            break;
        };
        if named("base") || (named("meta") && lower[found..end].contains("http-equiv")) {
            out.push_str(&html[rest..found]);
            rest = end;
        }
        at = end;
    }
    out.push_str(&html[rest..]);
    out
}

/// Tags the compose editor may send; everything else is dropped (its text
/// kept). The web client's `sanitizeHtml` uses the same list.
const HTML_TAGS: &[&str] = &[
    "a",
    "b",
    "strong",
    "i",
    "em",
    "u",
    "s",
    "strike",
    "br",
    "p",
    "div",
    "span",
    "blockquote",
    "ul",
    "ol",
    "li",
    "pre",
    "code",
    "hr",
    "h1",
    "h2",
    "h3",
    "h4",
    "img",
    "table",
    "thead",
    "tbody",
    "tr",
    "td",
    "th",
    "sub",
    "sup",
];
const HTML_VOID: &[&str] = &["br", "hr", "img"];
/// Dropped together with their content.
const HTML_DROP: &[&str] = &[
    "script",
    "style",
    "head",
    "title",
    "iframe",
    "object",
    "embed",
    "noscript",
    "template",
    "textarea",
    "select",
    "svg",
    "math",
    "xmp",
    "noembed",
    "noframes",
    "plaintext",
];
/// Inline images: Content-ID parts, or images inside the HTML itself.
const IMAGE_SOURCES: &[&str] = &[
    "cid:",
    "data:image/png;base64,",
    "data:image/jpeg;base64,",
    "data:image/gif;base64,",
    "data:image/webp;base64,",
];

/// The kept attribute, re-quoted, or `None`. URLs must start with an allowed
/// scheme as written (entities are not decoded first, so `&#106;avascript:`
/// fails the prefix test); numbers must be digits.
fn html_attribute(tag: &str, name: &str, value: &str) -> Option<String> {
    let value = value.trim();
    let starts = |prefixes: &[&str]| {
        prefixes.iter().any(|p| {
            value
                .get(..p.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(p))
        })
    };
    let ok = match (tag, name) {
        ("a", "href") => starts(&["http://", "https://", "mailto:"]),
        ("img", "src") => starts(IMAGE_SOURCES),
        ("img", "alt") => true,
        ("img", "width" | "height") | ("td" | "th", "colspan" | "rowspan") => {
            !value.is_empty() && value.len() <= 4 && value.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    };
    ok.then(|| {
        format!(
            " {name}=\"{}\"",
            value
                .replace('"', "&quot;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        )
    })
}

/// Allowlist HTML sanitiser for composed mail and drafts: only [`HTML_TAGS`]
/// with the attributes [`html_attribute`] keeps; no scripts, styles, event
/// handlers or `javascript:` links; links get `rel="noopener noreferrer"`.
/// The output is rebuilt from the table, so a malformed tag cannot slip
/// through: unknown markup becomes text or is dropped, and every open tag is
/// closed at the end.
fn sanitize_html(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len());
    let mut open: Vec<&'static str> = Vec::new();
    let mut at = 0;
    while at < html.len() {
        let Some(lt) = html[at..].find('<').map(|i| at + i) else {
            out.push_str(&html[at..].replace('>', "&gt;"));
            break;
        };
        out.push_str(&html[at..lt].replace('>', "&gt;"));
        let rest = &lower[lt..];
        if rest.starts_with("<!--") {
            at = rest.find("-->").map_or(html.len(), |i| lt + i + 3);
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            at = rest.find('>').map_or(html.len(), |i| lt + i + 1);
            continue;
        }
        let closing = rest.starts_with("</");
        let name_start = lt + if closing { 2 } else { 1 };
        let name_len = lower[name_start..]
            .bytes()
            .take_while(u8::is_ascii_alphanumeric)
            .count();
        if name_len == 0 || !bytes[name_start].is_ascii_alphabetic() {
            out.push_str("&lt;");
            at = lt + 1;
            continue;
        }
        let name = &lower[name_start..name_start + name_len];
        let tag = HTML_TAGS.iter().copied().find(|t| *t == name);
        // Attributes up to the closing `>`, honouring quotes.
        let mut i = name_start + name_len;
        let mut attributes = String::new();
        let mut ended = false;
        while i < html.len() {
            match bytes[i] {
                b'>' => {
                    ended = true;
                    i += 1;
                    break;
                }
                b if b.is_ascii_whitespace() || b == b'/' => i += 1,
                _ => {
                    let start = i;
                    while i < html.len() && !b" \t\r\n\x0c=>/".contains(&bytes[i]) {
                        i += 1;
                    }
                    let attribute = &lower[start..i];
                    while i < html.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    let mut value = "";
                    if i < html.len() && bytes[i] == b'=' {
                        i += 1;
                        while i < html.len() && bytes[i].is_ascii_whitespace() {
                            i += 1;
                        }
                        if i < html.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                            let quote = bytes[i] as char;
                            let end = html[i + 1..].find(quote).map_or(html.len(), |e| i + 1 + e);
                            value = &html[i + 1..end];
                            i = (end + 1).min(html.len());
                        } else {
                            let start = i;
                            while i < html.len()
                                && !bytes[i].is_ascii_whitespace()
                                && bytes[i] != b'>'
                            {
                                i += 1;
                            }
                            value = &html[start..i];
                        }
                    }
                    if let Some(tag) = tag
                        && let Some(kept) = html_attribute(tag, attribute, value)
                    {
                        attributes.push_str(&kept);
                    }
                }
            }
        }
        if !ended {
            break; // a tag cut off at the end: drop it
        }
        at = i;
        if !closing && HTML_DROP.contains(&name) {
            let end_tag = format!("</{name}");
            at = lower[at..]
                .find(&end_tag)
                .and_then(|e| lower[at + e..].find('>').map(|g| at + e + g + 1))
                .unwrap_or(html.len());
            continue;
        }
        let Some(tag) = tag else { continue };
        if closing {
            if let Some(depth) = open.iter().rposition(|t| *t == tag) {
                for t in open.drain(depth..).rev() {
                    out.push_str(&format!("</{t}>"));
                }
            }
            continue;
        }
        if tag == "img" && !attributes.contains(" src=") {
            continue; // a remote or unsafe image: nothing to show
        }
        if tag == "a" {
            attributes.push_str(" rel=\"noopener noreferrer\"");
        }
        out.push_str(&format!("<{tag}{attributes}>"));
        if !HTML_VOID.contains(&tag) {
            open.push(tag);
        }
    }
    for t in open.into_iter().rev() {
        out.push_str(&format!("</{t}>"));
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
struct Canned {
    name: String,
    text: String,
}

fn valid_canned(canned: &[Canned]) -> bool {
    canned.len() <= 50
        && canned.iter().all(|c| {
            let name = c.name.trim();
            !name.is_empty()
                && name.chars().count() <= 80
                && !name.chars().any(char::is_control)
                && c.text.len() <= 8000
        })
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
    try_load_prefs(pool, address).await.unwrap_or_default()
}

/// The stored preferences (defaults when there are none), or `Err` when they
/// cannot be read: an editor must not start from defaults then.
async fn try_load_prefs(pool: &sqlx::PgPool, address: &str) -> Result<Prefs, ()> {
    let stored = sqlx::query_scalar::<_, serde_json::Value>(
        "SELECT value FROM rmail.server_settings WHERE key = $1",
    )
    .bind(prefs_key(address))
    .fetch_optional(pool)
    .await
    .map_err(|_| ())?;
    match stored {
        Some(value) => serde_json::from_value(value).map_err(|_| ()),
        None => Ok(Prefs::default()),
    }
}

async fn get_prefs(State(state): State<Arc<WebmailState>>, headers: HeaderMap) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = &state.pool else {
        return Json(Prefs::default()).into_response();
    };
    let Ok(prefs) = try_load_prefs(pool, &address).await else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    };
    let mut value = serde_json::to_value(prefs).unwrap_or_default();
    // The top bar shows who is signed in: the display name, else the
    // mailbox name an admin set (imported from the old server), else the
    // address. A restored session knows only its token, so send both.
    let name: Option<String> = sqlx::query_scalar(
        "SELECT name FROM rmail.admin_mailbox_list($2) WHERE lower(address) = lower($1) LIMIT 1",
    )
    .bind(&address)
    // Only this domain's mailboxes are listed (the function caps a list).
    .bind(
        address
            .rsplit_once('@')
            .map(|(_, domain)| domain.to_ascii_lowercase()),
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .flatten();
    if let Some(object) = value.as_object_mut() {
        object.insert("address".into(), json!(address));
        let name = name.filter(|n| !n.trim().is_empty() && !n.eq_ignore_ascii_case(&address));
        object.insert("mailbox_name".into(), json!(name));
    }
    Json(value).into_response()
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
    if !valid_canned(&prefs.canned) {
        return reply(
            StatusCode::BAD_REQUEST,
            "canned responses need a name (80 characters) and at most 8000 characters of text; at most 50",
        );
    }
    if !prefs.pgp_public_key.trim().is_empty()
        && (prefs.pgp_public_key.len() > 32 * 1024 || pgp_keydata(&prefs.pgp_public_key).is_none())
    {
        return reply(
            StatusCode::BAD_REQUEST,
            "paste an ASCII-armored PGP public key (BEGIN PGP PUBLIC KEY BLOCK)",
        );
    }
    // The settings page does not send the trusted senders or styles: write
    // only its own fields, so a concurrent change to those is never lost.
    let mut value = serde_json::to_value(&prefs).unwrap_or_default();
    if let Some(fields) = value.as_object_mut() {
        for kept in [
            "trusted_senders",
            "label_colors",
            "folder_styles",
            "folder_policies",
        ] {
            fields.remove(kept);
        }
    }
    merge_prefs(pool, &address, value).await
}

/// Replace the label colours and/or folder styles (whichever is sent).
async fn set_styles(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<StylesRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if !valid_styles(&request) {
        return reply(StatusCode::BAD_REQUEST, "invalid label or folder style");
    }
    let Some(pool) = &state.pool else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    };
    // Only the sent map, in one statement: a label save and a folder save
    // at the same time both stay.
    let mut fields = serde_json::Map::new();
    if let Some(labels) = request.label_colors {
        fields.insert("label_colors".into(), json!(labels));
    }
    if let Some(folders) = request.folder_styles {
        fields.insert("folder_styles".into(), json!(folders));
    }
    merge_prefs(pool, &address, Value::Object(fields)).await
}

/// Set the top-level fields of `fields` in the stored preferences atomically,
/// keeping every other field.
async fn merge_prefs(pool: &sqlx::PgPool, address: &str, fields: Value) -> Response {
    match sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = rmail.server_settings.value || EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(prefs_key(address))
    .bind(fields)
    .execute(pool)
    .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable"),
    }
}

#[derive(Deserialize)]
struct PolicyRequest {
    name: String,
    #[serde(flatten)]
    policy: crate::folder_policy::FolderPolicy,
}

/// Set one folder's archive and retention policy (both unset clears it).
async fn set_folder_policy(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<PolicyRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if !request.policy.is_valid() {
        return reply(
            StatusCode::BAD_REQUEST,
            "choose a listed policy; custom periods are 1 to 36500 days",
        );
    }
    let mailbox = match state.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let folder = request.name.clone();
    let validity = match tokio::task::spawn_blocking(move || mailbox.uid_validity(&folder)).await {
        Ok(Ok(Some(validity))) => validity,
        Ok(Ok(None) | Err(MailboxError::NotFound)) => {
            return reply(StatusCode::BAD_REQUEST, "check the folder name");
        }
        Ok(Err(error)) => return mailbox_error(error),
        Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "mailbox unavailable"),
    };
    let Some(pool) = &state.pool else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    };
    let PolicyRequest { name, mut policy } = request;
    // INBOX matches in any case; the job looks it up as `INBOX`.
    let name = crate::folder_policy::canonical(&name);
    // Binds the policy to this folder: a later folder of the same name
    // (recreated, or renamed over IMAP) gets a new UIDVALIDITY and no policy.
    policy.uid_validity = validity;
    let result = update_policies(pool, &address, move |policies| {
        if policy.is_empty() {
            policies.remove(&name);
        } else if !policies.contains_key(&name)
            && policies.len() >= crate::folder_policy::MAX_POLICIES
        {
            return false;
        } else {
            policies.insert(name, policy);
        }
        true
    })
    .await;
    match result {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => reply(StatusCode::BAD_REQUEST, "at most 200 folders with a policy"),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable"),
    }
}

/// Change the stored folder policies in one locked transaction, so concurrent
/// changes are not lost; a row that cannot be read is never overwritten.
/// `change` returns false to write nothing.
async fn update_policies(
    pool: &sqlx::PgPool,
    address: &str,
    change: impl FnOnce(&mut BTreeMap<String, crate::folder_policy::FolderPolicy>) -> bool,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // A row to lock even on the first write, so two first writes serialize.
    sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, '{}'::jsonb)
         ON CONFLICT (key) DO NOTHING",
    )
    .bind(prefs_key(address))
    .execute(&mut *tx)
    .await?;
    let stored: Option<Value> =
        sqlx::query_scalar("SELECT value FROM rmail.server_settings WHERE key = $1 FOR UPDATE")
            .bind(prefs_key(address))
            .fetch_optional(&mut *tx)
            .await?;
    let mut policies = match stored.and_then(|mut v| v.get_mut("folder_policies").map(Value::take))
    {
        Some(value) => {
            serde_json::from_value(value).map_err(|error| sqlx::Error::Decode(error.into()))?
        }
        None => BTreeMap::new(),
    };
    if !change(&mut policies) {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = rmail.server_settings.value || EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(prefs_key(address))
    .bind(json!({ "folder_policies": policies }))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// After a folder rename (`to`) or delete (`None`): move or drop the policies
/// of the folder and its subfolders. (Should this fail, the UIDVALIDITY in each
/// policy still keeps a new folder of the old name from inheriting it.)
async fn follow_policies(state: &WebmailState, headers: &HeaderMap, from: &str, to: Option<&str>) {
    let (Some(address), Some(pool)) = (state.users.signed_in(headers), &state.pool) else {
        return;
    };
    let (from, to) = (from.to_owned(), to.map(str::to_owned));
    let result = update_policies(pool, &address, move |policies| {
        let moved: Vec<String> = policies
            .keys()
            .filter(|name| crate::folder_policy::within(name, &from))
            .cloned()
            .collect();
        if moved.is_empty() {
            return false;
        }
        for name in moved {
            let policy = policies.remove(&name);
            if let (Some(to), Some(policy)) = (&to, policy) {
                policies.insert(format!("{to}{}", &name[from.len()..]), policy);
            }
        }
        true
    })
    .await;
    if result.is_err() {
        eprintln!("rmail: folder policies of {address} not updated after a folder change");
    }
}

#[derive(Deserialize)]
struct TrustedRequest {
    sender: String,
    trusted: bool,
}

/// Add or remove one trusted sender (address or `@domain`).
async fn set_trusted(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<TrustedRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = &state.pool else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    };
    let Some(entry) = trusted_entry(&request.sender) else {
        return reply(
            StatusCode::BAD_REQUEST,
            "enter an address (name@example.com) or a domain (@example.com)",
        );
    };
    let mut prefs = load_prefs(pool, &address).await;
    prefs.trusted_senders.retain(|t| *t != entry);
    if request.trusted {
        if prefs.trusted_senders.len() >= MAX_TRUSTED_SENDERS {
            return reply(StatusCode::BAD_REQUEST, "at most 1000 trusted senders");
        }
        prefs.trusted_senders.push(entry);
    }
    merge_prefs(
        pool,
        &address,
        json!({ "trusted_senders": prefs.trusted_senders }),
    )
    .await
}

/// The mailbox address plus forward-only aliases (groups) that deliver to it.
async fn identity_list(pool: &sqlx::PgPool, address: &str) -> Vec<String> {
    let mut list = vec![address.to_owned()];
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT m.address, m.redirect_to FROM rmail.admin_mailbox_list(NULL) m \
         WHERE m.redirect_only AND NOT EXISTS (SELECT 1 FROM rmail.alias_expiry e \
         WHERE e.address = m.address AND e.expires_at <= now())",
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
    let new = zeroize::Zeroizing::new(change.new.into_bytes());
    if let Err(problem) = crate::admin_users::check_new_password(&new) {
        return reply(StatusCode::BAD_REQUEST, problem);
    }
    // A stolen session must not become a password-guessing oracle: the
    // current-password check shares the sign-in failure budget.
    if let Some(refused) =
        crate::passkeys::mailbox_password(&state.users, client, &address, Some(change.current))
            .await
    {
        return refused;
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

/// The signed-in user's own app passwords. Never a shared mailbox's: the
/// delegation layer refuses `X-Rmail-Mailbox` on these routes.
async fn app_passwords(State(state): State<Arc<WebmailState>>, headers: HeaderMap) -> Response {
    let (address, pool) = match app_password_context(&state, &headers) {
        Ok(context) => context,
        Err(response) => return response,
    };
    match crate::mailbox_admin::app_password_list(&pool, &address).await {
        Ok(list) => Json(json!({ "app_passwords": list })).into_response(),
        Err(response) => response,
    }
}

fn app_password_context(
    state: &WebmailState,
    headers: &HeaderMap,
) -> Result<(String, sqlx::PgPool), Response> {
    let address = state
        .users
        .signed_in(headers)
        .ok_or_else(|| reply(StatusCode::UNAUTHORIZED, "sign in first"))?;
    let pool = state.pool.clone().ok_or_else(|| {
        reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "app passwords are unavailable",
        )
    })?;
    Ok((address, pool))
}

#[derive(Deserialize)]
struct NewAppPassword {
    name: String,
    #[serde(default)]
    current: Option<String>,
}

/// Create an app password (the limit is the admin one); the plaintext is in
/// this reply only.
async fn add_app_password(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    client: crate::admin_audit::Client,
    Json(request): Json<NewAppPassword>,
) -> Response {
    let (address, pool) = match app_password_context(&state, &headers) {
        Ok(context) => context,
        Err(response) => return response,
    };
    // As for a password change: a stolen session alone must not mint a
    // password that outlives it, and the check shares the sign-in budget.
    if let Some(refused) =
        crate::passkeys::mailbox_password(&state.users, client, &address, request.current).await
    {
        return refused;
    }
    let (id, name, password) =
        match crate::mailbox_admin::app_password_add(&pool, &address, &request.name).await {
            Ok(created) => created,
            Err(response) => return response,
        };
    let _ = crate::admin_audit::spawn_record_as(
        &pool,
        format!("user:{address}"),
        crate::admin_audit::client_ip(client),
        "mailbox.app_password.add",
        &address,
        json!({ "id": id, "name": name }),
    )
    .await;
    let mut response = (
        StatusCode::CREATED,
        Json(json!({ "id": id, "name": name, "password": password.as_str() })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn revoke_app_password(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    client: crate::admin_audit::Client,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> Response {
    let (address, pool) = match app_password_context(&state, &headers) {
        Ok(context) => context,
        Err(response) => return response,
    };
    if let Err(response) = crate::mailbox_admin::app_password_revoke(&pool, &address, id).await {
        return response;
    }
    let _ = crate::admin_audit::spawn_record_as(
        &pool,
        format!("user:{address}"),
        crate::admin_audit::client_ip(client),
        "mailbox.app_password.revoke",
        &address,
        json!({ "id": id }),
    )
    .await;
    StatusCode::NO_CONTENT.into_response()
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
struct RuleCondition {
    /// `from`, `to`, `subject` or `body`.
    field: String,
    contains: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
struct InboxRule {
    /// The single condition of rules saved before conditions existed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    field: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    contains: String,
    /// Conditions; all must match, or any when `match_any`.
    #[serde(default)]
    conditions: Vec<RuleCondition>,
    #[serde(default)]
    match_any: bool,
    /// `move`, `copy`, `delete`, `forward` or `keep` (stay in the inbox and
    /// skip later rules).
    action: String,
    #[serde(default)]
    target: String,
    /// A rule turned off stays saved but is left out of the script.
    #[serde(default = "enabled_default", skip_serializing_if = "is_true")]
    enabled: bool,
}

fn enabled_default() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

impl InboxRule {
    fn all_conditions(&self) -> Vec<RuleCondition> {
        if self.conditions.is_empty() {
            vec![RuleCondition {
                field: self.field.clone(),
                contains: self.contains.clone(),
            }]
        } else {
            self.conditions.clone()
        }
    }
}

const MAX_RULE_CONDITIONS: usize = 10;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
struct MailSettings {
    #[serde(default)]
    vacation: Vacation,
    #[serde(default)]
    rules: Vec<InboxRule>,
    /// File mail the spam filter tagged (`X-Spam: Yes`) into Junk (on unless
    /// the user turned it off; delivery does it for mailboxes with no script).
    #[serde(default = "spam_to_junk_default")]
    spam_to_junk: bool,
}

fn spam_to_junk_default() -> bool {
    true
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
fn settings_script(settings: &MailSettings) -> Result<String, &'static str> {
    if settings.rules.len() > 50 {
        return Err("at most 50 rules");
    }
    let mut body = String::new();
    let mut fileinto = false;
    let mut copy = false;
    let mut body_test = false;
    // First, so later rules and automatic replies never see spam.
    if settings.spam_to_junk {
        fileinto = true;
        body.push_str(
            "if anyof (header :is \"x-spam\" \"yes\", header :is \"x-spam-flag\" \"yes\") \
{ fileinto \"Junk\"; stop; }\n",
        );
    }
    for rule in &settings.rules {
        let conditions = rule.all_conditions();
        if conditions.is_empty() || conditions.len() > MAX_RULE_CONDITIONS {
            return Err("a rule needs 1 to 10 conditions");
        }
        // Needles per field, in first-seen order. "Any" conditions on one
        // field share a single test with a string list, so delivery searches
        // the field once per rule; "all" conditions each need their own test.
        let mut groups: Vec<(&str, Vec<String>)> = Vec::new();
        for condition in &conditions {
            let needle = condition.contains.trim();
            if needle.is_empty() || needle.len() > 200 {
                return Err("every condition needs a text to look for");
            }
            let field = condition.field.as_str();
            if !["from", "to", "subject", "body"].contains(&field) {
                return Err("unknown rule condition");
            }
            match groups
                .iter_mut()
                .find(|(f, _)| rule.match_any && *f == field)
            {
                Some((_, needles)) => needles.push(sieve_string(needle)),
                None => groups.push((field, vec![sieve_string(needle)])),
            }
        }
        let mut tests = Vec::new();
        for (field, needles) in groups {
            let keys = if needles.len() == 1 {
                needles.concat()
            } else {
                format!("[{}]", needles.join(", "))
            };
            tests.push(match field {
                "from" => format!("address :contains \"from\" {keys}"),
                "to" => format!("address :contains [\"to\", \"cc\"] {keys}"),
                "subject" => format!("header :contains \"subject\" {keys}"),
                _ => {
                    body_test = true;
                    format!("body :text :contains {keys}")
                }
            });
        }
        let test = if tests.len() == 1 {
            tests.remove(0)
        } else {
            format!(
                "{} ({})",
                if rule.match_any { "anyof" } else { "allof" },
                tests.join(", ")
            )
        };
        let target = rule.target.trim();
        let folder_ok = !target.is_empty() && target.len() <= 128 && !target.contains(['/', '\\']);
        let action = match rule.action.as_str() {
            "move" if folder_ok => {
                fileinto = true;
                format!("fileinto {}; stop;", sieve_string(target))
            }
            // A copy keeps the original in the inbox and lets later rules run.
            "copy" if folder_ok => {
                fileinto = true;
                copy = true;
                format!("fileinto :copy {};", sieve_string(target))
            }
            "delete" => "discard; stop;".to_owned(),
            "keep" => "keep; stop;".to_owned(),
            "forward" if valid_address(target) => format!("redirect {};", sieve_string(target)),
            _ => return Err("check the rule actions and targets"),
        };
        // Checked like the others, so turning it back on cannot fail.
        if rule.enabled {
            body.push_str(&format!("if {test} {{ {action} }}\n"));
        }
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
    // Always a script: with none, delivery files MX-marked spam in Junk.
    if body.is_empty() {
        body.push_str("keep;\n");
    }
    let mut extensions = Vec::new();
    if fileinto {
        extensions.push("\"fileinto\"");
    }
    if copy {
        extensions.push("\"copy\"");
    }
    if body_test {
        extensions.push("\"body\"");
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
    if script.len() > crate::sieve_store::MAX_SCRIPT_BYTES {
        return Err("the rules are too long; shorten or remove some");
    }
    Ok(script)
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
            // No script yet: spam goes to Junk (delivery applies this default).
            None => (
                MailSettings {
                    spam_to_junk: true,
                    ..MailSettings::default()
                },
                false,
            ),
            Some(text) => match settings_of(text) {
                Some(settings) => (settings, false),
                None => (MailSettings::default(), true),
            },
        };
        Ok(Json(json!({
            "vacation": settings.vacation,
            "rules": settings.rules,
            "spam_to_junk": settings.spam_to_junk,
            "custom_script": custom,
            "script": script.unwrap_or_default(),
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
        sieve.write(&address, &script).map_err(|_| {
            reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "mail rules could not be saved",
            )
        })?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

#[derive(Deserialize)]
struct RawScript {
    script: String,
}

/// A hand-written script: checked like ManageSieve, or the problem with it.
fn check_raw_script(text: &str) -> Result<String, String> {
    // Without the settings marker the form treats it as hand-written.
    let text = match text.lines().next() {
        Some(first) if first.starts_with(SETTINGS_MARKER) => {
            text.split_once('\n').map_or("", |(_, rest)| rest)
        }
        _ => text,
    };
    if text.len() > crate::sieve_store::MAX_SCRIPT_BYTES {
        return Err("the script is larger than 64 KB".into());
    }
    let parsed = crate::sieve::Validator::new(crate::sieve::Limits::default())
        .map_err(|_| "the script cannot be checked".to_owned())?
        .validate(text.as_bytes())
        .map_err(|error| format!("script error at {error}"))?;
    crate::sieve_exec::check_supported(&parsed)
        .map_err(|_| "the script uses a command delivery cannot run".to_owned())?;
    Ok(text.to_owned())
}

async fn put_sieve(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<RawScript>,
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
    let script = if request.script.trim().is_empty() {
        None
    } else {
        match check_raw_script(&request.script) {
            Ok(text) => Some(text),
            Err(problem) => return reply(StatusCode::BAD_REQUEST, &problem),
        }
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

/// The invitation (iTIP REQUEST) in a message, never one filed as junk.
fn invitation(mailbox: &UserMailbox, folder: &str, uid: u32) -> Result<String, Response> {
    let none = || reply(StatusCode::NOT_FOUND, "no invitation in this message");
    if folder.eq_ignore_ascii_case("Junk") {
        return Err(none());
    }
    let message = load(mailbox, folder, uid)?;
    if crate::spam_policy::is_junk(&message.raw) {
        return Err(none());
    }
    crate::itip::calendar_part(&message.raw, crate::itip::Method::Request).ok_or_else(none)
}

async fn invite(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<MessageQuery>,
) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    blocking(move || {
        let ics = invitation(&mailbox, &query.folder, query.uid)?;
        Ok(Json(crate::itip::describe(&ics)).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct InviteAnswer {
    folder: String,
    uid: u32,
    partstat: String,
}

/// Answer an invitation: REPLY to the organiser through submission (as the
/// invited identity), then file or (declined) remove the calendar copy.
async fn answer_invite(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(answer): Json<InviteAnswer>,
) -> Response {
    let Some((address, grant)) = state.users.session_grant(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let (Some((services, runtime)), Some(dav_root)) =
        (state.submit.get().cloned(), state.dav_root.clone())
    else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "sending is not configured");
    };
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let identities = match &state.pool {
        Some(pool) => identity_list(pool, &address).await,
        None => vec![address.clone()],
    };
    blocking(move || {
        let ics = invitation(&mailbox, &answer.folder, answer.uid)?;
        let me = crate::itip::invited_as(&ics, &identities)
            .ok_or_else(|| reply(StatusCode::FORBIDDEN, "you are not on the invitation"))?;
        // Checked before anything is sent.
        let path =
            crate::itip::invite_path(&dav_root, &address, &ics, &identities).map_err(|error| {
                match error.kind() {
                    std::io::ErrorKind::PermissionDenied => reply(
                        StatusCode::FORBIDDEN,
                        "this invitation claims to be organised by you",
                    ),
                    std::io::ErrorKind::AlreadyExists => reply(
                        StatusCode::CONFLICT,
                        "another event in your calendar has this invitation's ID",
                    ),
                    std::io::ErrorKind::InvalidData => reply(
                        StatusCode::CONFLICT,
                        "your calendar has a newer version of this invitation",
                    ),
                    _ => reply(StatusCode::BAD_REQUEST, "cannot answer this invitation"),
                }
            })?;
        // The shared DAV collection caps, before the answer goes out.
        if answer.partstat != "DECLINED" && !crate::dav_server::fits(&path, ics.len()) {
            return Err(reply(
                StatusCode::INSUFFICIENT_STORAGE,
                "your calendar is full",
            ));
        }
        let now = crate::util::unix_now();
        let (ics_reply, organizer) = crate::itip::reply_for(&ics, &me, &answer.partstat, now)
            .ok_or_else(|| reply(StatusCode::BAD_REQUEST, "cannot answer this invitation"))?;
        let recipients = [organizer];
        let message = crate::itip::compose(
            &me,
            &recipients,
            crate::itip::Method::Reply,
            &ics_reply,
            now,
        );
        services
            .submit_as(runtime, grant, &me, &recipients, &message)
            .map_err(|failure| reply(StatusCode::UNPROCESSABLE_ENTITY, &failure.text))?;
        if crate::itip::file_invite(&path, &ics, &me, &answer.partstat).is_err() {
            return Err(reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "answer sent; calendar unavailable",
            ));
        }
        Ok(Json(json!({ "answered": answer.partstat })).into_response())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maildir::{Maildir, MaildirLimits};

    #[test]
    fn trusted_senders_match_an_address_or_its_domain() {
        assert_eq!(
            trusted_entry(" News@Shop.Example "),
            Some("news@shop.example".into())
        );
        assert_eq!(trusted_entry("@shop.example"), Some("@shop.example".into()));
        for bad in [
            "",
            "shop.example",
            "a@b",
            "a b@c.example",
            "<a@c.example>",
            "a@@c.example",
        ] {
            assert_eq!(trusted_entry(bad), None, "{bad}");
        }
        let list = vec!["news@shop.example".to_owned(), "@bank.example".to_owned()];
        assert!(is_trusted(&list, "News@Shop.Example"));
        assert!(is_trusted(&list, "alerts@bank.example"));
        assert!(!is_trusted(&list, "other@shop.example"));
        assert!(!is_trusted(&list, "x@evilbank.example"));
        assert_eq!(
            sender_address("Shop News <News@Shop.Example>"),
            "news@shop.example"
        );
        assert_eq!(sender_address(" a@b.example "), "a@b.example");
        // A trusted address hidden in a comment or display name is not the sender.
        assert_eq!(
            sender_address("evil@x.example (<trusted@bank.example>)"),
            "evil@x.example"
        );
        assert_eq!(
            sender_address("\"<trusted@bank.example>\" <evil@x.example>"),
            "evil@x.example"
        );
        assert_eq!(
            strip_navigation_tags(
                "<META HTTP-EQUIV=\"refresh\" content=\"0;url=https://t.example\"><BASE href=\"https://x\"><meta charset=utf-8><p>hi</p>"
            ),
            "<meta charset=utf-8><p>hi</p>"
        );
    }

    #[test]
    fn remote_images_are_detected_and_view_links_verify() {
        assert!(has_remote_images(r#"<img SRC="https://t.example/p.gif">"#));
        assert!(has_remote_images(
            r#"<td style="background:url('http://x.example/b.png')">"#
        ));
        assert!(!has_remote_images(
            r#"<img src="data:image/png;base64,AA=="><a href="https://x.example">"#
        ));
        let link = view_link("ann@example.com", "INBOX.IT", 7).unwrap();
        let query: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(link.split_once('?').unwrap().1.as_bytes())
                .into_owned()
                .collect();
        let expires: u64 = query["e"].parse().unwrap();
        let tag: Vec<u8> = (0..query["s"].len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&query["s"][i..i + 2], 16).unwrap())
            .collect();
        let signed = |folder: &str, uid| view_signed("ann@example.com", folder, uid, expires);
        assert!(ring::hmac::verify(view_key(), signed("INBOX.IT", 7).as_bytes(), &tag).is_ok());
        assert!(ring::hmac::verify(view_key(), signed("INBOX.IT", 8).as_bytes(), &tag).is_err());
        assert!(ring::hmac::verify(view_key(), signed("INBOX", 7).as_bytes(), &tag).is_err());
    }

    #[test]
    fn sent_and_draft_copies_respect_the_operator_quota() {
        let dir = tempfile::tempdir().unwrap();
        let mail_root = dir.path().join("mail");
        std::fs::create_dir(&mail_root).unwrap();
        let config = crate::quota_report::QuotaConfig {
            users: vec![("ann@example.test".into(), 700)],
            ..Default::default()
        };
        crate::maildir_sink::install_store_quota(&mail_root, Arc::new(config));
        let message = [b'x'; 400];
        file_copy(&mail_root, "ann@example.test", "Drafts", &message, &['D']).unwrap();
        assert_eq!(
            file_copy(&mail_root, "ann@example.test", "Sent", &message, &['S']),
            Err(MailboxError::OverQuota)
        );
        // Another mailbox is not affected.
        file_copy(&mail_root, "bob@example.test", "Sent", &message, &['S']).unwrap();
    }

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
        let state = Arc::new(
            WebmailState::new(users, mail_root, None).with_authserv(Some("mx.example.test".into())),
        );
        state.enable_scheduled(
            crate::queue_spool::QueueSpool::open(dir.path().join("queue")).unwrap(),
        );
        (dir, state.router(), token, maildir_path)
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

    #[tokio::test]
    async fn anonymous_request_is_refused_before_the_body_is_read() {
        let (_dir, router, _token, _) = setup();
        // A body that never arrives: reading it would hang the request.
        let body = Body::from_stream(futures_util::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
        >());
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/user/mail/send")
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .unwrap();
        let response =
            tokio::time::timeout(std::time::Duration::from_secs(5), router.oneshot(request))
                .await
                .expect("refused without reading the body")
                .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_shared_mailbox_is_read_only_and_needs_a_grant() {
        let (_dir, router, token, _) = setup();
        let with_header = |method: &str, uri: &str, mailbox: &str, body: Option<&str>| {
            let mut builder = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(DELEGATE_HEADER, mailbox);
            if body.is_some() {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
            }
            let request = builder
                .body(body.map_or_else(Body::empty, |b| Body::from(b.to_owned())))
                .unwrap();
            let router = router.clone();
            async move { router.oneshot(request).await.unwrap().status() }
        };
        // No grant (no database here): refused, never the own mailbox instead.
        let list = "/api/v1/user/mail/messages?folder=INBOX";
        assert_eq!(
            with_header("GET", list, "boss@example.test", None).await,
            StatusCode::FORBIDDEN
        );
        // Writes and sending are refused before any grant lookup.
        for (method, uri, body) in [
            (
                "POST",
                "/api/v1/user/mail/flags",
                Some(r#"{"folder":"INBOX","uids":[1],"add":["\\Seen"]}"#),
            ),
            (
                "POST",
                "/api/v1/user/mail/delete",
                Some(r#"{"folder":"INBOX","uids":[1]}"#),
            ),
            (
                "POST",
                "/api/v1/user/mail/send",
                Some(r#"{"to":["x@example.org"]}"#),
            ),
            ("GET", "/api/v1/user/mail/settings", None),
            // The push stream reports the own mailbox's counts only.
            ("GET", "/api/v1/user/mail/events", None),
        ] {
            assert_eq!(
                with_header(method, uri, "boss@example.test", body).await,
                StatusCode::FORBIDDEN,
                "{method} {uri}"
            );
        }
        // The own address is simply the own mailbox.
        assert_eq!(
            with_header("GET", list, "Alice@example.test", None).await,
            StatusCode::OK
        );
        let (status, body, _) = call(
            &router,
            "GET",
            "/api/v1/user/mail/shared",
            Some(&token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["mailboxes"],
            json!([])
        );
    }

    #[tokio::test]
    async fn own_app_passwords_need_a_session_the_own_mailbox_and_the_password() {
        let dir = tempfile::tempdir().unwrap();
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
        // The database is down: whatever reaches it answers 503.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(500))
            .connect_lazy("postgres://u:p@127.0.0.1:1/x")
            .unwrap();
        let router =
            Arc::new(WebmailState::new(users, dir.path().join("mail"), None).with_pool(pool))
                .router();
        let list = "/api/v1/user/app-passwords";
        let one = "/api/v1/user/app-passwords/7";
        let create = r#"{"name":"phone","current":"secret password"}"#;
        for (method, uri, body) in [
            ("GET", list, None),
            ("POST", list, Some(create)),
            ("DELETE", one, None),
        ] {
            let (status, _, _) = call(&router, method, uri, None, body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            // Never for a shared mailbox, read or write.
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(DELEGATE_HEADER, "boss@example.test")
                .header(header::CONTENT_TYPE, "application/json")
                .body(body.map_or_else(Body::empty, |b| Body::from(b.to_owned())))
                .unwrap();
            let status = router.clone().oneshot(request).await.unwrap().status();
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        }
        // Creating needs the account password, checked before anything else.
        let (status, body, _) = call(
            &router,
            "POST",
            list,
            Some(&token),
            Some(r#"{"name":"phone"}"#),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(String::from_utf8_lossy(&body).contains("current password"));
        // With one, the check runs (its database is down here).
        let (status, _, _) = call(&router, "POST", list, Some(&token), Some(create)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, _, _) = call(&router, "GET", list, Some(&token), None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, _, _) = call(&router, "DELETE", one, Some(&token), None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, _, _) = call(
            &router,
            "DELETE",
            "/api/v1/user/app-passwords/x",
            Some(&token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn only_send_and_draft_accept_large_bodies() {
        let (_dir, router, token, _) = setup();
        let big = format!("{{\"pad\":\"{}\"}}", "a".repeat(2 * SMALL_BODY_BYTES));
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/flags",
            Some(&token),
            Some(&big),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/draft",
            Some(&token),
            Some(&big),
        )
        .await;
        assert_ne!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn one_account_cannot_take_every_large_body_slot() {
        let slots = BodySlots::new(3, 2);
        let a1 = slots.try_acquire("ann@example.test").unwrap();
        let _a2 = slots.try_acquire("ANN@example.test").unwrap();
        assert!(
            slots.try_acquire("ann@example.test").is_none(),
            "per-user cap"
        );
        let _b1 = slots.try_acquire("bob@example.test").unwrap();
        assert!(
            slots.try_acquire("bob@example.test").is_none(),
            "global cap"
        );
        drop(a1);
        assert!(slots.try_acquire("bob@example.test").is_some());
    }

    #[test]
    fn search_stops_at_the_byte_budget() {
        let (dir, _router, _token, _) = setup();
        let mut mailbox =
            UserMailbox::new(dir.path().join("mail"), MaildirMailboxLimits::default()).unwrap();
        mailbox
            .activate(&AuthenticatedUser {
                username: "alice".into(),
                domain: Some("example.test".into()),
            })
            .unwrap();
        let hello = parse_search("hello").unwrap();
        let (found, truncated) = search_folder(&mailbox, "INBOX", &hello, u64::MAX).unwrap();
        assert_eq!((found.len(), truncated), (1, false));
        let (found, truncated) = search_folder(&mailbox, "INBOX", &hello, 10).unwrap();
        assert_eq!((found.len(), truncated), (0, true));
    }

    fn json_of(bytes: &[u8]) -> Value {
        serde_json::from_slice(bytes).unwrap()
    }

    #[test]
    fn display_names_with_commas_stay_one_mailbox() {
        let from = format!("{} <a@example.test>", display_name("Doe, \"J\\\" Jane"));
        assert_eq!(from, r#""Doe, \"J\\\" Jane" <a@example.test>"#);
        assert_eq!(crate::activesync::addresses(&from), vec!["a@example.test"]);
        assert!(display_name("Dö, Jane").starts_with("=?UTF-8?B?"));
    }

    #[test]
    fn settings_become_a_valid_round_tripping_script() {
        let settings: MailSettings = serde_json::from_str(
            r#"{"vacation":{"enabled":true,"subject":"Away \"now\"","message":"Back on Monday.\nRegards","days":5},
                "rules":[{"field":"from","contains":"boss@example.org","action":"move","target":"Important"},
                         {"field":"subject","contains":"[spam]","action":"delete"}]}"#,
        )
        .unwrap();
        let script = settings_script(&settings).unwrap();
        assert_eq!(settings_of(&script), Some(settings));
        // The text must parse and be executable by the delivery interpreter.
        let parsed = crate::sieve::Validator::new(crate::sieve::Limits::default())
            .unwrap()
            .validate(script.as_bytes())
            .unwrap();
        crate::sieve_exec::check_supported(&parsed).unwrap();
        assert!(settings_of("keep;").is_none());
        // Turning everything off still writes a script, or delivery would
        // fall back to filing spam in Junk.
        let off = settings_script(&MailSettings::default()).unwrap();
        assert_eq!(settings_of(&off), Some(MailSettings::default()));
        assert!(off.ends_with("\nkeep;\n"));
        // Several conditions, body included, matched all or any.
        let settings: MailSettings = serde_json::from_str(
            r#"{"rules":[{"conditions":[{"field":"from","contains":"shop.example"},{"field":"body","contains":"invoice"}],"action":"move","target":"INBOX.Bills"},
                         {"conditions":[{"field":"subject","contains":"sale"},{"field":"to","contains":"list@"}],"match_any":true,"action":"delete"}]}"#,
        )
        .unwrap();
        assert!(settings.spam_to_junk, "on unless turned off");
        let script = settings_script(&settings).unwrap();
        assert!(
            script.contains("require [\"fileinto\", \"body\"];"),
            "{script}"
        );
        assert!(script.contains("if allof (address :contains \"from\" \"shop.example\", body :text :contains \"invoice\") { fileinto \"INBOX.Bills\"; stop; }"), "{script}");
        assert!(script.contains("if anyof (header :contains \"subject\" \"sale\", address :contains [\"to\", \"cc\"] \"list@\") { discard; stop; }"), "{script}");
        assert_eq!(settings_of(&script).unwrap(), settings);
        crate::sieve::Validator::new(crate::sieve::Limits::default())
            .unwrap()
            .validate(script.as_bytes())
            .unwrap();
        let bad: MailSettings = serde_json::from_str(
            r#"{"rules":[{"field":"from","contains":"x","action":"forward","target":"nope"}]}"#,
        )
        .unwrap();
        assert!(settings_script(&bad).is_err());
    }

    #[test]
    fn rules_group_any_conditions_and_skip_disabled_ones() {
        let settings: MailSettings = serde_json::from_str(
            r#"{"spam_to_junk":false,"rules":[
                {"conditions":[{"field":"from","contains":"a.example"},{"field":"subject","contains":"x"},{"field":"from","contains":"b.example"}],"match_any":true,"action":"delete"},
                {"conditions":[{"field":"body","contains":"one"},{"field":"body","contains":"two"}],"action":"move","target":"Both"},
                {"field":"from","contains":"off@example.org","action":"move","target":"Off","enabled":false}]}"#,
        )
        .unwrap();
        let script = settings_script(&settings).unwrap();
        assert!(script.contains("if anyof (address :contains \"from\" [\"a.example\", \"b.example\"], header :contains \"subject\" \"x\") { discard; stop; }"), "{script}");
        assert!(
            script
                .contains("if allof (body :text :contains \"one\", body :text :contains \"two\")"),
            "{script}"
        );
        assert!(!script.contains("off@example.org\") {"), "{script}");
        // Stored with the rule turned off; rules that are on omit the field.
        let back = settings_of(&script).unwrap();
        assert_eq!(back, settings);
        assert!(!back.rules[2].enabled && back.rules[0].enabled);
        assert!(
            serde_json::to_value(&back.rules[0])
                .unwrap()
                .get("enabled")
                .is_none()
        );
        // A rule that is off is still checked.
        let bad: MailSettings = serde_json::from_str(
            r#"{"rules":[{"field":"from","contains":"x","action":"forward","target":"nope","enabled":false}]}"#,
        )
        .unwrap();
        assert!(settings_script(&bad).is_err());
    }

    #[test]
    fn fifty_full_body_rules_fit_the_delivery_work_budget() {
        // 50 rules x 10 "all" body conditions that all match, on the largest
        // body a test searches: every rule runs (copy does not stop).
        let condition = r#"{"field":"body","contains":"a"}"#;
        let rule = format!(
            r#"{{"conditions":[{}],"action":"copy","target":"Hit"}}"#,
            [condition; MAX_RULE_CONDITIONS].join(",")
        );
        let json = format!(
            r#"{{"spam_to_junk":false,"rules":[{}]}}"#,
            [rule.as_str(); 50].join(",")
        );
        let settings: MailSettings = serde_json::from_str(&json).unwrap();
        let script = settings_script(&settings).unwrap();
        let parsed = crate::sieve::Validator::new(crate::sieve::Limits::default())
            .unwrap()
            .validate(script.as_bytes())
            .unwrap();
        let mut message = b"From: a@example.org\r\nSubject: s\r\n\r\n".to_vec();
        message.extend(std::iter::repeat_n(b'a', crate::sieve_exec::MAX_BODY_TEXT));
        let view = crate::sieve_exec::MessageView::new(&message, None, "u@example.org").unwrap();
        let outcome = crate::sieve_exec::execute(&parsed, &view).unwrap();
        assert_eq!(outcome.actions.len(), 50, "a rule was skipped");
    }

    #[test]
    fn conversations_group_by_references_then_subject() {
        let item = |id: &str, parents: &[&str], subject: &str, from: &str, to: &str| {
            let (subject, is_reply) = base_subject(subject);
            ThreadHeaders {
                id: (!id.is_empty()).then(|| id.to_owned()),
                parents: parents.iter().map(|p| (*p).to_owned()).collect(),
                subject,
                is_reply,
                from: Some(from.to_owned()),
                people: vec![from.to_owned(), to.to_owned()],
            }
        };
        let (me, ann, bob) = ("me@x", "ann@x", "bob@x");
        // Newest first, like the list.
        let items = [
            item("c@x", &["a@x", "b@x"], "Re: Re: Plan", ann, me),
            item("other@x", &[], "Lunch", ann, me),
            item("b@x", &["a@x"], "RE: Plan", me, ann),
            // Only In-Reply-To of the middle message: still the same thread.
            item("d@x", &["b@x"], "Aw: Plan", ann, me),
            item("a@x", &[], "Plan", me, ann),
            // No reference headers: joins by subject only as a reply to a
            // shared correspondent.
            item("", &[], "Fwd: lunch", me, ann),
            item("e@x", &[], "Lunch", bob, me),
            // A stranger's same-subject reply never joins another sender's mail.
            item("", &[], "Re: Lunch", bob, me),
        ];
        let owner = [me.to_owned()];
        assert_eq!(thread_groups(&items, &owner), vec![0, 1, 0, 0, 0, 1, 6, 6]);
        let strangers = [
            item("", &[], "Re: Invoice", bob, me),
            item("f@x", &[], "Invoice", ann, me),
        ];
        assert_eq!(thread_groups(&strangers, &owner), vec![0, 1]);
        // Mail sent from a send-as identity is the owner too: it does not
        // link unrelated same-subject mail from different people.
        let alias = "team@x";
        let via_alias = [
            item("", &[], "Re: Report", alias, ann),
            item("g@x", &[], "Report", bob, alias),
        ];
        assert_eq!(thread_groups(&via_alias, &owner), vec![0, 0]);
        let owner = [me.to_owned(), alias.to_owned()];
        assert_eq!(thread_groups(&via_alias, &owner), vec![0, 1]);
        assert_eq!(
            message_ids("<a@x> <b@x>\r\n <c@x>"),
            vec!["a@x", "b@x", "c@x"]
        );
        assert_eq!(base_subject("Re: FW: Hi"), ("hi".to_owned(), true));
        assert!(thread_groups(&[], &owner).is_empty());
    }

    #[test]
    fn cid_references_become_data_uris() {
        let part = |id: &str, media_type: &str, body: &[u8]| crate::mime::Part {
            media_type: media_type.into(),
            charset: None,
            filename: None,
            attachment: false,
            content_id: Some(id.into()),
            body: body.to_vec(),
        };
        let parts = [
            part("logo", "image/png", b"PNG"),
            part("x", "image/svg+xml", b"<svg/>"),
        ];
        let html = r#"<img src="cid:logo"><img src='cid:logo2'><img src="cid:x">"#;
        let (out, count) = inline_cid_images(html, &parts);
        assert_eq!(count, 1);
        assert_eq!(
            out,
            r#"<img src="data:image/png;base64,UE5H"><img src='cid:logo2'><img src="cid:x">"#
        );
        let (same, none) = inline_cid_images("<p>no images</p>", &parts);
        assert_eq!((same.as_str(), none), ("<p>no images</p>", 0));
        // Every inserted copy is charged: a 4 MiB image referenced five times
        // inlines twice, the rest stay `cid:` references.
        let big = [part("big", "image/png", &vec![0; 4 * 1024 * 1024])];
        let (out, count) = inline_cid_images(&r#"<img src="cid:big">"#.repeat(5), &big);
        assert_eq!(count, 1);
        assert_eq!(out.matches("data:image/png").count(), 2);
        assert_eq!(out.matches("cid:big").count(), 3);
    }

    #[test]
    fn zip_names_never_collide() {
        let mut used = std::collections::HashSet::new();
        // The third attachment is literally named like the dedup of the second.
        let names: Vec<String> = [(0, "a.txt"), (1, "a.txt"), (2, "1-a.txt"), (3, "1-a.txt")]
            .into_iter()
            .map(|(index, name)| unique_name(&mut used, index, name.to_owned()))
            .collect();
        assert_eq!(names, ["a.txt", "1-a.txt", "2-1-a.txt", "3-1-a.txt"]);
        let mut used: std::collections::HashSet<String> =
            ["a.txt", "1-a.txt"].map(String::from).into();
        assert_eq!(unique_name(&mut used, 1, "a.txt".into()), "1-2-a.txt");
    }

    #[test]
    fn zip_store_writes_a_valid_archive() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let files: Vec<(String, &[u8])> = vec![
            ("a.txt".into(), b"hello".as_slice()),
            ("b/ü.bin".into(), b"".as_slice()),
        ];
        let zip = zip_store(&files);
        let u16_at = |at: usize| u16::from_le_bytes([zip[at], zip[at + 1]]) as usize;
        let u32_at =
            |at: usize| u32::from_le_bytes([zip[at], zip[at + 1], zip[at + 2], zip[at + 3]]);
        // End of central directory: 22 bytes, no comment.
        let end = zip.len() - 22;
        assert_eq!(u32_at(end), 0x0605_4b50);
        assert_eq!(u16_at(end + 10), 2);
        let mut central = u32_at(end + 16) as usize;
        assert_eq!(central + u32_at(end + 12) as usize, end);
        for (name, data) in &files {
            assert_eq!(u32_at(central), 0x0201_4b50);
            let crc = u32_at(central + 16);
            assert_eq!(crc, crc32(data));
            assert_eq!(u32_at(central + 24) as usize, data.len());
            let name_len = u16_at(central + 28);
            assert_eq!(&zip[central + 46..central + 46 + name_len], name.as_bytes());
            // The local header it points to carries the same data.
            let local = u32_at(central + 42) as usize;
            assert_eq!(u32_at(local), 0x0403_4b50);
            assert_eq!(u16_at(local + 8), 0, "stored");
            assert_eq!(u32_at(local + 14), crc);
            let start = local + 30 + u16_at(local + 26) + u16_at(local + 28);
            assert_eq!(&zip[start..start + data.len()], *data);
            central += 46 + name_len;
        }
        assert_eq!(central, end);
    }

    #[test]
    fn spam_copy_rules_and_raw_scripts() {
        let settings: MailSettings = serde_json::from_str(
            r#"{"spam_to_junk":true,
                "rules":[{"field":"to","contains":"list@example.org","action":"copy","target":"Lists"}]}"#,
        )
        .unwrap();
        let script = settings_script(&settings).unwrap();
        assert!(script.contains("require [\"fileinto\", \"copy\"];"));
        assert!(script.contains("fileinto :copy \"Lists\";"));
        assert!(script.contains("header :is \"x-spam\" \"yes\""));
        assert_eq!(settings_of(&script), Some(settings));
        // The generated script passes the raw-editor check too, minus the marker.
        let raw = check_raw_script(&script).unwrap();
        assert!(!raw.starts_with(SETTINGS_MARKER));
        assert!(settings_of(&raw).is_none());
        let problem = check_raw_script("fileinto \"x\";").unwrap_err();
        assert!(problem.starts_with("script error at line 1"), "{problem}");
        assert!(check_raw_script("require \"editheader\";\naddheader \"X-A\" \"b\";").is_err());
        assert!(valid_canned(&[Canned {
            name: "Thanks".into(),
            text: "Thank you!".into()
        }]));
        assert!(!valid_canned(&[Canned {
            name: " ".into(),
            text: String::new()
        }]));
    }

    #[test]
    fn html_is_reduced_to_the_allowlist() {
        let cases = [
            (
                "<b>bold</b> <i>it</i> <u>u</u>",
                "<b>bold</b> <i>it</i> <u>u</u>",
            ),
            ("<script>alert(1)</script>ok", "ok"),
            ("<SCRIPT >x</ScRiPt >ok", "ok"),
            (
                "<style>p{}</style><p onclick=\"x()\" style=\"color:red\">p</p>",
                "<p>p</p>",
            ),
            (
                "<a href=\"javascript:alert(1)\">x</a>",
                "<a rel=\"noopener noreferrer\">x</a>",
            ),
            (
                "<a href=\" &#106;avascript:x\">x</a>",
                "<a rel=\"noopener noreferrer\">x</a>",
            ),
            (
                "<a href='https://e.org/?a=1&amp;b=\"2\"' target=_top>x</a>",
                "<a href=\"https://e.org/?a=1&amp;b=&quot;2&quot;\" rel=\"noopener noreferrer\">x</a>",
            ),
            (
                "<img src=\"http://track.example/x.gif\" onerror=alert(1)>",
                "",
            ),
            (
                "<img src=cid:img1 alt=\"a<b\">",
                "<img src=\"cid:img1\" alt=\"a&lt;b\">",
            ),
            ("<img src=\"data:text/html;base64,PHM+\">", ""),
            (
                "<iframe src=x></iframe><svg><script>x</script></svg>end",
                "end",
            ),
            ("1 < 2 > 0 <3", "1 &lt; 2 &gt; 0 &lt;3"),
            ("<!-- <script> -->ok<!doctype html>", "ok"),
            (
                "<blockquote><div>q",
                "<blockquote><div>q</div></blockquote>",
            ),
            ("<ul><li>a</ul></b>", "<ul><li>a</li></ul>"),
            ("<custom-tag>t</custom-tag><br/>", "t<br>"),
            ("<b title=\"x>y\">t</b>", "<b>t</b>"),
            ("<b", ""),
        ];
        for (input, expected) in cases {
            assert_eq!(sanitize_html(input), expected, "{input}");
        }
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

    #[test]
    fn forwarding_html_mail_keeps_the_formatted_version_and_inline_images() {
        let original = "<html><head><style>p{color:red}</style></head><body class=\"x\"><p>Sale <img src=\"cid:logo1\"></p></body></html>";
        let text = "FYI <b>see</b>\n\n---------- Forwarded message ----------\nFrom: Shop <shop@example.org>\nSubject: Sale\n\nSale";
        let html = forward_html(text, original).unwrap();
        // The user's text and the forward header sit at the top of the original body.
        let body_at = html.find("<body class=\"x\">").unwrap();
        let mine_at = html.find("FYI &lt;b&gt;see&lt;/b&gt;").unwrap();
        assert!(body_at < mine_at && mine_at < html.find("<p>Sale").unwrap());
        assert!(html.contains("From: Shop &lt;shop@example.org&gt;<br>Subject: Sale</div>"));
        assert!(html.contains("<style>p{color:red}</style>"));
        assert!(forward_html("marker removed", original).is_none());

        let mut request: SendRequest = serde_json::from_str(
            &json!({"to": ["bob@example.org"], "subject": "Fw: Sale", "text": text}).to_string(),
        )
        .unwrap();
        request.forwarded_html = Some(ForwardedHtml {
            html,
            inline: vec![crate::mime::Part {
                media_type: "image/png".into(),
                charset: None,
                filename: None,
                attachment: false,
                content_id: Some("logo1".into()),
                body: b"PNG".to_vec(),
            }],
        });
        let (message, _) = compose("alice@example.test", &request, 0).unwrap();
        let raw = String::from_utf8(message).unwrap();
        assert!(raw.contains("Content-Type: multipart/alternative;"));
        assert!(raw.contains("Content-Type: multipart/related;"));
        assert!(raw.contains("Content-ID: <logo1>"));
        let parts = crate::mime::parts(raw.as_bytes());
        assert!(
            parts
                .iter()
                .any(|p| p.media_type == "text/plain" && p.text().contains("Forwarded message"))
        );
        assert!(
            parts
                .iter()
                .any(|p| p.media_type == "text/html" && p.text().contains("cid:logo1"))
        );
        assert!(
            parts
                .iter()
                .any(|p| p.content_id.as_deref() == Some("logo1") && p.body == b"PNG")
        );
    }

    #[test]
    fn non_ascii_attachment_names_use_rfc2231() {
        let long = format!("Rechnung_März_{}.pdf", "ü".repeat(40));
        for name in ["Rechnung_März.pdf", long.as_str()] {
            let request: SendRequest = serde_json::from_value(serde_json::json!({
                "to": ["bob@example.org"],
                "text": "hi",
                "attachments": [{"name": name, "type": "application/pdf", "data": "aGk="}]
            }))
            .unwrap();
            let (message, _) = compose("alice@example.test", &request, 0).unwrap();
            let text = String::from_utf8(message).unwrap();
            assert!(!text.contains("filename=\"=?"), "{text}");
            assert!(text.contains("filename*"), "{text}");
            assert!(text.lines().all(|line| line.len() <= 998));
            let parts = crate::mime::parts(text.as_bytes());
            assert_eq!(parts[1].filename.as_deref(), Some(name));
        }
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
    async fn autosave_replaces_the_previous_draft_and_html_is_sanitised() {
        let (_dir, router, token, maildir_path) = setup();
        let token = Some(token.as_str());
        let drafts = || {
            std::fs::read_dir(maildir_path.join(".Drafts").join("cur"))
                .unwrap()
                .map(|e| std::fs::read(e.unwrap().path()).unwrap())
                .collect::<Vec<_>>()
        };
        let save = |body: String| {
            let router = router.clone();
            async move {
                let (status, body, _) = call(
                    &router,
                    "POST",
                    "/api/v1/user/mail/draft",
                    token,
                    Some(&body),
                )
                .await;
                assert_eq!(status, StatusCode::OK);
                json_of(&body)["uid"].as_u64().unwrap()
            }
        };
        let first = save(r#"{"subject":"Plan","text":"v1"}"#.to_owned()).await;
        let html =
            "<p onclick=\"x()\">Hi <b>Bob</b><img src=\"cid:img1\"></p><script>alert(1)</script>";
        let second = save(
            json!({
                "subject": "Plan", "text": "Hi Bob", "html": html, "replace_uid": first,
                "attachments": [{"name": "p.png", "type": "image/png", "data": "iVBORw==", "cid": "img1"}],
            })
            .to_string(),
        )
        .await;
        assert_ne!(first, second);
        let saved = drafts();
        assert_eq!(saved.len(), 1, "the autosave replaced the first draft");
        let raw = String::from_utf8(saved[0].clone()).unwrap();
        assert!(raw.contains("multipart/alternative") && raw.contains("multipart/related"));
        assert!(raw.contains("Content-ID: <img1>"));
        assert!(
            !raw.contains("Content-Disposition: attachment"),
            "inline, not attached"
        );
        let parts = crate::mime::parts(raw.as_bytes());
        let html_part = parts.iter().find(|p| p.media_type == "text/html").unwrap();
        assert!(
            html_part
                .text()
                .contains("<body><p>Hi <b>Bob</b><img src=\"cid:img1\"></p></body>"),
            "{}",
            html_part.text()
        );
        assert!(!html_part.text().contains("script") && !html_part.text().contains("onclick"));
        assert_eq!(
            parts
                .iter()
                .find(|p| p.media_type == "text/plain")
                .unwrap()
                .text(),
            "Hi Bob"
        );

        // Send later: past and too distant times are refused before anything else.
        let now = crate::util::unix_now();
        for at in [now - 60, now + MAX_SCHEDULE_SECS + 3600] {
            let body = json!({"to": ["bob@example.org"], "text": "x", "send_at": at}).to_string();
            let (status, _, _) = call(
                &router,
                "POST",
                "/api/v1/user/mail/send",
                token,
                Some(&body),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "send_at {at}");
        }
        assert_eq!(schedule_time(Some(now + 3600), now), Ok(Some(now + 3600)));
        assert_eq!(schedule_time(None, now), Ok(None));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scheduled_sends_are_listed_and_cancelled_only_by_their_owner() {
        let (dir, router, token, maildir_path) = setup();
        let token = Some(token.as_str());
        let forwarder = crate::alias_forward::QueueForwarder::new(
            crate::queue_spool::QueueSpool::open(dir.path().join("queue")).unwrap(),
            crate::queue_spool::QueuePolicy::default(),
        )
        .unwrap();
        let later = crate::util::unix_now() + 3600;
        let message = |subject: &str| {
            format!(
                "From: alice@example.test\r\nTo: bob@example.org\r\nSubject: {subject}\r\nMessage-ID: <{subject}@example.test>\r\n\r\nhi\r\n"
            )
        };
        use crate::alias_forward::AliasForwarder as _;
        // Alice's job (sent through a shared alias), Bob's job, and one of
        // Alice's that is already due (no longer cancellable).
        for (owner, subject, at) in [
            ("alice@example.test", "mine", later),
            ("bob@example.test", "his", later),
            ("alice@example.test", "due", later - 7200),
        ] {
            forwarder
                .publish_scheduled(
                    Some("team@example.test"),
                    &["bob@example.org".to_owned()],
                    message(subject).as_bytes(),
                    at,
                    owner,
                )
                .unwrap();
        }
        crate::maildir::Maildir::create(maildir_path.join(".Sent"))
            .unwrap()
            .deliver(message("mine").as_bytes(), MaildirLimits::default())
            .unwrap();
        let (status, body, _) =
            call(&router, "GET", "/api/v1/user/mail/scheduled", token, None).await;
        assert_eq!(status, StatusCode::OK);
        let listed = json_of(&body)["scheduled"].as_array().unwrap().clone();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0]["subject"], "mine");
        assert_eq!(listed[0]["send_at"], later);
        let spool = crate::queue_spool::QueueSpool::open(dir.path().join("queue")).unwrap();
        let jobs = spool.list(10).unwrap().jobs;
        let id_of = |subject: &str| {
            jobs.iter()
                .find(|(_, j)| j.payload == message(subject).as_bytes())
                .unwrap()
                .1
                .id
                .clone()
        };
        let cancel = |id: String| {
            let router = router.clone();
            async move {
                let body = json!({ "id": id }).to_string();
                call(
                    &router,
                    "POST",
                    "/api/v1/user/mail/scheduled/cancel",
                    token,
                    Some(&body),
                )
                .await
                .0
            }
        };
        assert_eq!(cancel(id_of("his")).await, StatusCode::NOT_FOUND);
        assert_eq!(cancel(id_of("due")).await, StatusCode::NOT_FOUND);
        assert_eq!(cancel("../../etc".into()).await, StatusCode::NOT_FOUND);
        assert!(spool.contains(&id_of("his")) && spool.contains(&id_of("due")));
        assert_eq!(cancel(id_of("mine")).await, StatusCode::OK);
        assert!(!spool.contains(&id_of("mine")));
        // Back in Drafts, and the Sent copy filed when it was scheduled is gone.
        let count = |folder: &str| {
            std::fs::read_dir(maildir_path.join(folder).join("cur")).map_or(0, |d| d.count())
                + std::fs::read_dir(maildir_path.join(folder).join("new")).map_or(0, |d| d.count())
        };
        assert_eq!(count(".Drafts"), 1);
        assert_eq!(count(".Sent"), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn html_mail_opens_in_the_signed_view_with_remote_content_blocked() {
        let (_dir, router, token, maildir_path) = setup();
        Maildir::open(&maildir_path)
            .unwrap()
            .deliver(
                b"From: Shop <news@shop.example>\r\nSubject: Sale\r\n\
Content-Type: multipart/alternative; boundary=\"a\"\r\n\r\n\
--a\r\nContent-Type: text/plain\r\n\r\nSale!\r\n\
--a\r\nContent-Type: text/html\r\n\r\n<p style=\"color:red\">Sale!</p><img src=\"https://t.shop.example/p.gif\">\r\n--a--\r\n",
                MaildirLimits::default(),
            )
            .unwrap();
        let token = Some(token.as_str());
        let (_, body, _) = call(
            &router,
            "GET",
            "/api/v1/user/mail/messages?folder=INBOX",
            token,
            None,
        )
        .await;
        let list = json_of(&body);
        let uid = list["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["subject"] == "Sale")
            .unwrap()["uid"]
            .as_u64()
            .unwrap();
        let (_, body, _) = call(
            &router,
            "GET",
            &format!("/api/v1/user/mail/message?folder=INBOX&uid={uid}"),
            token,
            None,
        )
        .await;
        let message = json_of(&body);
        assert_eq!(message["remote_images"], true);
        assert_eq!(message["trusted"], false);
        assert_eq!(message["from_address"], "news@shop.example");
        let link = message["html_view"].as_str().unwrap().to_owned();

        // No session: the frame cannot send one; the signature is enough.
        let (status, html, headers) = call(&router, "GET", &link, None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&html).contains("<p style=\"color:red\">Sale!</p>"));
        let policy = headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(
            policy.contains("style-src 'unsafe-inline'") && policy.contains("img-src data:;"),
            "{policy}"
        );
        assert!(
            policy.contains("sandbox") && !policy.contains("allow-scripts"),
            "{policy}"
        );
        let (_, _, headers) = call(&router, "GET", &format!("{link}&remote=1"), None, None).await;
        assert!(
            headers[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("img-src data: https:")
        );
        // A changed message number is refused.
        let tampered = link.replace(&format!("u={uid}"), &format!("u={}", uid + 1));
        assert_eq!(
            call(&router, "GET", &tampered, None, None).await.0,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn zip_forward_copy_subscribe_and_empty() {
        let (_dir, router, token, maildir_path) = setup();
        let token = Some(token.as_str());
        let (_, body, _) = call(
            &router,
            "GET",
            "/api/v1/user/mail/messages?folder=INBOX",
            token,
            None,
        )
        .await;
        let list = json_of(&body);
        let invoice = list["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["subject"] == "Invoice")
            .unwrap()
            .clone();
        let uid = invoice["uid"].as_u64().unwrap();
        // Unrelated messages are their own conversation.
        assert_eq!(invoice["thread"], invoice["uid"]);

        let (status, zip, headers) = call(
            &router,
            "GET",
            &format!("/api/v1/user/mail/attachments.zip?folder=INBOX&uid={uid}"),
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], "application/zip");
        assert_eq!(
            zip,
            zip_store(&[("inv.pdf".to_owned(), b"hello".as_slice())])
        );

        // A forwarded draft carries the original attachment.
        let forward = format!(
            r#"{{"to":["bob@example.org"],"subject":"Fw: Invoice","text":"see below","forward":{{"folder":"INBOX","uid":{uid}}}}}"#
        );
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/draft",
            token,
            Some(&forward),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let drafts = maildir_path.join(".Drafts").join("cur");
        let saved = std::fs::read_dir(&drafts).unwrap().next().unwrap().unwrap();
        let saved = std::fs::read(saved.path()).unwrap();
        let parts = crate::mime::parts(&saved);
        assert_eq!(parts[1].filename.as_deref(), Some("inv.pdf"));
        assert_eq!(parts[1].body, b"hello");

        // Copy keeps the original; emptying Junk removes the copy.
        let copy = format!(r#"{{"folder":"INBOX","uids":[{uid}],"to":"Junk"}}"#);
        let (_, body, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/copy",
            token,
            Some(&copy),
        )
        .await;
        assert_eq!(json_of(&body)["copied"], 1);
        let count = |folder: &str| {
            let router = router.clone();
            let uri = format!("/api/v1/user/mail/messages?folder={folder}");
            async move { json_of(&call(&router, "GET", &uri, token, None).await.1)["total"].clone() }
        };
        assert_eq!(count("INBOX").await, 2);
        assert_eq!(count("Junk").await, 1);
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/folders/empty",
            token,
            Some(r#"{"name":"INBOX"}"#),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/folders/empty",
            token,
            Some(r#"{"name":"Junk"}"#),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(count("Junk").await, 0);

        // Mark a whole folder read.
        let inbox_unread = || {
            let router = router.clone();
            async move {
                let folders = json_of(
                    &call(&router, "GET", "/api/v1/user/mail/folders", token, None)
                        .await
                        .1,
                );
                folders["folders"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|f| f["name"] == "INBOX")
                    .unwrap()["unread"]
                    .clone()
            }
        };
        assert_ne!(inbox_unread().await, 0);
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/folders/read",
            token,
            Some(r#"{"name":"INBOX"}"#),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(inbox_unread().await, 0);

        // Subscriptions land in the IMAP server's file.
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/folders/subscribe",
            token,
            Some(r#"{"name":"Junk","subscribed":true}"#),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let file = std::fs::read_to_string(maildir_path.join("subscriptions")).unwrap();
        assert!(file.lines().any(|l| l == "Junk"));
        let (_, body, _) = call(&router, "GET", "/api/v1/user/mail/folders", token, None).await;
        let folders = json_of(&body);
        let junk = folders["folders"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == "Junk")
            .unwrap()
            .clone();
        assert_eq!(junk["subscribed"], true);
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/folders/subscribe",
            token,
            Some(r#"{"name":"Nope","subscribed":true}"#),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn search_covers_one_folder_or_all_of_them() {
        let (_dir, router, token, maildir_path) = setup();
        let token = Some(token.as_str());
        Maildir::open(maildir_path.join(".Junk"))
            .unwrap()
            .deliver(
                b"From: Eve <eve@example.org>\r\nSubject: Hello again\r\n\r\nhi\r\n",
                MaildirLimits::default(),
            )
            .unwrap();
        let search = |uri: &'static str| {
            let router = router.clone();
            async move {
                let (status, body, _) = call(&router, "GET", uri, token, None).await;
                assert_eq!(status, StatusCode::OK);
                json_of(&body)
            }
        };
        let inbox = search("/api/v1/user/mail/search?folder=INBOX&q=hello").await;
        assert_eq!(inbox["total"], 1, "{inbox}");
        assert!(inbox["messages"][0].get("folder").is_none());
        let all = search("/api/v1/user/mail/search?all=true&q=hello").await;
        assert_eq!(all["total"], 2, "{all}");
        let mut folders: Vec<&str> = all["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["folder"].as_str().unwrap())
            .collect();
        folders.sort_unstable();
        assert_eq!(folders, ["INBOX", "Junk"]);
        assert_eq!(all["truncated"], false);
        // A full page of hits stops before the other folders: that is truncated too.
        let inbox_dir = Maildir::open(maildir_path.clone()).unwrap();
        for _ in 0..SEARCH_RESULTS {
            inbox_dir
                .deliver(b"Subject: hello\r\n\r\nx\r\n", MaildirLimits::default())
                .unwrap();
        }
        let all = search("/api/v1/user/mail/search?all=true&q=hello").await;
        assert_eq!(all["total"], SEARCH_RESULTS, "{all}");
        assert_eq!(all["truncated"], true);
    }

    #[test]
    fn search_queries_parse_into_operators_and_words() {
        let terms =
            parse_search(r#"From:Bob subject:"Weekly Report" body:x Plain "a phrase" re: x:y"#)
                .unwrap();
        assert_eq!(terms.from, ["bob"]);
        assert_eq!(terms.subject, ["weekly report"]);
        assert_eq!(terms.body, ["x"]);
        assert_eq!(terms.words, ["plain", "a phrase", "re:", "x:y"]);
        let flags = parse_search("has:attachment is:unread is:flagged after:2026-01-02").unwrap();
        assert!(flags.attachment && flags.unread && flags.flagged);
        assert_eq!(flags.after, Some(1_767_312_000));
        assert_eq!(parse_search("has:pdf").unwrap().words, ["has:pdf"]);
        assert!(parse_search("before:2028-02-29").is_ok(), "leap day");
        for bad in [
            "",
            "  ",
            "before:2026-13-01",
            "after:yesterday",
            "before:",
            "before:2026-02-29",
            "after:2026-02-30",
            "after:2026-04-31",
            "after:2026-01-00",
        ] {
            assert!(parse_search(bad).is_err(), "{bad}");
        }
        assert!(parse_search(&"a ".repeat(SEARCH_TERMS + 1)).is_err());
        assert!(parse_search(&"a".repeat(SEARCH_QUERY_BYTES + 1)).is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn search_operators_phrases_dates_and_text_attachments() {
        let (_dir, router, token, maildir_path) = setup();
        deliver_one(
            &router,
            &token,
            &maildir_path,
            b"From: Carol <carol@example.org>\r\nTo: Dave <dave@example.org>\r\n\
Cc: Erin <erin@example.org>\r\nSubject: Weekly report for March\r\n\r\nThe numbers are fine.\r\n",
            "Weekly report for March",
        )
        .await;
        for (raw, subject) in [
            // HTML only: matched as visible text, not markup.
            (
                &b"From: Hal <hal@example.org>\r\nSubject: Html only\r\nContent-Type: text/html\r\n\r\n\
<p class=\"lychee\">Quarterly <b>report</b></p>\r\n"[..],
                "Html only",
            ),
            // A single-part attachment counts for has:attachment.
            (
                b"From: Ivy <ivy@example.org>\r\nSubject: Lone pdf\r\nContent-Type: application/pdf\r\n\
Content-Disposition: attachment; filename=\"x.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGk=\r\n",
                "Lone pdf",
            ),
            // multipart/mixed without an attachment does not.
            (
                b"From: Jo <jo@example.org>\r\nSubject: Mixed plain\r\n\
Content-Type: multipart/mixed; boundary=\"q\"\r\n\r\n--q\r\nContent-Type: text/plain\r\n\r\njust text\r\n--q--\r\n",
                "Mixed plain",
            ),
        ] {
            deliver_one(&router, &token, &maildir_path, raw, subject).await;
        }
        let files = deliver_one(
            &router,
            &token,
            &maildir_path,
            b"From: Fay <fay@example.org>\r\nSubject: Files\r\n\
Content-Type: multipart/mixed; boundary=\"m\"\r\n\r\n\
--m\r\nContent-Type: text/plain\r\n\r\nSee the files.\r\n\
--m\r\nContent-Type: text/csv; name=\"a.csv\"\r\n\
Content-Disposition: attachment; filename=\"a.csv\"\r\n\r\nname,animal\r\nx,zebracorn\r\n\
--m\r\nContent-Type: text/html; name=\"p.html\"\r\n\
Content-Disposition: attachment; filename=\"p.html\"\r\n\r\n<p><b class=\"kiwi\">mango</b></p>\r\n\
--m\r\nContent-Type: message/rfc822\r\n\r\n\
From: Gus <gus@example.org>\r\nSubject: Quarterly memo\r\n\r\npineapple\r\n--m--\r\n",
            "Files",
        )
        .await;
        let token = Some(token.as_str());
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/flags",
            token,
            Some(&format!(
                r#"{{"folder":"INBOX","uids":[{files}],"add":["\\Flagged","\\Seen"]}}"#
            )),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let search = |q: &str| {
            let router = router.clone();
            let uri = format!(
                "/api/v1/user/mail/search?folder=INBOX&q={}",
                q.replace('%', "%25")
                    .replace(' ', "%20")
                    .replace('"', "%22")
                    .replace('#', "%23")
                    .replace('ü', "%C3%BC")
            );
            async move {
                let (status, body, _) = call(&router, "GET", &uri, token, None).await;
                assert_eq!(status, StatusCode::OK, "{uri}");
                let found = json_of(&body);
                let subjects: Vec<String> = found["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|m| m["subject"].as_str().unwrap().to_owned())
                    .collect();
                (subjects, found)
            }
        };
        for (q, want) in [
            ("from:bob", &["First"][..]),
            ("from:jürgen", &["Invoice"]),
            ("to:erin", &["Weekly report for March"]),
            ("to:dave", &["Weekly report for March"]),
            ("to:carol", &[]),
            ("subject:invoice", &["Invoice"]),
            (r#"subject:"weekly report""#, &["Weekly report for March"]),
            (r#"subject:"report weekly""#, &[]),
            (r#""weekly report""#, &["Weekly report for March"]),
            ("march weekly", &["Weekly report for March"]),
            ("march zebracorn", &[]),
            ("body:numbers", &["Weekly report for March"]),
            ("body:weekly", &[]),
            // The PDF attachment decodes to "hello": only text parts count.
            ("body:hello", &["First"]),
            ("has:attachment", &["Files", "Lone pdf", "Invoice"]),
            (r#"body:"quarterly report""#, &["Html only"]),
            ("lychee", &[]),
            ("is:flagged", &["Files"]),
            ("is:unread has:attachment", &["Lone pdf", "Invoice"]),
            ("before:2000-01-01", &[]),
            ("after:2000-01-01 is:flagged", &["Files"]),
            ("before:2999-01-01 from:bob", &["First"]),
            ("after:2999-01-01 from:bob", &[]),
            ("label:x", &[]),
            ("kiwi", &[]),
        ] {
            assert_eq!(search(q).await.0, want, "{q}");
        }
        for q in ["zebracorn", "mango", "pineapple", "quarterly memo"] {
            let (subjects, found) = search(q).await;
            assert_eq!(subjects, ["Files"], "{q}");
            assert_eq!(found["messages"][0]["in_attachment"], true, "{q}");
        }
        let (_, found) = search("files").await;
        assert!(found["messages"][0].get("in_attachment").is_none());
        let (_, found) = search(r#"from:bob "Hello Alice" body:ALICE"#).await;
        assert_eq!(found["terms"], json!(["hello alice", "alice"]));
        let long = format!("/api/v1/user/mail/search?q={}", "a".repeat(600));
        for uri in [
            "/api/v1/user/mail/search?q=",
            "/api/v1/user/mail/search?q=before:2026-02-30x",
            "/api/v1/user/mail/search?q=before:2026-02-30",
            long.as_str(),
        ] {
            let (status, _, _) = call(&router, "GET", uri, token, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rules_apply_to_mail_already_in_the_inbox() {
        let (_dir, router, token, _) = setup();
        let token = Some(token.as_str());
        let apply = |rule: Value| {
            let router = router.clone();
            async move {
                let (status, body, _) = call(
                    &router,
                    "POST",
                    "/api/v1/user/mail/rules/apply",
                    token,
                    Some(json!({ "rule": rule }).to_string().as_str()),
                )
                .await;
                (
                    status,
                    if body.is_empty() {
                        Value::Null
                    } else {
                        json_of(&body)
                    },
                )
            }
        };
        let total = |folder: &'static str| {
            let router = router.clone();
            async move {
                let (_, body, _) =
                    call(&router, "GET", "/api/v1/user/mail/folders", token, None).await;
                json_of(&body)["folders"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|f| f["name"] == folder)
                    .map(|f| f["total"].as_u64().unwrap())
            }
        };
        // Old mail is never forwarded.
        let (status, _) = apply(
            json!({"field":"from","contains":"bob","action":"forward","target":"x@example.org"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // Keep: counted, nothing moves.
        let (status, result) =
            apply(json!({"field":"from","contains":"bob","action":"keep"})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            (result["matched"].as_u64(), result["moved"].as_u64()),
            (Some(1), Some(0))
        );
        // A header rule moves the matching message only.
        let (_, result) =
            apply(json!({"field":"from","contains":"bob@","action":"move","target":"Junk"})).await;
        assert_eq!(
            (result["matched"].as_u64(), result["moved"].as_u64()),
            (Some(1), Some(1))
        );
        assert_eq!(
            (total("INBOX").await, total("Junk").await),
            (Some(1), Some(1))
        );
        // A body rule reads the text; delete goes to Trash.
        let (_, result) =
            apply(json!({"field":"body","contains":"see ATTACHED","action":"delete"})).await;
        assert_eq!(result["deleted"].as_u64(), Some(1), "{result}");
        assert_eq!(
            (total("INBOX").await, total("Trash").await),
            (Some(0), Some(1))
        );
        assert_eq!(result["truncated"], false);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn applied_rules_move_more_than_one_request_of_mail() {
        let (_dir, router, token, maildir_path) = setup();
        let inbox = Maildir::open(&maildir_path).unwrap();
        for _ in 0..=MAX_UIDS {
            inbox
                .deliver(
                    b"From: list@example.org\r\nSubject: digest\r\n\r\nhi\r\n",
                    MaildirLimits::default(),
                )
                .unwrap();
        }
        let rule =
            json!({"rule": {"field":"from","contains":"list@","action":"move","target":"Junk"}});
        let (status, body, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/rules/apply",
            Some(token.as_str()),
            Some(rule.to_string().as_str()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let result = json_of(&body);
        assert_eq!(result["matched"].as_u64(), Some(MAX_UIDS as u64 + 1));
        assert_eq!(
            result["moved"].as_u64(),
            Some(MAX_UIDS as u64 + 1),
            "{result}"
        );
    }

    #[test]
    fn keep_rules_stay_in_the_inbox_and_stop() {
        let settings: MailSettings = serde_json::from_str(
            r#"{"spam_to_junk":false,"rules":[{"field":"from","contains":"boss@","action":"keep"},
                {"field":"subject","contains":"report","action":"move","target":"Reports"}]}"#,
        )
        .unwrap();
        let script = settings_script(&settings).unwrap();
        assert!(
            script.contains("if address :contains \"from\" \"boss@\" { keep; stop; }"),
            "{script}"
        );
        crate::sieve::Validator::new(crate::sieve::Limits::default())
            .unwrap()
            .validate(script.as_bytes())
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pins_and_labels_are_keywords_and_pinned_mail_lists_first() {
        let (_dir, router, token, _) = setup();
        let token = Some(token.as_str());
        let page = |offset: usize| {
            let router = router.clone();
            async move {
                let uri =
                    format!("/api/v1/user/mail/messages?folder=INBOX&offset={offset}&limit=1");
                let (_, body, _) = call(&router, "GET", &uri, token, None).await;
                json_of(&body)
            }
        };
        let first = page(1).await["messages"][0].clone();
        assert_eq!(first["subject"], "First");
        assert_eq!(first["keywords"], json!([]));
        let uid = first["uid"].as_u64().unwrap();
        let flags = |body: String| {
            let router = router.clone();
            async move {
                call(
                    &router,
                    "POST",
                    "/api/v1/user/mail/flags",
                    token,
                    Some(&body),
                )
                .await
                .0
            }
        };
        let status = flags(format!(
            r#"{{"folder":"INBOX","uids":[{uid}],"add":["$Pinned","Work"]}}"#
        ))
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        // The older, pinned message is first on page one and not repeated on page two.
        let one = page(0).await;
        assert_eq!(one["total"], 2);
        assert_eq!(one["messages"][0]["uid"], uid);
        assert_eq!(one["messages"][0]["keywords"], json!(["$Pinned", "Work"]));
        assert_eq!(page(1).await["messages"][0]["subject"], "Invoice");
        let (_, body, _) = call(
            &router,
            "GET",
            &format!("/api/v1/user/mail/message?folder=INBOX&uid={uid}"),
            token,
            None,
        )
        .await;
        assert_eq!(json_of(&body)["keywords"], json!(["$Pinned", "Work"]));
        let (_, body, _) = call(
            &router,
            "GET",
            "/api/v1/user/mail/search?folder=INBOX&q=hello",
            token,
            None,
        )
        .await;
        assert_eq!(
            json_of(&body)["messages"][0]["keywords"],
            json!(["$Pinned", "Work"])
        );
        // Not keywords: spaces, `\` and unknown system flags.
        for bad in [r#""two words""#, r#""a\\b""#, r#""\\Recent""#, r#""""#] {
            let status = flags(format!(
                r#"{{"folder":"INBOX","uids":[{uid}],"add":[{bad}]}}"#
            ))
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }
        let status = flags(format!(
            r#"{{"folder":"INBOX","uids":[{uid}],"remove":["$pinned"]}}"#
        ))
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(page(0).await["messages"][0]["subject"], "Invoice");
        // Moving keeps the label, mapped into the target folder's keywords.
        let body = format!(r#"{{"folder":"INBOX","uids":[{uid}],"to":"Junk"}}"#);
        call(
            &router,
            "POST",
            "/api/v1/user/mail/move",
            token,
            Some(&body),
        )
        .await;
        let (_, body, _) = call(
            &router,
            "GET",
            "/api/v1/user/mail/messages?folder=Junk",
            token,
            None,
        )
        .await;
        assert_eq!(json_of(&body)["messages"][0]["keywords"], json!(["Work"]));
    }

    #[tokio::test]
    async fn folder_policies_are_checked() {
        let (_dir, router, token, _) = setup();
        let token = Some(token.as_str());
        let path = "/api/v1/user/mail/folders/policy";
        for bad in [
            r#"{"name":"Junk","archive":"never"}"#,
            r#"{"name":"Junk","archive":"days","archive_days":0}"#,
            r#"{"name":"Junk","retention":"days","retention_days":36501}"#,
            r#"{"name":"Nope","retention":"never"}"#,
        ] {
            let (status, _, _) = call(&router, "POST", path, token, Some(bad)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }
        // Valid, but this test server has no database to keep it in.
        let good = r#"{"name":"Junk","archive":"inherit","retention":"days","retention_days":30}"#;
        let (status, _, _) = call(&router, "POST", path, token, Some(good)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let style = r##"{"folder_styles":{"Junk":{"favorite":true,"order":3,"count":"all"}}}"##;
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/styles",
            token,
            Some(style),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn label_colours_and_folder_styles_are_checked() {
        let (_dir, router, token, _) = setup();
        let token = Some(token.as_str());
        for bad in [
            r##"{"label_colors":{"Work":"#123456"}}"##,
            r##"{"label_colors":{"$Pinned":"#d13438"}}"##,
            r##"{"label_colors":{"two words":"#d13438"}}"##,
            r##"{"folder_styles":{"Work":{"color":"red","icon":"Folder"}}}"##,
            r##"{"folder_styles":{"Work":{"color":"","icon":"Unknown"}}}"##,
        ] {
            let (status, _, _) = call(
                &router,
                "POST",
                "/api/v1/user/mail/styles",
                token,
                Some(bad),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }
        let many: serde_json::Map<String, Value> = (0..=MAX_LABEL_COLORS)
            .map(|i| (format!("l{i}"), json!("#d13438")))
            .collect();
        let body = json!({ "label_colors": many }).to_string();
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/styles",
            token,
            Some(&body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // Valid, but this test server has no database to keep it in.
        let good = r##"{"label_colors":{"Work":"#d13438"},"folder_styles":{"Junk":{"color":"#0078d4","icon":"Work","favorite":true,"order":2,"count":"total"}}}"##;
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/styles",
            token,
            Some(good),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/styles",
            None,
            Some(good),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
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

        let bad = r#"{"folder":"INBOX","uids":[1],"add":["\\Evil"]}"#;
        let (status, _, _) =
            call(&router, "POST", "/api/v1/user/mail/flags", token, Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn move_and_delete_return_the_new_uids_for_undo() {
        let (_dir, router, token, maildir_path) = setup();
        let token = Some(token.as_str());
        let list = |folder: &'static str| {
            let router = router.clone();
            async move {
                let uri = format!("/api/v1/user/mail/messages?folder={folder}");
                let (_, body, _) = call(&router, "GET", &uri, token, None).await;
                json_of(&body)["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|m| (m["uid"].as_u64().unwrap(), m["subject"].clone()))
                    .collect::<Vec<_>>()
            }
        };
        // Mail already in Junk and Trash must not be in the returned uids.
        for folder in [".Junk", ".Trash"] {
            Maildir::open(maildir_path.join(folder))
                .unwrap()
                .deliver(b"Subject: Old\r\n\r\nold\r\n", MaildirLimits::default())
                .unwrap();
        }
        assert_eq!(list("Junk").await.len(), 1);
        assert_eq!(list("Trash").await.len(), 1);
        let inbox = list("INBOX").await;
        let (uid, subject) = inbox[0].clone();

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
        let moved = json_of(&body);
        assert_eq!(moved["moved"], 1);
        assert_eq!(moved["to"], "Junk");
        let junk = list("Junk").await;
        assert_eq!(junk.len(), 2);
        let new = junk.iter().find(|(_, s)| *s == subject).unwrap().0;
        assert_eq!(moved["uids"], json!([new]));

        // Undo: move the returned uids back.
        let undo = format!(
            r#"{{"folder":"Junk","uids":{},"to":"INBOX"}}"#,
            moved["uids"]
        );
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/move",
            token,
            Some(&undo),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list("Junk").await.len(), 1);
        let back = list("INBOX").await;
        assert_eq!(back.len(), inbox.len());
        assert!(back.iter().any(|(_, s)| *s == subject));

        // Delete to Trash returns the Trash uids; deleting there returns none.
        let (first, first_subject) = back[0].clone();
        let delete_body = format!(r#"{{"folder":"INBOX","uids":[{first}]}}"#);
        let (_, body, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/delete",
            token,
            Some(&delete_body),
        )
        .await;
        let deleted = json_of(&body);
        assert_eq!(deleted["deleted"], 1);
        assert_eq!(deleted["to"], "Trash");
        let trash = list("Trash").await;
        let new = trash.iter().find(|(_, s)| *s == first_subject).unwrap().0;
        assert_eq!(deleted["uids"], json!([new]));
        let purge = format!(r#"{{"folder":"Trash","uids":{}}}"#, deleted["uids"]);
        let (_, body, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/delete",
            token,
            Some(&purge),
        )
        .await;
        let purged = json_of(&body);
        assert_eq!(purged["deleted"], 1);
        assert!(purged.get("uids").is_none());
    }

    /// Deliver `raw` to alice's INBOX and return its uid (found by `subject`).
    async fn deliver_one(
        router: &Router,
        token: &str,
        maildir_path: &std::path::Path,
        raw: &[u8],
        subject: &str,
    ) -> u64 {
        Maildir::open(maildir_path)
            .unwrap()
            .deliver(raw, MaildirLimits::default())
            .unwrap();
        let (_, body, _) = call(
            router,
            "GET",
            "/api/v1/user/mail/messages?folder=INBOX",
            Some(token),
            None,
        )
        .await;
        json_of(&body)["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["subject"] == subject)
            .unwrap()["uid"]
            .as_u64()
            .unwrap()
    }

    #[tokio::test]
    async fn message_shows_only_our_own_auth_results_and_safe_unsubscribe_links() {
        let (_dir, router, token, maildir_path) = setup();
        let open = |uid: u64| {
            let router = router.clone();
            let token = token.clone();
            async move {
                let uri = format!("/api/v1/user/mail/message?folder=INBOX&uid={uid}");
                let (status, body, _) = call(&router, "GET", &uri, Some(&token), None).await;
                assert_eq!(status, StatusCode::OK);
                json_of(&body)
            }
        };
        let uid = deliver_one(
            &router,
            &token,
            &maildir_path,
            b"Authentication-Results: evil.example; spf=pass; dkim=pass; dmarc=pass\r\n\
Authentication-Results: MX.example.test;\r\n\tspf=fail smtp.mailfrom=bob@example.org;\r\n\
\tdkim=pass header.d=example.org;\r\n\tdmarc=fail\r\n\
List-Unsubscribe: <javascript:alert(1)>, <http://list.example/u>,\r\n\
\x20<mailto:leave@list.example?subject=unsubscribe>, <https://list.example/u?id=1>\r\n\
From: Bob <bob@example.org>\r\nSubject: Checked\r\n\r\nhi\r\n",
            "Checked",
        )
        .await;
        let data = open(uid).await;
        assert_eq!(
            data["auth"],
            json!({"spf": "fail", "dkim": "pass", "dmarc": "fail"}),
            "{data}"
        );
        assert_eq!(
            data["unsubscribe"],
            json!({
                "mailto": "mailto:leave@list.example?subject=unsubscribe",
                "https": "https://list.example/u?id=1",
            })
        );

        // A foreign id alone is no result; javascript: and http: are dropped.
        let uid = deliver_one(
            &router,
            &token,
            &maildir_path,
            b"Authentication-Results: evil.example; dmarc=pass\r\n\
List-Unsubscribe: <javascript:alert(1)>, <http://list.example/u>, <https://a b.example/>\r\n\
From: Eve <eve@example.org>\r\nSubject: Forged\r\n\r\nhi\r\n",
            "Forged",
        )
        .await;
        let data = open(uid).await;
        assert!(data["auth"].is_null(), "{data}");
        assert!(data["unsubscribe"].is_null(), "{data}");
        assert_eq!(data["list"], json!(false));

        let uid = deliver_one(
            &router,
            &token,
            &maildir_path,
            b"List-Id: Team <team.example.org>\r\nFrom: List <team@example.org>\r\n\
In-Reply-To: <a@x>\r\nSubject: Listed\r\n\r\nhi\r\n",
            "Listed",
        )
        .await;
        let data = open(uid).await;
        assert_eq!(data["list"], json!(true));
        assert_eq!(data["in_reply_to"], json!("<a@x>"));
    }

    #[tokio::test]
    async fn source_shows_the_raw_message_and_downloads_it_as_eml() {
        let (_dir, router, token, maildir_path) = setup();
        let uid = deliver_one(
            &router,
            &token,
            &maildir_path,
            b"From: Bob <bob@example.org>\r\nSubject: =?UTF-8?Q?Gr=C3=BC=C3=9Fe_=22a/b=22?=\r\n\r\nraw body\r\n",
            "Grüße \"a/b\"",
        )
        .await;
        let uri = format!("/api/v1/user/mail/source?folder=INBOX&uid={uid}");
        let (status, body, headers) = call(&router, "GET", &uri, Some(&token), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], "text/plain; charset=utf-8");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert!(headers.get(header::CONTENT_DISPOSITION).is_none());
        let text = String::from_utf8(body).unwrap();
        assert!(text.contains("Subject: =?UTF-8?Q?Gr") && text.contains("raw body"));

        let (status, body, headers) = call(
            &router,
            "GET",
            &format!("{uri}&download=true"),
            Some(&token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], "message/rfc822");
        assert_eq!(
            headers[header::CONTENT_DISPOSITION],
            "attachment; filename=\"Gr__e ab.eml\"; filename*=UTF-8''Gr%C3%BC%C3%9Fe%20ab.eml"
        );
        assert_eq!(String::from_utf8(body).unwrap(), text);

        let (status, _, _) = call(&router, "GET", &uri, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = call(
            &router,
            "GET",
            "/api/v1/user/mail/source?folder=INBOX&uid=999",
            Some(&token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn source_is_cut_with_a_note_and_eml_names_are_safe() {
        assert_eq!(source_text(b"abc", 4), "abc");
        let cut = source_text("aä bcdef".as_bytes(), 2);
        assert!(
            cut.starts_with("a\u{fffd}\n\n[Cut after 2 of 9 bytes."),
            "{cut}"
        );
        assert_eq!(eml_name(""), "message.eml");
        assert_eq!(eml_name(" ..\"/\r\n.. "), "message.eml");
        assert_eq!(eml_name("Re: Plan?"), "Re Plan.eml");
    }

    #[tokio::test]
    async fn mail_events_stream_count_changes_to_the_signed_in_user_only() {
        use http_body_util::BodyExt as _;
        let (_dir, router, token, maildir_path) = setup();
        let open = |token: Option<&str>| {
            let mut builder = Request::get("/api/v1/user/mail/events");
            if let Some(token) = token {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            router.clone().oneshot(builder.body(Body::empty()).unwrap())
        };
        assert_eq!(open(None).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            open(Some("not-a-session")).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        let response = open(Some(&token)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/event-stream"
        );
        assert_eq!(response.headers()["x-accel-buffering"], "no");
        let mut body = response.into_body();
        async fn next(body: &mut Body) -> String {
            let frame = tokio::time::timeout(std::time::Duration::from_secs(5), body.frame())
                .await
                .expect("an event in time")
                .unwrap()
                .unwrap();
            String::from_utf8(frame.into_data().unwrap().to_vec()).unwrap()
        }
        // First the current counts, then only what changed.
        let first = next(&mut body).await;
        let counts = json_of(first.strip_prefix("data: ").unwrap().trim().as_bytes());
        assert_eq!(
            counts["folders"][0],
            json!({ "name": "INBOX", "total": 2, "unread": 2 })
        );
        Maildir::open(&maildir_path)
            .unwrap()
            .deliver(b"Subject: New\r\n\r\nhi\r\n", MaildirLimits::default())
            .unwrap();
        let second = next(&mut body).await;
        assert!(second.contains("\"total\":3"), "{second}");
        assert!(!second.contains("Subject") && !second.contains("New"));

        // Three streams per account: a fourth waits until one closes.
        let two = open(Some(&token)).await.unwrap();
        let three = open(Some(&token)).await.unwrap();
        assert_eq!(three.status(), StatusCode::OK);
        assert_eq!(
            open(Some(&token)).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        drop(two);
        assert_eq!(open(Some(&token)).await.unwrap().status(), StatusCode::OK);
        drop(three);
        drop(body);

        // A mailbox that cannot be read ends the stream instead of spinning.
        let mut body = open(Some(&token)).await.unwrap().into_body();
        next(&mut body).await;
        std::fs::remove_dir_all(&maildir_path).unwrap();
        let end = tokio::time::timeout(std::time::Duration::from_secs(5), body.frame())
            .await
            .expect("the stream ends");
        assert!(end.is_none(), "{end:?}");
    }
}
