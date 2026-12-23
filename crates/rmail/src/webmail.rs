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
//!                                 "undo": true holds it 10 s so the cancel below takes it back,
//!                                 "draft_uid": the draft deleted once sent
//! POST /api/v1/user/mail/draft   same body; saved to Drafts -> {"uid"}; "replace_uid"
//!                                 removes the previous autosave
//! GET  /api/v1/user/mail/scheduled          the user's scheduled sends
//! POST /api/v1/user/mail/scheduled/cancel {"id"}  back to Drafts -> {"uid"} of the draft
//! POST /api/v1/user/mail/snooze   {"folder","uids":[..],"until"}  to Snoozed until then
//! POST /api/v1/user/mail/unsnooze {"folder":"Snoozed","uids":[..]}  back to the Inbox now
//! GET  /api/v1/user/mail/snoozed  {"snoozed":{"<uid>":until}} for the Snoozed folder
//! POST /api/v1/user/mail/unsubscribe {"folder","uid"}  RFC 8058 one-click POST by the server
//! GET  /api/v1/user/mail/push     {"key"}  VAPID key for a browser push subscription
//! POST /api/v1/user/mail/push     {"endpoint"}  "new mail" pushes (no payload) to it
//! POST /api/v1/user/mail/push/delete {"endpoint"}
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

use crate::admin_audit::reply;
use crate::imap::{AuthenticatedUser, FlagUpdate, Mailbox, MailboxError, Message, StoreMode};
use crate::maildir_mailbox::MaildirMailboxLimits;
use crate::user_mailbox::UserMailbox;
use crate::user_quarantine::UserQuarantineState;

mod account;
mod actions;
mod compose;
mod folders;
mod invites;
mod list;
mod prefs;
pub mod push;
mod read;
mod settings;
mod snooze;
pub(crate) use account::identity_list;
use account::*;
use actions::*;
pub(crate) use actions::{maildir_unique, move_and_learn, move_and_learn_opts};
use compose::*;
pub(crate) use compose::{
    DraftFile, MAX_ATTACHMENT_BYTES, PhoneDraft, SendRequest, Upload, base64_lines, compose,
    compose_draft, display_name, drop_draft, encode_header, file_copy, file_copy_named, file_draft,
    uid_of, valid_address,
};
use folders::*;
pub(crate) use folders::{EVENT_KEEPALIVE, EVENT_MAX_AGE, EVENT_POLL};
use invites::*;
use list::*;
pub(crate) use list::{
    SEARCH_READ_BYTES, SEARCH_TOTAL_BYTES, head_of, message_ids, search_parts, searchable_text,
    unspaced,
};
use prefs::*;
use push::{push_key, push_subscribe, push_unsubscribe};
use read::*;
pub(crate) use read::{listed_attachment, percent_encode};
use settings::*;
pub(crate) use settings::{ExternalReply, settings_script, stored_settings};
use snooze::*;
pub use snooze::{snooze_loop, sweep_snoozed};

const MAX_PAGE: usize = 200;
const MAX_UIDS: usize = 1000;
/// Enough of a message to read its headers for the list view.
const HEADER_PREFIX_BYTES: u64 = 64 * 1024;
/// Text/HTML bodies larger than this are cut in the reading pane.
const MAX_BODY_CHARS: usize = 2 * 1024 * 1024;

pub struct WebmailState {
    pub(crate) users: Arc<UserQuarantineState>,
    pub(crate) mail_root: PathBuf,
    pub(crate) learner: Option<crate::spam_learn::Learner>,
    /// Set once submission is configured; sending is refused until then.
    submit: std::sync::OnceLock<(crate::submit::SubmitServices, tokio::runtime::Handle)>,
    /// The users' Sieve scripts (`SIEVE_STORE_DIR`); settings need it.
    sieve: Option<Arc<crate::sieve_store::SieveLibrary>>,
    /// Preferences and password changes.
    pub(crate) pool: Option<sqlx::PgPool>,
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
    /// Each account's running search: a new one stops it ([`list::SearchRun`]).
    search_runs: list::SearchRuns,
    /// Concurrent attachment ZIP / raw `.eml` downloads.
    downloads: BodySlots,
    /// Cached VAPID keypair for Web Push notifications.
    vapid: tokio::sync::OnceCell<crate::jmap::Vapid>,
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
            search_runs: std::sync::Mutex::default(),
            downloads: BodySlots::new(8, 2),
            vapid: tokio::sync::OnceCell::const_new(),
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
        // Signing out ends the session's JMAP push subscriptions.
        self.users.set_pool(pool.clone());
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

    /// Submission services and runtime, once sending is configured.
    pub(crate) fn sending(
        &self,
    ) -> Option<(crate::submit::SubmitServices, tokio::runtime::Handle)> {
        self.submit.get().cloned()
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
            .route("/api/v1/user/mail/snooze", post(snooze))
            .route("/api/v1/user/mail/unsnooze", post(unsnooze))
            .route("/api/v1/user/mail/snoozed", get(snoozed))
            .route("/api/v1/user/mail/unsubscribe", post(one_click_unsubscribe))
            .route("/api/v1/user/mail/push", get(push_key).post(push_subscribe))
            .route("/api/v1/user/mail/push/delete", post(push_unsubscribe))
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

    pub(crate) fn open_address(&self, address: &str) -> Result<UserMailbox, Response> {
        let (username, domain) = address
            .split_once('@')
            .ok_or_else(|| reply(StatusCode::UNAUTHORIZED, "sign in first"))?;
        let mut mailbox = UserMailbox::new(&self.mail_root, MaildirMailboxLimits::default())
            .map_err(mailbox_error)?;
        // Moves, copies and deletes keep IMAP annotations (RFC 5257) in step.
        if let (Some(pool), Ok(runtime)) = (&self.pool, tokio::runtime::Handle::try_current()) {
            mailbox = mailbox.with_annotation_hooks(
                crate::imap_annotate::AnnotationStore::postgres(pool.clone(), runtime),
            );
        }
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
pub(crate) async fn shared_with(
    pool: &sqlx::PgPool,
    member: &str,
) -> Result<Vec<String>, sqlx::Error> {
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
        MailboxError::InvalidName => reply(StatusCode::BAD_REQUEST, "invalid mailbox name"),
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

pub(crate) fn has(flags: &[String], flag: &str) -> bool {
    flags.iter().any(|f| f.eq_ignore_ascii_case(flag))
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
                "<META HTTP-EQUIV=\"refresh\" content=\"0;url=https://t.example\"><BASE href=\"https://x\"><meta charset=utf-8><link rel=dns-prefetch href=//t.example><p>hi</p>"
            ),
            "<p>hi</p>"
        );
        // A `>` inside a quoted value ends no tag, and a stray `<` before a
        // tag hides nothing: each such tag goes whole, the text stays.
        for (html, kept) in [
            (
                "<meta content=\"0;url=https://t.example/?x=>\" http-equiv=\"refresh\"><p>hi</p>",
                "<p>hi</p>",
            ),
            ("<meta name=\"x\" content='a > b'><p>hi</p>", "<p>hi</p>"),
            (
                "<<link rel=preconnect href=https://t.example><p>hi</p>",
                "<<p>hi</p>",
            ),
            ("a < b <meta http-equiv=refresh content=0>c", "a < b c"),
            ("<p>cut <meta content=\"x>", "<p>cut "),
        ] {
            assert_eq!(strip_navigation_tags(html), kept, "{html}");
        }
    }

    #[test]
    fn images_load_unasked_only_for_a_trusted_sender_this_server_proved() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("example.test")).unwrap();
        let hosted = |domain: &str| hosted_domain(dir.path(), domain);
        let id = Some("mx.example.test");
        let mail = |head: &str| format!("{head}Subject: s\r\n\r\nhi\r\n").into_bytes();
        let passed =
            mail("Authentication-Results: mx.example.test; dmarc=pass\r\nFrom: a@shop.example\r\n");
        let failed =
            mail("Authentication-Results: mx.example.test; dmarc=fail\r\nFrom: a@shop.example\r\n");
        let foreign =
            mail("Authentication-Results: evil.example; dmarc=pass\r\nFrom: a@shop.example\r\n");
        let submitted = mail("From: colleague@example.test\r\n");
        // A hosted From over the MX carries our results: a claim only.
        let claimed = mail(
            "Authentication-Results: mx.example.test; dmarc=none\r\nFrom: ceo@example.test\r\n",
        );
        assert!(auto_images(true, &passed, id, hosted));
        assert!(auto_images(true, &submitted, id, hosted));
        assert!(!auto_images(false, &passed, id, hosted));
        assert!(!auto_images(true, &failed, id, hosted));
        assert!(!auto_images(true, &foreign, id, hosted));
        assert!(!auto_images(true, &claimed, id, hosted));
        assert!(!auto_images(true, &passed, None, hosted));
    }

    #[test]
    fn remote_images_are_detected_and_view_links_verify() {
        assert!(has_remote_images(r#"<img SRC="https://t.example/p.gif">"#));
        assert!(has_remote_images(
            r#"<td background='https://x.example/bg.png'>"#
        ));
        assert!(has_remote_images(
            r#"<img srcset="data:image/gif;base64,AA== 1x, https://cdn.example/hi.png 2x">"#
        ));
        assert!(has_remote_images(
            r#"<video poster="https://cdn.example/p.jpg"></video>"#
        ));
        assert!(has_remote_images(r#"<img src = "//cdn.example/p.png">"#));
        assert!(has_remote_images(
            r#"<td style="background:url( https://x.example/b.png )">"#
        ));
        assert!(has_remote_images(
            r#"<td style="background:url('http://x.example/b.png')">"#
        ));
        assert!(!has_remote_images(
            r#"<img src="data:image/png;base64,AA=="><a href="https://x.example">"#
        ));
        let link = view_link("5e55", "ann@example.com", "INBOX.IT", 7).unwrap();
        let query: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(link.split_once('?').unwrap().1.as_bytes())
                .into_owned()
                .collect();
        let expires: u64 = query["e"].parse().unwrap();
        let tag: Vec<u8> = (0..query["s"].len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&query["s"][i..i + 2], 16).unwrap())
            .collect();
        let signed = |session: &str, folder: &str, uid| {
            view_signed(session, "ann@example.com", folder, uid, expires)
        };
        let verifies = |text: String| ring::hmac::verify(view_key(), text.as_bytes(), &tag).is_ok();
        assert!(verifies(signed("5e55", "INBOX.IT", 7)));
        assert!(!verifies(signed("5e55", "INBOX.IT", 8)));
        assert!(!verifies(signed("5e55", "INBOX", 7)));
        assert!(!verifies(signed("0ther", "INBOX.IT", 7)));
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
        let (dir, state, token, maildir_path) = setup_state();
        (dir, state.router(), token, maildir_path)
    }

    fn setup_state() -> (tempfile::TempDir, Arc<WebmailState>, String, PathBuf) {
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
        (dir, state, token, maildir_path)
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
        let (dir, _router, _token, maildir_path) = setup();
        let inbox = Maildir::open(maildir_path).unwrap();
        for n in 1..=3 {
            inbox
                .deliver(
                    format!("Subject: hello {n}\r\n\r\nx\r\n").as_bytes(),
                    MaildirLimits::default(),
                )
                .unwrap();
        }
        let mut mailbox =
            UserMailbox::new(dir.path().join("mail"), MaildirMailboxLimits::default()).unwrap();
        mailbox
            .activate(&AuthenticatedUser {
                username: "alice".into(),
                domain: Some("example.test".into()),
            })
            .unwrap();
        let hello = parse_search("subject:hello").unwrap();
        let go = std::sync::atomic::AtomicBool::new(false);
        let inbox = ["INBOX".to_owned()];
        let page = |cursor: Option<&SearchKey>, budget: u64, stop| {
            let (found, next) =
                search_messages(&mailbox, &inbox, false, &hello, cursor, budget, stop, None)
                    .unwrap();
            let subjects: Vec<String> = found
                .iter()
                .map(|m| m["subject"].as_str().unwrap().to_owned())
                .collect();
            (subjects, next)
        };
        let (all, next) = page(None, u64::MAX, &go);
        assert_eq!((all.len(), next), (3, None));
        // A tiny budget reads one message a page: each goes on where the last
        // stopped, nothing twice, nothing missed, newest first.
        let (mut seen, mut cursor, mut pages) = (Vec::new(), None, 0);
        loop {
            let (subjects, next) = page(cursor.as_ref(), 1, &go);
            seen.extend(subjects);
            pages += 1;
            assert!(pages < 20, "no progress");
            let Some(next) = next else { break };
            // The cursor survives its text form.
            cursor = Some(next.to_string().parse().unwrap());
        }
        assert_eq!(seen, all);
        assert!(pages > 2, "{pages}");
        let stop = std::sync::atomic::AtomicBool::new(true);
        let (found, next) = page(None, u64::MAX, &stop);
        assert!(found.is_empty() && next.is_some(), "a stopped search ends");
        assert!("1:2".parse::<SearchKey>().is_err());
        assert!("x:2:INBOX".parse::<SearchKey>().is_err());
        assert_eq!(
            "-5:7:a:b".parse::<SearchKey>(),
            Ok(SearchKey {
                at: -5,
                uid: 7,
                folder: "a:b".into()
            })
        );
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

        // A long list is folded, not cut: every recipient shows in the header.
        let many: Vec<String> = (0..40)
            .map(|i| format!("recipient-number-{i}@example.org"))
            .collect();
        let long: SendRequest =
            serde_json::from_value(json!({ "to": many, "cc": many, "text": "x" })).unwrap();
        let (message, _) = compose("alice@example.test", &long, 0).unwrap();
        let fields = crate::mime::header_fields(crate::mime::split(&message).0);
        for name in ["to", "cc"] {
            let value = crate::mime::header(&fields, name).unwrap();
            assert!(many.iter().all(|a| value.contains(a.as_str())), "{name}");
        }
        assert!(message.split(|b| *b == b'\n').all(|line| line.len() < 998));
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
        // Undo send: held 10 s; an explicit send-later time wins; past times stay refused.
        assert_eq!(send_time(None, true, now), Ok(Some(now + 10)));
        assert_eq!(send_time(None, false, now), Ok(None));
        assert_eq!(send_time(Some(now + 3600), true, now), Ok(Some(now + 3600)));
        assert!(send_time(Some(now - 1), true, now).is_err());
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
        let body = json!({ "id": id_of("mine") }).to_string();
        let (status, reply, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/scheduled/cancel",
            token,
            Some(&body),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // "Undo" reopens the draft by this UID.
        assert!(json_of(&reply)["uid"].as_u64().is_some(), "{reply:?}");
        assert!(!spool.contains(&id_of("mine")));
        // Back in Drafts, and the Sent copy filed when it was scheduled is gone.
        let count = |folder: &str| {
            std::fs::read_dir(maildir_path.join(folder).join("cur")).map_or(0, |d| d.count())
                + std::fs::read_dir(maildir_path.join(folder).join("new")).map_or(0, |d| d.count())
        };
        assert_eq!(count(".Drafts"), 1);
        assert_eq!(count(".Sent"), 0);
    }

    /// One scheduled message of Alice's; its job id and a cancel request for it.
    fn scheduled_job(dir: &std::path::Path) -> (crate::queue_spool::QueueSpool, String, String) {
        let spool = crate::queue_spool::QueueSpool::open(dir.join("queue")).unwrap();
        use crate::alias_forward::AliasForwarder as _;
        crate::alias_forward::QueueForwarder::new(
            spool.clone(),
            crate::queue_spool::QueuePolicy::default(),
        )
        .unwrap()
        .publish_scheduled(
            Some("alice@example.test"),
            &["bob@example.org".to_owned()],
            b"From: alice@example.test\r\nSubject: later\r\n\r\nhi\r\n",
            crate::util::unix_now() + 3600,
            "alice@example.test",
        )
        .unwrap();
        let id = spool.list(10).unwrap().jobs[0].1.id.clone();
        let body = json!({ "id": id }).to_string();
        (spool, id, body)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancel_that_cannot_file_the_draft_leaves_the_message_queued() {
        let (dir, router, token, maildir_path) = setup();
        let (spool, id, body) = scheduled_job(dir.path());
        // Drafts cannot be created: a file is in its place.
        std::fs::write(maildir_path.join(".Drafts"), b"").unwrap();
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/scheduled/cancel",
            Some(token.as_str()),
            Some(&body),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(spool.contains(&id));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_full_mailbox_can_still_cancel_a_scheduled_send() {
        let (dir, router, token, maildir_path) = setup();
        let (spool, id, body) = scheduled_job(dir.path());
        let config = crate::quota_report::QuotaConfig {
            users: vec![("alice@example.test".into(), 1)],
            ..Default::default()
        };
        crate::maildir_sink::install_store_quota(&dir.path().join("mail"), Arc::new(config));
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/scheduled/cancel",
            Some(token.as_str()),
            Some(&body),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!spool.contains(&id));
        let drafts = maildir_path.join(".Drafts");
        let filed = std::fs::read_dir(drafts.join("cur")).map_or(0, |d| d.count())
            + std::fs::read_dir(drafts.join("new")).map_or(0, |d| d.count());
        assert_eq!(filed, 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn in_and_size_operators_pick_the_folder_and_the_mail() {
        let (_dir, router, token, _) = setup();
        let token = Some(token.as_str());
        let search = |query: &'static str| {
            let router = router.clone();
            async move {
                let (status, body, _) = call(&router, "GET", query, token, None).await;
                assert_eq!(status, StatusCode::OK, "{query}");
                json_of(&body)
            }
        };
        // in: overrides "all folders" and names the folder in any case.
        let found = search("/api/v1/user/mail/search?all=true&q=in:inbox%20larger:200").await;
        assert_eq!(found["folder"], "INBOX");
        let subjects: Vec<&str> = found["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["subject"].as_str().unwrap())
            .collect();
        assert_eq!(subjects, ["Invoice"]);
        let small = search("/api/v1/user/mail/search?folder=INBOX&q=smaller:200").await;
        assert_eq!(small["messages"][0]["subject"], "First");
        assert_eq!(small["total"], 1);
        let junk = search("/api/v1/user/mail/search?folder=INBOX&q=in:JUNK").await;
        assert_eq!(
            (junk["folder"].clone(), junk["total"].clone()),
            (json!("Junk"), json!(0))
        );
        // Without a database: no push key, no subscriptions; no one-click here.
        let (_, key, _) = call(&router, "GET", "/api/v1/user/mail/push", token, None).await;
        assert_eq!(json_of(&key)["key"], Value::Null);
        let endpoint = r#"{"endpoint":"https://push.example.net/x"}"#;
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/push",
            token,
            Some(endpoint),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let one = r#"{"folder":"INBOX","uid":1}"#;
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/user/mail/unsubscribe",
            token,
            Some(one),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn attached_messages_preview_as_decoded_text_only() {
        let raw = b"From: =?UTF-8?Q?J=C3=BCrgen?= <j@example.org>\r\nSubject: Fwd\r\n\
            Content-Type: text/html; charset=utf-8\r\n\r\n\
            <p>Hello <script>alert(1)</script><img src=\"https://t.example/p\">there</p>\r\n";
        let preview = attached_message(raw);
        assert_eq!(preview["from"], "Jürgen <j@example.org>");
        let text = preview["text"].as_str().unwrap();
        assert!(text.contains("Hello") && text.contains("there"), "{text}");
        assert!(
            !text.contains("<") && !text.contains("alert") && !text.contains("t.example"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn one_click_needs_a_signature_that_verifies_not_just_its_tags() {
        use crate::dns::{DnsError, MemoryResolver, Record, RecordType};
        use base64::Engine as _;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let record = {
            use ring::signature::KeyPair as _;
            format!("v=DKIM1; k=ed25519; p={}", b64(pair.public_key().as_ref()))
        };
        let key = crate::dkim::DkimKey::Ed25519(pair);
        let head = "From: News <news@mail.shop.example>\r\n\
            List-Unsubscribe: <https://shop.example/u?id=1>\r\n\
            List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\nSubject: Sale\r\n";
        let body = "hi\r\n";
        let auth = "Authentication-Results: mx.example.test;\r\n\tdkim=pass;\r\n\tdmarc=pass\r\n";
        // A signature by `domain` over `names`, really signed with the key.
        let sign = |domain: &str, names: &[&str]| {
            let bh = b64(&sha2::Sha256::digest(crate::dkim::relaxed_body(
                body.as_bytes(),
            )));
            let unsigned = format!(
                "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d={domain}; s=s1;\r\n\th={}; bh={bh}; b=",
                names.join(":")
            );
            let message = format!("{head}\r\n{body}");
            let (headers, _) = crate::dkim::split_message(message.as_bytes()).unwrap();
            let data = crate::dkim::header_hash_input(&headers, names, &unsigned);
            format!("{unsigned}{}\r\n", b64(&key.sign(&data).unwrap()))
        };
        use sha2::Digest as _;
        let covering = [
            "from",
            " list-unsubscribe",
            "list-unsubscribe-post",
            "subject",
        ];
        let mut dns = MemoryResolver::new();
        for domain in ["shop.example", "other.example"] {
            let name = format!("s1._domainkey.{domain}");
            dns.insert(&name, RecordType::Txt, vec![Record::Txt(record.clone())])
                .unwrap();
        }
        async fn check(raw: String, dns: &MemoryResolver) -> Option<String> {
            verified_one_click(raw.as_bytes(), "mx.example.test", dns).await
        }
        let raw = |signatures: &str| format!("{auth}{signatures}{head}\r\n{body}");
        let good = sign("shop.example", &covering);
        assert_eq!(
            check(raw(&good), &dns).await.as_deref(),
            Some("https://shop.example/u?id=1")
        );
        // A valid signature of another domain plus a forged one claiming the
        // From domain over both fields: the forged one does not verify.
        let other = sign("other.example", &["from", "subject"]);
        let forged = good.replace("b=", "b=AAAA");
        assert!(
            check(raw(&format!("{other}{forged}")), &dns)
                .await
                .is_none()
        );
        // The key cannot be looked up: no one-click this time.
        let mut down = MemoryResolver::new();
        down.insert_error(
            "s1._domainkey.shop.example",
            RecordType::Txt,
            DnsError::ServFail,
        )
        .unwrap();
        assert!(check(raw(&good), &down).await.is_none());
        // A List-Unsubscribe added on top of a validly signed message: DKIM
        // still verifies (it covers the bottom one), so one-click must refuse.
        let injected =
            format!("{auth}{good}List-Unsubscribe: <https://evil.example/x>\r\n{head}\r\n{body}");
        assert!(check(injected, &dns).await.is_none());
        // A signature that does not cover From does not count (RFC 6376 5.4).
        let no_from = sign(
            "shop.example",
            &[" list-unsubscribe", "list-unsubscribe-post", "subject"],
        );
        assert!(check(raw(&no_from), &dns).await.is_none());
    }

    #[tokio::test]
    async fn one_click_unsubscribe_needs_post_header_dkim_cover_and_a_public_target() {
        let message = |auth: &str, h: &str, d: &str, post: &str| {
            format!(
                "Authentication-Results: mx.example.test;\r\n\tdkim={auth}\r\n\
                 DKIM-Signature: v=1; a=rsa-sha256; d={d}; s=s1;\r\n\th={h}; bh=x; b=y\r\n\
                 From: News <news@mail.shop.example>\r\n\
                 List-Unsubscribe: <mailto:u@shop.example>, <https://shop.example/u?id=1>\r\n\
                 {post}\r\nSubject: Sale\r\n\r\nhi\r\n"
            )
            .into_bytes()
        };
        let both = "from:subject:list-unsubscribe:list-unsubscribe-post";
        let post = "List-Unsubscribe-Post: List-Unsubscribe=One-Click";
        let ok = "pass;\r\n\tdmarc=pass";
        let url = |raw: Vec<u8>| one_click_url(&raw, "mx.example.test");
        assert_eq!(
            url(message(ok, both, "shop.example", post)).as_deref(),
            Some("https://shop.example/u?id=1")
        );
        assert!(url(message("fail", both, "shop.example", post)).is_none());
        // dkim=pass alone: the passing signature may be another domain's.
        let no_dmarc = "pass;\r\n\tdmarc=fail";
        assert!(url(message(no_dmarc, both, "shop.example", post)).is_none());
        assert!(url(message(ok, "from:list-unsubscribe", "shop.example", post)).is_none());
        assert!(url(message(ok, both, "other.example", post)).is_none());
        assert!(url(message(ok, both, "example", post)).is_none());
        assert!(url(message(ok, both, "shop.example", "X-Other: 1")).is_none());
        // Someone else's Authentication-Results do not count.
        assert!(one_click_url(&message(ok, both, "shop.example", post), "evil.test").is_none());
        // Ten an hour per account.
        for _ in 0..10 {
            assert!(unsubscribe_allowed("limit@example.test", 1_000));
        }
        assert!(!unsubscribe_allowed("limit@example.test", 1_000));
        assert!(unsubscribe_allowed("limit@example.test", 4_601));
        // The POST never goes to a private or loopback address.
        for target in [
            "https://127.0.0.1/u",
            "https://169.254.169.254/u",
            "https://[fe80::1]/u",
        ] {
            let sent = crate::alerting::post_https(target, "", b"List-Unsubscribe=One-Click");
            assert!(sent.await.is_err(), "{target}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn snoozed_mail_returns_unread_when_due_and_moved_mail_drops_out() {
        let (dir, router, token, maildir_path) = setup();
        let token = Some(token.as_str());
        let now = crate::util::unix_now();
        let post = |uri: &'static str, body: String| {
            let router = router.clone();
            async move { call(&router, "POST", uri, token, Some(&body)).await }
        };
        for bad in [now, now + 400 * 86_400] {
            let body = json!({"folder": "INBOX", "uids": [1], "until": bad}).to_string();
            let (status, _, _) = post("/api/v1/user/mail/snooze", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "until {bad}");
        }
        // Read before snoozing: it must come back unread.
        let seen = json!({"folder": "INBOX", "uids": [1, 2], "add": ["\\Seen"]}).to_string();
        let (status, _, _) = post("/api/v1/user/mail/flags", seen).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let body = json!({"folder": "INBOX", "uids": [1, 2], "until": now + 3600}).to_string();
        let (status, _, _) = post("/api/v1/user/mail/snooze", body).await;
        assert_eq!(status, StatusCode::OK);
        let (_, listed, _) = call(&router, "GET", "/api/v1/user/mail/snoozed", token, None).await;
        let listed = json_of(&listed)["snoozed"].as_object().unwrap().clone();
        assert_eq!(listed.len(), 2, "{listed:?}");
        assert!(listed.values().all(|at| at == now + 3600));
        // An IMAP client moves one out of Snoozed: its entry goes.
        let (_, moved, _) = post(
            "/api/v1/user/mail/move",
            json!({"folder": "Snoozed", "uids": [1], "to": "Trash"}).to_string(),
        )
        .await;
        assert_eq!(json_of(&moved)["moved"], 1);
        let mail_root = dir.path().join("mail");
        assert_eq!(sweep_snoozed(&mail_root, now + 60), 0, "not due yet");
        assert_eq!(sweep_snoozed(&mail_root, now + 3600), 1);
        assert!(!maildir_path.join(SNOOZE_FILE).exists(), "no entries left");
        let new_or_cur = |folder: &std::path::Path| {
            ["new", "cur"]
                .iter()
                .flat_map(|sub| std::fs::read_dir(folder.join(sub)).unwrap())
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect::<Vec<_>>()
        };
        assert!(new_or_cur(&maildir_path.join(".Snoozed")).is_empty());
        // Back in the Inbox, unread (no S flag).
        let inbox = new_or_cur(&maildir_path);
        assert_eq!(inbox.len(), 1, "{inbox:?}");
        assert!(
            !inbox[0]
                .rsplit_once(":2,")
                .is_some_and(|(_, f)| f.contains('S'))
        );
        // Unsnooze from elsewhere than Snoozed is refused.
        let (status, _, _) = post(
            "/api/v1/user/mail/unsnooze",
            json!({"folder": "INBOX", "uids": [1]}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_view_link_ends_with_its_session_and_the_sender_is_the_raw_from() {
        let (_dir, state, token, maildir_path) = setup_state();
        let router = state.clone().router();
        // An encoded display name that decodes to an address is no address.
        Maildir::open(&maildir_path)
            .unwrap()
            .deliver(
                b"From: =?UTF-8?Q?News_=3Cnews=40shop.example=3E?= <attacker@evil.example>\r\n\
Subject: Spoof\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n",
                MaildirLimits::default(),
            )
            .unwrap();
        let (_, body, _) = call(
            &router,
            "GET",
            "/api/v1/user/mail/messages?folder=INBOX",
            Some(&token),
            None,
        )
        .await;
        let uid = json_of(&body)["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["subject"] == "Spoof")
            .unwrap()["uid"]
            .as_u64()
            .unwrap();
        let uri = format!("/api/v1/user/mail/message?folder=INBOX&uid={uid}");
        let (_, body, _) = call(&router, "GET", &uri, Some(&token), None).await;
        let message = json_of(&body);
        assert_eq!(message["from_address"], "attacker@evil.example");
        let link = message["html_view"].as_str().unwrap().to_owned();
        assert_eq!(
            call(&router, "GET", &link, None, None).await.0,
            StatusCode::OK
        );
        // Signed out: the same, validly signed link opens nothing.
        state.users.end_session_for_test(&token);
        assert_eq!(
            call(&router, "GET", &link, None, None).await.0,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_view_link_into_a_shared_mailbox_ends_with_the_grant() {
        let (dir, state, token, _) = setup_state();
        Maildir::create(dir.path().join("mail/example.test/boss/Maildir"))
            .unwrap()
            .deliver(
                b"Subject: Plan\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n",
                MaildirLimits::default(),
            )
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let (session, _) = state.users.session_id(&headers).unwrap();
        // Signed while the mailbox was shared; the grant is gone (no database here).
        let link = view_link(&session, "boss@example.test", "INBOX", 1).unwrap();
        assert_eq!(
            call(&state.router(), "GET", &link, None, None).await.0,
            StatusCode::FORBIDDEN
        );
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
        assert_eq!(headers["x-dns-prefetch-control"], "off");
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
        // All folders leaves Junk and Trash out unless asked.
        let all = search("/api/v1/user/mail/search?all=true&q=hello").await;
        assert_eq!(all["total"], 1, "{all}");
        assert_eq!(all["messages"][0]["folder"], "INBOX");
        let all = search("/api/v1/user/mail/search?all=true&trash=true&q=hello").await;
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

    #[tokio::test(flavor = "multi_thread")]
    async fn search_reads_the_text_of_large_mail_and_pages_on() {
        let (_dir, router, token, maildir_path) = setup();
        let token = Some(token.as_str());
        // 1 MiB of attachment: once matched on its headers only.
        let attachment = "QUFB\r\n".repeat(200_000);
        let raw = format!(
            "From: Kim <kim@example.org>\r\nSubject: Big one\r\n\
Content-Type: multipart/mixed; boundary=\"z\"\r\n\r\n\
--z\r\nContent-Type: text/plain\r\n\r\nThe walrus report.\r\n\
--z\r\nContent-Type: application/octet-stream; name=\"a.bin\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{attachment}--z--\r\n"
        );
        assert!(raw.len() > 1024 * 1024);
        let inbox = Maildir::open(maildir_path).unwrap();
        inbox
            .deliver(raw.as_bytes(), MaildirLimits::default())
            .unwrap();
        let get = |uri: String| {
            let router = router.clone();
            async move {
                let (status, body, _) = call(&router, "GET", &uri, token, None).await;
                assert_eq!(status, StatusCode::OK, "{uri}");
                json_of(&body)
            }
        };
        let found = get("/api/v1/user/mail/search?folder=INBOX&q=walrus".into()).await;
        assert_eq!(found["messages"][0]["subject"], "Big one", "{found}");
        assert_eq!(found["next"], Value::Null);
        // A page's `next` goes on with older mail only.
        for _ in 0..SEARCH_RESULTS {
            inbox
                .deliver(b"Subject: walrus\r\n\r\nx\r\n", MaildirLimits::default())
                .unwrap();
        }
        let first = get("/api/v1/user/mail/search?folder=INBOX&q=walrus".into()).await;
        assert_eq!(first["total"], SEARCH_RESULTS);
        let next = first["next"].as_str().unwrap().replace(' ', "%20");
        let second = get(format!(
            "/api/v1/user/mail/search?folder=INBOX&q=walrus&cursor={next}"
        ))
        .await;
        assert_eq!(second["total"], 1, "{second}");
        assert_eq!(second["messages"][0]["subject"], "Big one");
        assert_eq!(second["next"], Value::Null);
        let (status, _, _) = call(
            &router,
            "GET",
            "/api/v1/user/mail/search?folder=INBOX&q=walrus&cursor=nope",
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn the_search_index_answers_for_own_mail_only() {
        let (dir, _router, _token, maildir_path) = setup();
        let mail_root = dir.path().join("mail");
        // bob's mailbox, shared with alice.
        let bob =
            Maildir::create(mail_root.join("example.test").join("bob").join("Maildir")).unwrap();
        bob.deliver(
            b"Subject: walrus plans\r\n\r\nsecret\r\n",
            MaildirLimits::default(),
        )
        .unwrap();
        let open = |shared: &[&str]| {
            let mut mailbox =
                UserMailbox::new(&mail_root, MaildirMailboxLimits::default()).unwrap();
            mailbox.set_shared(shared.iter().map(|a| (*a).to_owned()).collect());
            mailbox
                .activate(&AuthenticatedUser {
                    username: "alice".into(),
                    domain: Some("example.test".into()),
                })
                .unwrap();
            mailbox
        };
        let go = std::sync::atomic::AtomicBool::new(false);
        let search = |mailbox: &UserMailbox, q: &str| {
            let index = crate::search_index::SearchIndex::open(mailbox.own_maildir().unwrap());
            assert!(index.is_some());
            let folders = searched_folders(mailbox, true).unwrap();
            let terms = parse_search(q).unwrap();
            let (found, next) =
                search_messages(mailbox, &folders, true, &terms, None, u64::MAX, &go, index)
                    .unwrap();
            assert_eq!(next, None);
            let mut subjects: Vec<String> = found
                .iter()
                .map(|m| m["subject"].as_str().unwrap().to_owned())
                .collect();
            subjects.sort_unstable();
            subjects
        };
        let with_share = open(&["bob@example.test"]);
        // The shared mailbox is searched (scanned), never indexed.
        assert_eq!(search(&with_share, "walrus"), ["walrus plans"]);
        assert_eq!(search(&with_share, "hello"), ["First"]);
        let index = crate::search_index::SearchIndex::open(&maildir_path).unwrap();
        let crate::search_index::Query::Text { all, .. } =
            crate::search_index::query(&[], &[], &[], &[], &["walrus".into()])
        else {
            unreachable!()
        };
        assert!(
            index.matching(&all).unwrap().is_empty(),
            "no shared words in alice's index"
        );
        drop(index);
        // Revoked: gone from the results.
        assert!(search(&open(&[]), "walrus").is_empty());
        // Own mail is answered from the index: a file changed behind its
        // back still matches its indexed words, not the new ones.
        let path = std::fs::read_dir(maildir_path.join("cur"))
            .unwrap()
            .chain(std::fs::read_dir(maildir_path.join("new")).unwrap())
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                std::fs::read_to_string(path)
                    .unwrap()
                    .contains("Hello Alice")
            })
            .unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, raw.replace("Hello Alice", "Howdy Alice")).unwrap();
        let mine = open(&[]);
        assert_eq!(search(&mine, "hello"), ["First"]);
        assert!(search(&mine, "howdy").is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let file = maildir_path.join(crate::search_index::INDEX_FILE);
            assert_eq!(
                std::fs::metadata(file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(
            !mail_root
                .join("example.test/bob/Maildir")
                .join(crate::search_index::INDEX_FILE)
                .exists(),
            "nothing written into the shared mailbox"
        );
    }

    #[test]
    fn search_folds_accents_and_matches_word_starts() {
        assert_eq!(
            fold("Müller Ærø Straße ΟΔΟΣ Ǆ ﬁx"),
            "muller aero strasse οδοσ dz fix"
        );
        assert_eq!(fold("Plain ASCII"), "plain ascii");
        assert_eq!(fold("Ⅻ"), "xii", "compatibility forms are lowercased");
        assert_eq!(parse_search("Café").unwrap().words, ["cafe"]);
        for (text, needle, want) in [
            ("weekly report", "report", true),
            ("weekly report", "repo", true),
            ("weekly report", "port", false),
            ("start article", "art", true),
            ("bob@example.org", "example.org", true),
            ("bob@example.org", "@example", true),
            ("a-a-a", "a-a", true),
            ("xa-a-a", "a-a", true),
            ("x", "", true),
            // Scripts without spaces keep substring matching.
            ("明天会议", "会议", true),
            ("ประชุมพรุ่งนี้", "พรุ่งนี้", true),
            ("abc会议", "bc", false),
            ("", "a", false),
        ] {
            assert_eq!(has_word(text, needle), want, "{text:?} {needle:?}");
        }
    }

    #[test]
    fn a_new_search_stops_the_one_before() {
        let runs = SearchRuns::default();
        let first = SearchRun::start(&runs, "Alice@example.test");
        let second = SearchRun::start(&runs, "alice@example.test");
        let other = SearchRun::start(&runs, "bob@example.test");
        assert!(first.stop.load(std::sync::atomic::Ordering::Relaxed));
        assert!(!second.stop.load(std::sync::atomic::Ordering::Relaxed));
        assert!(!other.stop.load(std::sync::atomic::Ordering::Relaxed));
        // The stopped one ending does not unregister its successor.
        drop(first);
        assert_eq!(runs.lock().unwrap().len(), 2);
        let stop = second.stop.clone();
        drop(second);
        assert!(
            stop.load(std::sync::atomic::Ordering::Relaxed),
            "a dropped request stops"
        );
        assert_eq!(runs.lock().unwrap().len(), 1);
        drop(other);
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
        let more = parse_search(r#"cc:Ann larger:5M smaller:200k in:"Sent""#).unwrap();
        assert_eq!(more.to, ["ann"]);
        assert_eq!(more.larger, Some(5 << 20));
        assert_eq!(more.smaller, Some(200 << 10));
        assert_eq!(more.folder.as_deref(), Some("Sent"));
        assert_eq!(parse_search("larger:1234").unwrap().larger, Some(1234));
        assert!(parse_search("larger:5X").is_err());
        assert!(parse_search("smaller:").is_err());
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
            // Accents and case do not matter; words match from their start.
            ("jurgen", &["Invoice"]),
            ("from:JÜRGEN", &["Invoice"]),
            ("repor", &["Html only", "Weekly report for March"]),
            ("port", &[]),
            ("body:umbers", &[]),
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

    /// apply_rule allows one run per address in the whole process, and both
    /// tests below sign in as the same setup() user: they take turns.
    static APPLY_RULE_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test(flavor = "multi_thread")]
    async fn rules_apply_to_mail_already_in_the_inbox() {
        let (_dir, router, token, _) = setup();
        let _turn = APPLY_RULE_TURN.lock().await;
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
        let _turn = APPLY_RULE_TURN.lock().await;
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
