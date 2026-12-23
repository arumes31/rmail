//! Minimal JMAP server: Core (RFC 8620) and Mail (RFC 8621) over the
//! signed-in user's own Maildir. Off unless `JMAP_ENABLED=true`.
//!
//! ```text
//! GET  /.well-known/jmap                             Session resource
//! POST /jmap/api                                     method calls
//! GET  /jmap/download/{accountId}/{blobId}/{name}    raw message, MIME part or upload
//! POST /jmap/upload/{accountId}/                     binary upload (RFC 8620 6.1)
//! GET  /jmap/eventsource/?types=&closeafter=&ping=   push (RFC 8620 7.3)
//! ```
//! Sign-in on every request: HTTP Basic with the mailbox address and its
//! password or an app password (the DAV/ActiveSync authenticator and the
//! shared login-failure throttle), or `Bearer <webmail session token>`.
//! Only the account's own mailbox is served: never a shared one.
//!
//! Methods: Core/echo, Mailbox/get, Mailbox/changes, Mailbox/set,
//! Email/query, Email/get, Email/set (create, keywords, mailboxIds, destroy),
//! Email/import, Email/changes, Thread/get, Thread/changes, Identity/get,
//! EmailSubmission/get, /query and /set (sent through the webmail's
//! submission path), PushSubscription/get and /set (with a database; see
//! [`push`]). `*/changes` only answer "nothing changed" for the
//! current state, otherwise `cannotCalculateChanges`.
//! Not supported: Mailbox/query, Email/copy, Email/parse, SearchSnippet,
//! `bodyStructure` on get, `headers` and `header:*`.
//!
//! Ids: Mailbox `F` + base64url(folder name); Email `M` + 24 hex digits of
//! SHA-256 of the Maildir unique name, which a move keeps (a copy gets a new
//! one); Thread `T` + the same hash (one Email per thread); blob `B` + the
//! same hash for the raw message, `-<part>` for one MIME part, `U` + random
//! hex for an upload; EmailSubmission `S` + random hex.

// Handlers return axum's `Response` as the error: it is the refusal to send.
#![allow(clippy::result_large_err)]

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Map, Value, json};
use sha2::Digest;

use crate::admin_audit::client_ip;
use crate::user_mailbox::UserMailbox;
use crate::webmail::WebmailState;

mod events;
mod mail;
mod push;
pub(crate) use push::{Vapid, legacy_vapid, load_vapid, push_url, vapid_authorization, vet_url};
mod submission;
#[cfg(test)]
mod tests;
mod upload;
mod write;

pub use push::PushLog;
pub(crate) use push::{end_all_webmail_sessions, end_webmail_sessions};

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
/// RFC 9749: the VAPID key push subscriptions are made for.
const WEBPUSH_VAPID: &str = "urn:ietf:params:jmap:webpush-vapid";
const MAX_SIZE_REQUEST: usize = 1024 * 1024;
const MAX_CALLS: usize = 16;
const MAX_OBJECTS_IN_GET: usize = 256;
const MAX_OBJECTS_IN_SET: usize = 128;
const MAX_CONCURRENT: usize = 4;
/// Serialized method responses one request may return; a response past it
/// is replaced by an error.
const MAX_SIZE_RESPONSE: usize = 16 * 1024 * 1024;
const REQUEST_DEADLINE: Duration = Duration::from_secs(30);
/// No session property ever changes for an account.
const SESSION_STATE: &str = "1";

/// Requests running at once, server-wide and per account.
static REQUESTS: crate::webmail::BodySlots = crate::webmail::BodySlots::new(64, MAX_CONCURRENT);

pub struct JmapState {
    webmail: Arc<WebmailState>,
    /// Public origin the Session's URLs point at, e.g. `https://mail.example.com`.
    origin: String,
    /// Request slots, server-wide and per account (a test seam).
    requests: &'static crate::webmail::BodySlots,
    /// Upload slots, server-wide and per account (a test seam).
    uploads: &'static crate::webmail::BodySlots,
    /// EventSource streams, server-wide and per account (a test seam).
    streams: &'static crate::webmail::BodySlots,
    blobs: upload::Blobs,
    submissions: submission::Submissions,
    push: Arc<push::Push>,
}

/// Uploads buffered at once, server-wide and per account.
static UPLOADS: crate::webmail::BodySlots =
    crate::webmail::BodySlots::new(8, upload::MAX_CONCURRENT_UPLOAD);
/// EventSource streams open at once, server-wide and per account.
static STREAMS: crate::webmail::BodySlots = crate::webmail::BodySlots::new(200, 3);

type Grant = Arc<crate::smtp_auth::SmtpAuthGrant>;

impl JmapState {
    pub fn new(webmail: Arc<WebmailState>, origin: &str) -> Self {
        let origin = origin.trim_end_matches('/').to_owned();
        let push = push::Push::new(None, webmail.pool.clone(), push::default_contact(&origin));
        Self {
            webmail,
            origin,
            requests: &REQUESTS,
            uploads: &UPLOADS,
            streams: &STREAMS,
            blobs: upload::Blobs::default(),
            submissions: submission::Submissions::default(),
            push: Arc::new(push),
        }
    }

    /// Record push POSTs instead of sending them (a test seam).
    pub fn capture_pushes(mut self) -> (Self, PushLog) {
        let log = PushLog::default();
        let contact = self.push.contact.clone();
        self.push = Arc::new(push::Push::new(
            Some(log.clone()),
            self.webmail.pool.clone(),
            contact,
        ));
        (self, log)
    }

    /// The VAPID `sub` claim of push POSTs: `mailto:` an address or an
    /// `https:` URL (default `mailto:postmaster@` the origin's host).
    pub fn with_push_contact(mut self, contact: &str) -> Result<Self, String> {
        let contact = push::vapid_contact(contact)
            .ok_or_else(|| format!("not a mailto: address or https: URL: {contact:?}"))?;
        let capture = self.push.capture.clone();
        self.push = Arc::new(push::Push::new(capture, self.webmail.pool.clone(), contact));
        Ok(self)
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/.well-known/jmap", get(session))
            .route("/jmap/api", post(api))
            .route("/jmap/download/{account}/{blob}/{name}", get(download))
            .route("/jmap/upload/{account}/", post(upload::upload))
            .route("/jmap/eventsource/", get(events::event_source))
            .with_state(self)
    }

    /// Webmail session (Bearer) first, else Basic through the shared throttle.
    /// The grant (when the sign-in has one) is what sending needs.
    async fn sign_in(
        &self,
        headers: &HeaderMap,
        client: Option<std::net::IpAddr>,
    ) -> Result<(String, Option<Grant>), Response> {
        let users = &self.webmail.users;
        if let Some(address) = users.signed_in(headers) {
            let grant = users.session_grant(headers).map(|(_, grant)| grant);
            return Ok((address, grant));
        }
        crate::dav_server::basic_sign_in(users.authenticator(), users.throttle(), headers, client)
            .await
            .map(|(address, grant)| (address, Some(Arc::new(grant))))
            .map_err(|error| error.response(unauthorized))
    }
}

type ClientAddr = Option<axum::extract::Extension<crate::http_guard::ClientAddr>>;

impl JmapState {
    /// A browser may hold Basic credentials for us: refuse requests another
    /// site makes it send (CSRF). Native clients send neither header.
    fn cross_site(&self, headers: &HeaderMap) -> bool {
        let value = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
        value("sec-fetch-site").is_some_and(|site| site.eq_ignore_ascii_case("cross-site"))
            || value("origin").is_some_and(|origin| !origin.eq_ignore_ascii_case(&self.origin))
    }
}

/// `application/json`, any case, parameters allowed: a cross-site form
/// cannot send it without a CORS preflight.
fn json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
}

fn unauthorized() -> Response {
    let mut response = StatusCode::UNAUTHORIZED.into_response();
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"Rmail JMAP\", charset=\"UTF-8\""),
    );
    response
}

/// Hex of the first `bytes` bytes of SHA-256: ids must be `[A-Za-z0-9_-]`.
fn short_hash(value: &str, bytes: usize) -> String {
    sha2::Sha256::digest(value.as_bytes())
        .iter()
        .take(bytes)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn account_id(address: &str) -> String {
    format!("A{}", short_hash(address, 12))
}

/// RFC 7807 problem for request-level errors (RFC 8620 3.6.1).
fn problem(kind: &str, detail: &str, limit: Option<&str>) -> Response {
    let mut body = json!({
        "type": format!("urn:ietf:params:jmap:error:{kind}"),
        "status": 400,
        "detail": detail,
    });
    if let Some(limit) = limit {
        body["limit"] = Value::from(limit);
    }
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/problem+json")],
        body.to_string(),
    )
        .into_response()
}

/// A method-level error (RFC 8620 3.6.2).
fn error(kind: &str, description: &str) -> Value {
    json!({ "type": kind, "description": description })
}

fn invalid(description: &str) -> Value {
    error("invalidArguments", description)
}

async fn session(
    State(state): State<Arc<JmapState>>,
    headers: HeaderMap,
    client: ClientAddr,
) -> Response {
    let (address, _) = match state.sign_in(&headers, client_ip(client)).await {
        Ok(signed_in) => signed_in,
        Err(response) => return response,
    };
    let account = account_id(&address);
    let origin = &state.origin;
    let mail = json!({
        "maxMailboxesPerEmail": 1,
        "maxMailboxDepth": null,
        "maxSizeMailboxName": 128,
        "maxSizeAttachmentsPerEmail": crate::webmail::MAX_ATTACHMENT_BYTES,
        "emailQuerySortOptions": ["receivedAt"],
        "mayCreateTopLevelMailbox": true,
    });
    let mut body = json!({
        "capabilities": {
            CORE: {
                "maxSizeUpload": upload::MAX_SIZE_UPLOAD,
                "maxConcurrentUpload": upload::MAX_CONCURRENT_UPLOAD,
                "maxSizeRequest": MAX_SIZE_REQUEST,
                "maxConcurrentRequests": MAX_CONCURRENT,
                "maxCallsInRequest": MAX_CALLS,
                "maxObjectsInGet": MAX_OBJECTS_IN_GET,
                "maxObjectsInSet": MAX_OBJECTS_IN_SET,
                "collationAlgorithms": ["i;unicode-casemap"],
            },
            MAIL: {},
        },
        "accounts": {
            account.clone(): {
                "name": address,
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": { CORE: {}, MAIL: mail },
            },
        },
        "primaryAccounts": { CORE: account, MAIL: account },
        "username": address,
        "apiUrl": format!("{origin}/jmap/api"),
        "downloadUrl": format!("{origin}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?accept={{type}}"),
        "uploadUrl": format!("{origin}/jmap/upload/{{accountId}}/"),
        "eventSourceUrl": format!("{origin}/jmap/eventsource/?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
        "state": SESSION_STATE,
    });
    // Submission only where sending is configured.
    if state.webmail.sending().is_some() {
        body["capabilities"][SUBMISSION] = json!({});
        body["accounts"][&account]["accountCapabilities"][SUBMISSION] =
            json!({ "maxDelayedSend": 0, "submissionExtensions": {} });
        body["primaryAccounts"][SUBMISSION] = Value::from(account);
    }
    // Web Push clients pass this key to the push service (RFC 9749).
    if let Some(vapid) = state.push.vapid().await {
        body["capabilities"][WEBPUSH_VAPID] = json!({ "applicationServerKey": vapid.public });
    }
    axum::Json(body).into_response()
}

/// A parsed JMAP Request object.
#[derive(Debug)]
struct Request {
    using: Vec<String>,
    calls: Vec<(String, Map<String, Value>, String)>,
    created_ids: Option<Value>,
}

fn parse_request(body: &[u8]) -> Result<Request, Response> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|_| problem("notJSON", "the request is not JSON", None))?;
    let not_request = || problem("notRequest", "not a JMAP Request object", None);
    let object = value.as_object().ok_or_else(not_request)?;
    let using: Vec<String> = object
        .get("using")
        .and_then(|using| serde_json::from_value(using.clone()).ok())
        .ok_or_else(not_request)?;
    let calls = object
        .get("methodCalls")
        .and_then(Value::as_array)
        .ok_or_else(not_request)?;
    if calls.len() > MAX_CALLS {
        return Err(problem(
            "limit",
            "too many method calls",
            Some("maxCallsInRequest"),
        ));
    }
    let mut parsed = Vec::with_capacity(calls.len());
    for call in calls {
        let [Value::String(name), Value::Object(args), Value::String(id)] =
            call.as_array().map_or(&[][..], Vec::as_slice)
        else {
            return Err(not_request());
        };
        parsed.push((name.clone(), args.clone(), id.clone()));
    }
    if let Some(unknown) = using
        .iter()
        .find(|u| ![CORE, MAIL, SUBMISSION, WEBPUSH_VAPID].contains(&u.as_str()))
    {
        return Err(problem(
            "unknownCapability",
            &format!("unsupported capability {unknown}"),
            None,
        ));
    }
    Ok(Request {
        using,
        calls: parsed,
        created_ids: object.get("createdIds").cloned(),
    })
}

enum RefError {
    Bad,
    TooLarge,
}

fn charge_value(value: &Value, budget: &mut usize) -> bool {
    let cost = match value {
        Value::Null => 4,
        Value::Bool(_) => 5,
        Value::Number(_) => 16,
        Value::String(s) => s.len().saturating_add(2),
        Value::Array(items) => {
            if *budget < 2 {
                return false;
            }
            *budget -= 2;
            for item in items {
                if !charge_value(item, budget) {
                    return false;
                }
            }
            return true;
        }
        Value::Object(map) => {
            if *budget < 2 {
                return false;
            }
            *budget -= 2;
            for (k, v) in map {
                let key_cost = k.len().saturating_add(4);
                if *budget < key_cost || !charge_value(v, budget) {
                    return false;
                }
                *budget -= key_cost;
            }
            return true;
        }
    };
    if *budget < cost {
        return false;
    }
    *budget -= cost;
    true
}

/// Replace `#name` arguments with the referenced earlier results (RFC 8620 3.7).
fn resolve_references(
    args: Map<String, Value>,
    responses: &[Value],
) -> Result<Map<String, Value>, Value> {
    let mut out = Map::with_capacity(args.len());
    let mut budget = MAX_SIZE_RESPONSE;
    for (key, value) in args.iter() {
        let Some(name) = key.strip_prefix('#') else {
            continue;
        };
        if args.contains_key(name) {
            return Err(invalid(&format!("both {name} and #{name} given")));
        }
        let bad = || {
            error(
                "invalidResultReference",
                &format!("bad reference in #{name}"),
            )
        };
        let too_large = || error("requestTooLarge", "result reference exceeds response limit");
        let reference = value.as_object().ok_or_else(bad)?;
        let field = |key: &str| reference.get(key).and_then(Value::as_str).ok_or_else(bad);
        let (result_of, method, path) = (field("resultOf")?, field("name")?, field("path")?);
        let source = responses
            .iter()
            .find(|response| response[2] == result_of && response[0] == method)
            .ok_or_else(bad)?;
        let resolved = pointer_budget(&source[1], path, &mut budget).map_err(|err| match err {
            RefError::Bad => bad(),
            RefError::TooLarge => too_large(),
        })?;
        out.insert(name.to_owned(), resolved);
    }
    for (key, value) in args {
        if !key.starts_with('#') {
            out.insert(key, value);
        }
    }
    Ok(out)
}

/// JSON Pointer with JMAP's `*`: map over an array, flattening array results.
fn pointer_budget(value: &Value, path: &str, budget: &mut usize) -> Result<Value, RefError> {
    if path.is_empty() {
        if !charge_value(value, budget) {
            return Err(RefError::TooLarge);
        }
        return Ok(value.clone());
    }
    let tokens: Vec<String> = path
        .strip_prefix('/')
        .ok_or(RefError::Bad)?
        .split('/')
        .map(|token| token.replace("~1", "/").replace("~0", "~"))
        .collect();
    walk_budget(value, &tokens, budget)
}

fn walk_budget(value: &Value, tokens: &[String], budget: &mut usize) -> Result<Value, RefError> {
    let Some((token, rest)) = tokens.split_first() else {
        if !charge_value(value, budget) {
            return Err(RefError::TooLarge);
        }
        return Ok(value.clone());
    };
    match value {
        Value::Array(items) if token == "*" => {
            let mut out = Vec::new();
            for item in items {
                match walk_budget(item, rest, budget)? {
                    Value::Array(inner) => out.extend(inner),
                    other => out.push(other),
                }
            }
            Ok(Value::Array(out))
        }
        Value::Array(items) => walk_budget(
            items
                .get(token.parse::<usize>().map_err(|_| RefError::Bad)?)
                .ok_or(RefError::Bad)?,
            rest,
            budget,
        ),
        Value::Object(map) => walk_budget(map.get(token).ok_or(RefError::Bad)?, rest, budget),
        _ => Err(RefError::Bad),
    }
}

pub(super) fn or_null(map: Map<String, Value>) -> Value {
    if map.is_empty() {
        Value::Null
    } else {
        Value::Object(map)
    }
}

/// Per-request state for the mail methods.
struct Context {
    state: Arc<JmapState>,
    mailbox: UserMailbox,
    learner: Option<crate::spam_learn::Learner>,
    account: String,
    /// The signed-in mailbox address.
    address: String,
    /// What EmailSubmission sends with; `None` for a session without one.
    grant: Option<Grant>,
    /// The webmail session (id, expiry in Unix seconds) the request came
    /// with: push subscriptions it makes end with it.
    webmail_session: Option<(String, u64)>,
    /// Own address and aliases delivering to it, for Identity/get, the From
    /// of created Emails and EmailSubmission.
    identities: Vec<String>,
    /// Every Email by id, built on first use and dropped after a write.
    index: Option<mail::Index>,
    /// Message bytes the request may still read (filters, Email/get bodies).
    read_budget: u64,
    /// Creation id to server id (RFC 8620 3.3 `createdIds`).
    created: Map<String, Value>,
    /// Extra responses of the current call (the implicit Email/set of
    /// EmailSubmission/set), sent after its own.
    extra: Vec<(String, Value)>,
}

/// `#creationId` as the id created for it in this request, else `id`.
fn resolve_id(context: &Context, id: &str) -> String {
    id.strip_prefix('#')
        .and_then(|key| context.created.get(key))
        .and_then(Value::as_str)
        .unwrap_or(id)
        .to_owned()
}

fn run(context: &mut Context, request: Request) -> Value {
    let mut responses: Vec<Value> = Vec::with_capacity(request.calls.len());
    let mut size = 0usize;
    if let Some(Value::Object(created)) = &request.created_ids {
        context.created = created.clone();
    }
    for (name, args, id) in request.calls {
        let result = resolve_references(args, &responses)
            .and_then(|args| dispatch(context, &request.using, &name, args));
        let mut out = vec![match result {
            Ok(args) => json!([name, args, id]),
            Err(error) => json!(["error", error, id]),
        }];
        out.extend(
            context
                .extra
                .drain(..)
                .map(|(name, args)| json!([name, args, id])),
        );
        for mut response in out {
            let mut length = response.to_string().len();
            if size + length > MAX_SIZE_RESPONSE {
                response = json!([
                    "error",
                    error(
                        "serverFail",
                        "response too large: ask for fewer objects or smaller body values"
                    ),
                    id,
                ]);
                length = response.to_string().len();
            }
            size += length;
            responses.push(response);
        }
    }
    let mut body = json!({ "methodResponses": responses, "sessionState": SESSION_STATE });
    // Returned only when the client sent a map (RFC 8620 3.4).
    if request.created_ids.is_some() {
        body["createdIds"] = Value::Object(context.created.clone());
    }
    body
}

fn dispatch(
    context: &mut Context,
    using: &[String],
    name: &str,
    args: Map<String, Value>,
) -> Result<Value, Value> {
    let method: fn(&mut Context, &Map<String, Value>) -> Result<Value, Value> = match name {
        "Core/echo" => {
            return if using.iter().any(|u| u == CORE) {
                Ok(Value::Object(args))
            } else {
                Err(error(
                    "unknownMethod",
                    "add urn:ietf:params:jmap:core to using",
                ))
            };
        }
        // Per sign-in, not per account (RFC 8620 7.2): no accountId.
        "PushSubscription/get" | "PushSubscription/set" => {
            if !using.iter().any(|u| u == CORE) {
                return Err(error(
                    "unknownMethod",
                    "add urn:ietf:params:jmap:core to using",
                ));
            }
            return if name == "PushSubscription/get" {
                push::push_get(context, &args)
            } else {
                push::push_set(context, &args)
            };
        }
        "Mailbox/get" => mail::mailbox_get,
        "Mailbox/changes" => mail::mailbox_changes,
        "Mailbox/set" => write::mailbox_set,
        "Email/query" => mail::email_query,
        "Email/get" => mail::email_get,
        "Email/set" => mail::email_set,
        "Email/import" => write::email_import,
        "Email/changes" | "Thread/changes" => mail::email_changes,
        "Thread/get" => mail::thread_get,
        "Identity/get" => mail::identity_get,
        "EmailSubmission/get" => submission::submission_get,
        "EmailSubmission/query" => submission::submission_query,
        "EmailSubmission/set" => submission::submission_set,
        _ => return Err(error("unknownMethod", &format!("{name} is not supported"))),
    };
    let has = |capability: &str| using.iter().any(|u| u == capability);
    // Identity/get predates the submission capability here: MAIL still does.
    let (allowed, needed) = if name.starts_with("EmailSubmission/") {
        (has(SUBMISSION), SUBMISSION)
    } else if name == "Identity/get" {
        (has(MAIL) || has(SUBMISSION), SUBMISSION)
    } else {
        (has(MAIL), MAIL)
    };
    if !allowed {
        return Err(error("unknownMethod", &format!("add {needed} to using")));
    }
    if args.get("accountId").and_then(Value::as_str) != Some(context.account.as_str()) {
        return Err(error("accountNotFound", "no such account"));
    }
    method(context, &args)
}

async fn api(
    State(state): State<Arc<JmapState>>,
    headers: HeaderMap,
    client: ClientAddr,
    body: axum::body::Body,
) -> Response {
    if state.cross_site(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !json_content_type(&headers) {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let (address, grant) = match state.sign_in(&headers, client_ip(client)).await {
        Ok(signed_in) => signed_in,
        Err(response) => return response,
    };
    let Some(slot) = state.requests.try_acquire(&address) else {
        return problem(
            "limit",
            "too many concurrent requests",
            Some("maxConcurrentRequests"),
        );
    };
    // Read only after sign-in: anonymous peers never get a body buffered.
    let body = match crate::activesync::read_body(
        &headers,
        body,
        MAX_SIZE_REQUEST,
        REQUEST_DEADLINE,
    )
    .await
    {
        Ok(body) => body,
        Err(StatusCode::PAYLOAD_TOO_LARGE) => {
            return problem("limit", "request too large", Some("maxSizeRequest"));
        }
        Err(status) => return status.into_response(),
    };
    let request = match parse_request(&body) {
        Ok(request) => request,
        Err(response) => return response,
    };
    // The webmail's identity list, read only for calls that use it.
    let needs_identities = request.calls.iter().any(|(name, args, _)| {
        matches!(name.as_str(), "Identity/get" | "EmailSubmission/set")
            || (name == "Email/set"
                && (args.get("create").is_some_and(|c| !c.is_null())
                    || args.contains_key("#create")))
    });
    let identities = match &state.webmail.pool {
        Some(pool) if needs_identities => crate::webmail::identity_list(pool, &address).await,
        _ => vec![address.clone()],
    };
    let mailbox = match state.webmail.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let mut context = Context {
        state: state.clone(),
        mailbox,
        learner: state.webmail.learner.clone(),
        account: account_id(&address),
        address,
        grant,
        webmail_session: state.webmail.users.session_id(&headers),
        identities,
        index: None,
        read_budget: crate::webmail::SEARCH_TOTAL_BYTES,
        created: Map::new(),
        extra: Vec::new(),
    };
    // The slot lives in the blocking task: a client that disconnects drops
    // the handler, not the work, so the work must keep its slot.
    let work = move || {
        let _slot = slot;
        run(&mut context, request)
    };
    match tokio::task::spawn_blocking(work).await {
        Ok(body) => axum::Json(body).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn download(
    State(state): State<Arc<JmapState>>,
    Path((account, blob, name)): Path<(String, String, String)>,
    headers: HeaderMap,
    client: ClientAddr,
) -> Response {
    if state.cross_site(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (address, _) = match state.sign_in(&headers, client_ip(client)).await {
        Ok(signed_in) => signed_in,
        Err(response) => return response,
    };
    if account != account_id(&address) {
        return StatusCode::NOT_FOUND.into_response();
    }
    // A download lists every folder: it counts as one of the account's requests.
    let Some(slot) = state.requests.try_acquire(&address) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let mailbox = match state.webmail.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let uploaded = state
        .blobs
        .get(&account, &blob)
        .map(|(_, bytes)| bytes.to_vec());
    let work = move || {
        let _slot = slot;
        uploaded.or_else(|| mail::blob(&mailbox, &blob))
    };
    let Ok(Some(bytes)) = tokio::task::spawn_blocking(work).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let name: String = name
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '\\')
        .take(200)
        .collect();
    // Like the webmail's attachments: never rendered on our origin, whatever
    // type the client asked for.
    let disposition = format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        name.replace(|c: char| !c.is_ascii(), "_"),
        crate::webmail::percent_encode(&name)
    );
    let mut response = bytes.into_response();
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
    response
}
