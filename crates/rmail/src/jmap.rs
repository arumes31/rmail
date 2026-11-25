//! Minimal JMAP server: Core (RFC 8620) and Mail (RFC 8621) over the
//! signed-in user's own Maildir. Off unless `JMAP_ENABLED=true`.
//!
//! ```text
//! GET  /.well-known/jmap                             Session resource
//! POST /jmap/api                                     method calls
//! GET  /jmap/download/{accountId}/{blobId}/{name}    raw message or one MIME part
//! ```
//! Sign-in on every request: HTTP Basic with the mailbox address and its
//! password or an app password (the DAV/ActiveSync authenticator and the
//! shared login-failure throttle), or `Bearer <webmail session token>`.
//! Only the account's own mailbox is served: never a shared one.
//!
//! Methods: Core/echo, Mailbox/get, Mailbox/changes, Email/query, Email/get,
//! Email/set (keywords, mailboxIds, destroy), Email/changes, Thread/get,
//! Thread/changes, Identity/get. `*/changes` only answer "nothing changed"
//! for the current state, otherwise `cannotCalculateChanges`.
//! Not supported: upload, push (EventSource), Mailbox/set, Mailbox/query,
//! Email/import, Email/copy, Email/parse, SearchSnippet, EmailSubmission,
//! creating Emails, `bodyStructure`, `headers` and `header:*` properties.
//!
//! Ids: Mailbox `F` + base64url(folder name); Email `M` + 24 hex digits of
//! SHA-256 of the Maildir unique name, which a move keeps (a copy gets a new
//! one); Thread `T` + the same hash (one Email per thread); blob `B` + the
//! same hash for the raw message, `-<part>` for one MIME part.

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

use crate::user_mailbox::UserMailbox;
use crate::webmail::WebmailState;

mod mail;
#[cfg(test)]
mod tests;

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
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
}

impl JmapState {
    pub fn new(webmail: Arc<WebmailState>, origin: &str) -> Self {
        Self {
            webmail,
            origin: origin.trim_end_matches('/').to_owned(),
            requests: &REQUESTS,
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/.well-known/jmap", get(session))
            .route("/jmap/api", post(api))
            .route("/jmap/download/{account}/{blob}/{name}", get(download))
            .with_state(self)
    }

    /// Webmail session (Bearer) first, else Basic through the shared throttle.
    async fn sign_in(
        &self,
        headers: &HeaderMap,
        client: Option<std::net::IpAddr>,
    ) -> Option<String> {
        let users = &self.webmail.users;
        if let Some(address) = users.signed_in(headers) {
            return Some(address);
        }
        crate::dav_server::basic_sign_in(users.authenticator(), users.throttle(), headers, client)
            .await
            .map(|(address, _)| address)
    }
}

type ClientAddr = Option<axum::extract::Extension<crate::http_guard::ClientAddr>>;

fn client_ip(client: ClientAddr) -> Option<std::net::IpAddr> {
    client.map(|axum::extract::Extension(addr)| addr.0)
}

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
    let Some(address) = state.sign_in(&headers, client_ip(client)).await else {
        return unauthorized();
    };
    let account = account_id(&address);
    let origin = &state.origin;
    let mail = json!({
        "maxMailboxesPerEmail": 1,
        "maxMailboxDepth": null,
        "maxSizeMailboxName": 128,
        "maxSizeAttachmentsPerEmail": 0,
        "emailQuerySortOptions": ["receivedAt"],
        "mayCreateTopLevelMailbox": false,
    });
    axum::Json(json!({
        "capabilities": {
            CORE: {
                "maxSizeUpload": 0,
                "maxConcurrentUpload": 0,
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
        "state": SESSION_STATE,
    }))
    .into_response()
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
    if let Some(unknown) = using.iter().find(|u| *u != CORE && *u != MAIL) {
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

/// Replace `#name` arguments with the referenced earlier results (RFC 8620 3.7).
fn resolve_references(
    args: Map<String, Value>,
    responses: &[Value],
) -> Result<Map<String, Value>, Value> {
    let mut out = Map::with_capacity(args.len());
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
        let reference = value.as_object().ok_or_else(bad)?;
        let field = |key: &str| reference.get(key).and_then(Value::as_str).ok_or_else(bad);
        let (result_of, method, path) = (field("resultOf")?, field("name")?, field("path")?);
        let source = responses
            .iter()
            .find(|response| response[2] == result_of)
            .filter(|response| response[0] == method)
            .ok_or_else(bad)?;
        out.insert(name.to_owned(), pointer(&source[1], path).ok_or_else(bad)?);
    }
    for (key, value) in args {
        if !key.starts_with('#') {
            out.insert(key, value);
        }
    }
    Ok(out)
}

/// JSON Pointer with JMAP's `*`: map over an array, flattening array results.
fn pointer(value: &Value, path: &str) -> Option<Value> {
    if path.is_empty() {
        return Some(value.clone());
    }
    let tokens: Vec<String> = path
        .strip_prefix('/')?
        .split('/')
        .map(|token| token.replace("~1", "/").replace("~0", "~"))
        .collect();
    walk(value, &tokens)
}

fn walk(value: &Value, tokens: &[String]) -> Option<Value> {
    let Some((token, rest)) = tokens.split_first() else {
        return Some(value.clone());
    };
    match value {
        Value::Array(items) if token == "*" => {
            let mut out = Vec::new();
            for item in items {
                match walk(item, rest)? {
                    Value::Array(inner) => out.extend(inner),
                    other => out.push(other),
                }
            }
            Some(Value::Array(out))
        }
        Value::Array(items) => walk(items.get(token.parse::<usize>().ok()?)?, rest),
        Value::Object(map) => walk(map.get(token)?, rest),
        _ => None,
    }
}

/// Per-request state for the mail methods.
struct Context {
    mailbox: UserMailbox,
    learner: Option<crate::spam_learn::Learner>,
    account: String,
    /// Own address and aliases delivering to it, for Identity/get.
    identities: Vec<String>,
    /// Every Email by id, built on first use and dropped after a write.
    index: Option<mail::Index>,
    /// Message bytes the request may still read (filters, Email/get bodies).
    read_budget: u64,
}

fn run(context: &mut Context, request: Request) -> Value {
    let mut responses: Vec<Value> = Vec::with_capacity(request.calls.len());
    let mut size = 0usize;
    for (name, args, id) in request.calls {
        let result = resolve_references(args, &responses)
            .and_then(|args| dispatch(context, &request.using, &name, args));
        let mut response = match result {
            Ok(args) => json!([name, args, id]),
            Err(error) => json!(["error", error, id]),
        };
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
    let mut body = json!({ "methodResponses": responses, "sessionState": SESSION_STATE });
    // Nothing is ever created, so the client's map comes back as it was.
    if let Some(created) = request.created_ids {
        body["createdIds"] = created;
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
        "Mailbox/get" => mail::mailbox_get,
        "Mailbox/changes" => mail::mailbox_changes,
        "Email/query" => mail::email_query,
        "Email/get" => mail::email_get,
        "Email/set" => mail::email_set,
        "Email/changes" | "Thread/changes" => mail::email_changes,
        "Thread/get" => mail::thread_get,
        "Identity/get" => mail::identity_get,
        _ => return Err(error("unknownMethod", &format!("{name} is not supported"))),
    };
    if !using.iter().any(|u| u == MAIL) {
        return Err(error(
            "unknownMethod",
            "add urn:ietf:params:jmap:mail to using",
        ));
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
    let Some(address) = state.sign_in(&headers, client_ip(client)).await else {
        return unauthorized();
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
    let identities = match &state.webmail.pool {
        Some(pool)
            if request
                .calls
                .iter()
                .any(|(name, ..)| name == "Identity/get") =>
        {
            crate::webmail::identity_list(pool, &address).await
        }
        _ => vec![address.clone()],
    };
    let mailbox = match state.webmail.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let mut context = Context {
        mailbox,
        learner: state.webmail.learner.clone(),
        account: account_id(&address),
        identities,
        index: None,
        read_budget: crate::webmail::SEARCH_TOTAL_BYTES,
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
    let Some(address) = state.sign_in(&headers, client_ip(client)).await else {
        return unauthorized();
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
    let work = move || {
        let _slot = slot;
        mail::blob(&mailbox, &blob)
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
