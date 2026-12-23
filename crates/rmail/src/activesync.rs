//! ActiveSync (protocols up to 16.1, MS-ASCMD) for mail on phones:
//! FolderSync, Sync (new mail, read flags, deletes, fetch), Ping (push),
//! SendMail / SmartReply / SmartForward, MoveItems, GetItemEstimate,
//! ItemOperations (bodies, attachments), Settings (with Oof: the webmail
//! vacation reply, timed and with an outside-sender reply), Search (GAL of
//! the user's own domain) and Provision. Each request is answered in the
//! version it names (MS-ASProtocolVersion; 14.1 when none). 16.x adds drafts
//! with attachments sent from Drafts (Email2:Send, through SendMail's path),
//! the Email2 draft/reply-state elements, InstanceId occurrences,
//! AirSyncBase:Location in calendars and SmartForward Forwardees (single
//! occurrences by InstanceId, the organiser notified).
//!
//! ```text
//! OPTIONS|POST /Microsoft-Server-ActiveSync?Cmd=…&DeviceId=…&DeviceType=…
//! GET          /api/v1/admin/mobile/devices                       (admin)
//! POST         /api/v1/admin/mobile/devices/block {address,device,blocked}
//! DELETE       /api/v1/admin/mobile/devices?address=&device=      (remove partnership)
//! POST         /api/v1/admin/mobile/devices/wipe {address,device}  (remote wipe)
//! GET/PUT      /api/v1/admin/mobile/policy {require_password,min_password_length}
//! ```
//!
//! Device policy and remote wipe use provisioning: a device that has not
//! accepted the current policy, or has a wipe pending, gets HTTP 449 until it
//! sends Provision. A wiped device is blocked afterwards.
//!
//! ```text
//! ```
//!
//! Sign-in is HTTP Basic with the mailbox password. Sync state lives in
//! `<data>/activesync/<address>/<device>/`: per folder the last two sync
//! keys with the message UIDs and read flags the phone has, so a lost
//! response can be retried with the previous key.
//! Contacts and the default calendar sync as the folders `@contacts` and
//! `@calendar` from the CalDAV/CardDAV files (both directions; event times
//! are sent in UTC with the event's time zone, and phone events are stored
//! in the zone their TimeZone names).
//! Recurrence (daily/weekly/monthly/yearly), organizer and attendees are
//! mapped; invitation mails appear as meeting requests and MeetingResponse
//! files accepted ones into the calendar. Deleted and edited occurrences
//! map to exceptions (EXDATE / RECURRENCE-ID). Base64-encoded request lines
//! (Windows clients) are decoded too.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;
use crate::imap::{AuthenticatedUser, FlagUpdate, Mailbox, Message, StoreMode};
use crate::maildir_mailbox::MaildirMailboxLimits;
use crate::smtp_auth::SmtpAuthenticator;
use crate::user_mailbox::{Role, UserMailbox, role};
use crate::wbxml::{self, Element};

const PATH: &str = "/Microsoft-Server-ActiveSync";
const VERSIONS: &str = "2.5,12.0,12.1,14.0,14.1,16.0,16.1";
const COMMANDS: &str = "Sync,SendMail,SmartForward,SmartReply,FolderSync,MoveItems,GetItemEstimate,Settings,Search,Ping,ItemOperations,Provision,MeetingResponse";
const WBXML: &str = "application/vnd.ms-sync.wbxml";
const MAX_REQUEST: usize = 60 * 1024 * 1024; // 50 MiB SendMail plus WBXML framing
/// Bodies up to this size are read without a large-body slot.
const SMALL_REQUEST: usize = 1024 * 1024;
/// Large request bodies buffered at once, in total and per account.
const LARGE_BODY_PERMITS: usize = 4;
const LARGE_BODY_PER_USER: usize = 2;
/// Partnerships idle this long are pruned when the device cap is reached.
const STALE_DEVICE_SECS: u64 = 90 * 24 * 3600;
const MAX_WINDOW: usize = 200;
/// Item bytes one request may put in its reply.
const MAX_FETCH_BYTES: usize = 50 * 1024 * 1024;
/// Collections one Sync may name.
const MAX_SYNC_COLLECTIONS: usize = 64;

/// Items (Sync or ItemOperations) one request has answered so far: a few
/// bytes of request must not make the server build gigabytes of reply.
#[derive(Default)]
struct FetchBudget {
    count: usize,
    bytes: usize,
}

impl FetchBudget {
    /// Whether one more item of `bytes` fits. The first always does, so no
    /// single item becomes unfetchable.
    fn take(&mut self, bytes: usize) -> bool {
        let bytes_left = self.bytes.saturating_add(bytes) <= MAX_FETCH_BYTES;
        if self.count > 0 && (self.count >= MAX_WINDOW || !bytes_left) {
            return false;
        }
        self.count += 1;
        self.bytes = self.bytes.saturating_add(bytes);
        true
    }
}
/// Draft bodies a phone may save (webmail shows at most 2 MiB of text).
const MAX_DRAFT_BODY: usize = 2 * 1024 * 1024;
/// ApplicationData elements that edit a draft rather than flags.
const DRAFT_FIELDS: [&str; 5] = [
    "Email:To",
    "Email:Cc",
    "Email:Subject",
    "AirSyncBase:Body",
    "Email2:Bcc",
];
const PING_CHECK: Duration = Duration::from_secs(20);
/// Partnerships per user; each one is a state directory on disk.
const MAX_DEVICES: usize = 50;

/// `(ClientId, FileReference)` of an attachment a phone added to a draft.
type AttachmentRef = (String, String);

/// Tests: one submitted message, `(recipients, message)`.
#[cfg(test)]
type Submitted = (Vec<String>, Vec<u8>);

pub struct ActiveSync {
    mail_root: PathBuf,
    state_root: PathBuf,
    auth: SmtpAuthenticator,
    throttle: Arc<crate::failure_throttle::FailureThrottle>,
    submit: OnceLock<(crate::submit::SubmitServices, tokio::runtime::Handle)>,
    stop: tokio::sync::watch::Receiver<bool>,
    /// CalDAV/CardDAV data, synced as the Contacts and Calendar folders.
    dav_root: Option<PathBuf>,
    /// Trains rspamd on moves into and out of Junk, like IMAP and webmail.
    learner: Option<crate::spam_learn::Learner>,
    /// The users' Sieve scripts: out of office, shared with webmail.
    sieve: Option<Arc<crate::sieve_store::SieveLibrary>>,
    /// Directory for the address book (Search in the GAL).
    pool: Option<sqlx::PgPool>,
    /// Tests: messages "submitted" (recipients, message) instead of the queue.
    #[cfg(test)]
    outbox: Option<std::sync::Mutex<Vec<Submitted>>>,
    /// Tests: the send-as identities, in place of the database's.
    #[cfg(test)]
    send_as: Vec<String>,
}

impl ActiveSync {
    pub fn new(
        mail_root: PathBuf,
        state_root: PathBuf,
        auth: SmtpAuthenticator,
        throttle: Arc<crate::failure_throttle::FailureThrottle>,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> Self {
        Self {
            mail_root,
            state_root,
            auth,
            throttle,
            submit: OnceLock::new(),
            stop,
            dav_root: None,
            learner: None,
            sieve: None,
            pool: None,
            #[cfg(test)]
            outbox: None,
            #[cfg(test)]
            send_as: Vec::new(),
        }
    }

    /// Cross-process exclusive lock for one collection state file (distinct
    /// filename from DAV's `.rmail.lock` so nested collection locks never collide).
    fn collection_lock(&self, path: &Path) -> std::io::Result<std::fs::File> {
        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        crate::util::lock_file(&lock_path)
    }

    pub fn with_learner(mut self, learner: Option<crate::spam_learn::Learner>) -> Self {
        self.learner = learner;
        self
    }

    /// Sync contacts and the default calendar from the DAV store.
    pub fn with_dav_root(mut self, dav_root: PathBuf) -> Self {
        self.dav_root = Some(dav_root);
        self
    }

    pub fn with_sieve(mut self, sieve: Option<Arc<crate::sieve_store::SieveLibrary>>) -> Self {
        self.sieve = sieve;
        self
    }

    pub fn with_pool(mut self, pool: sqlx::PgPool) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Allow SendMail. Call inside the server runtime.
    pub fn enable_sending(&self, mut services: crate::submit::SubmitServices) {
        services.auth = self.auth.clone();
        let _ = self
            .submit
            .set((services, tokio::runtime::Handle::current()));
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new().route(PATH, any(endpoint)).with_state(self)
    }

    pub fn admin_router(
        self: Arc<Self>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Router {
        Router::new()
            .route(
                "/api/v1/admin/mobile/devices",
                get(list_devices).delete(remove_device),
            )
            .route("/api/v1/admin/mobile/devices/block", post(block_device))
            .route("/api/v1/admin/mobile/devices/wipe", post(wipe_device))
            .route(
                "/api/v1/admin/mobile/policy",
                get(show_policy).put(update_policy),
            )
            .with_state((self, authorizer))
    }

    fn device_dir(&self, address: &str, device: &str) -> Option<PathBuf> {
        (valid_address(address) && valid_device(device))
            .then(|| self.state_root.join(address).join(device))
    }
}

fn valid_device(device: &str) -> bool {
    (1..=64).contains(&device.len()) && device.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn valid_address(address: &str) -> bool {
    address.len() <= 320
        && address.split_once('@').is_some_and(|(user, domain)| {
            !user.is_empty()
                && !domain.is_empty()
                && !address.contains(['/', '\\', ';', ':', '"', '<', '>', ','])
                && !address.contains("..")
                && !address.starts_with('.')
                && address
                    .chars()
                    .all(|c| !c.is_control() && !c.is_whitespace())
        })
}

// ---- protocol endpoint -------------------------------------------------

#[derive(Clone, Default, Deserialize)]
struct EasQuery {
    #[serde(rename = "Cmd", default)]
    cmd: String,
    #[serde(rename = "DeviceId", default)]
    device_id: String,
    #[serde(rename = "DeviceType", default)]
    device_type: String,
    #[serde(rename = "SaveInSent", default)]
    save_in_sent: String,
    /// Protocol version byte of a base64 request line (141 = 14.1).
    #[serde(skip)]
    version: Option<u8>,
}

/// Protocol version of a request times ten (141 = 14.1): the
/// MS-ASProtocolVersion header or the base64 request line's byte; 14.1
/// when neither names a known version, so older clients behave as before.
fn protocol_version(header: Option<&str>, encoded: Option<u8>) -> u16 {
    let known = [25u16, 120, 121, 140, 141, 160, 161];
    let from_header = header.and_then(|v| {
        let (major, minor) = v.trim().split_once('.')?;
        Some(major.parse::<u16>().ok()? * 10 + minor.parse::<u16>().ok()?)
    });
    from_header
        .or(encoded.map(u16::from))
        .filter(|v| known.contains(v))
        .unwrap_or(141)
}

/// MS-ASHTTP 2.2.1.1.1.1: the request line as base64 binary (Windows
/// clients). Only the fields the server uses are kept.
fn base64_query(raw: &str) -> Option<EasQuery> {
    const COMMANDS: [&str; 23] = [
        "Sync",
        "SendMail",
        "SmartForward",
        "SmartReply",
        "GetAttachment",
        "",
        "",
        "",
        "",
        "FolderSync",
        "FolderCreate",
        "FolderDelete",
        "FolderUpdate",
        "MoveItems",
        "GetItemEstimate",
        "MeetingResponse",
        "Search",
        "Settings",
        "Ping",
        "ItemOperations",
        "Provision",
        "ResolveRecipients",
        "ValidateCert",
    ];
    let decoded = crate::dav_server::percent_decode(raw);
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(decoded.trim())
        .ok()?;
    let mut at = 0usize;
    let mut take = |n: usize| -> Option<&[u8]> {
        let slice = bytes.get(at..at.checked_add(n)?)?;
        at += n;
        Some(slice)
    };
    let version = take(1)?[0];
    let command = *COMMANDS.get(usize::from(take(1)?[0]))?;
    let _locale = take(2)?;
    let id_len = usize::from(take(1)?[0]);
    let device_id = String::from_utf8(take(id_len)?.to_vec()).ok()?;
    let key_len = usize::from(take(1)?[0]);
    let _policy_key = take(key_len)?;
    let type_len = usize::from(take(1)?[0]);
    let device_type = String::from_utf8(take(type_len)?.to_vec()).ok()?;
    let mut query = EasQuery {
        cmd: command.to_owned(),
        device_id,
        device_type,
        save_in_sent: String::new(),
        version: Some(version),
    };
    // Parameters: tag, length, value. Tag 7 = Options (bit 0x01 SaveInSent).
    while let Some(tag) = take(1) {
        let tag = tag[0];
        let len = usize::from(take(1)?[0]);
        let value = take(len)?;
        if tag == 7 && value.first().is_some_and(|v| v & 0x01 != 0) {
            query.save_in_sent = "T".into();
        }
    }
    (!query.cmd.is_empty()).then_some(query)
}

fn unauthorized() -> Response {
    let mut response = StatusCode::UNAUTHORIZED.into_response();
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"Rmail ActiveSync\", charset=\"UTF-8\""),
    );
    response
}

fn with_eas_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert("MS-Server-ActiveSync", HeaderValue::from_static("16.1"));
    headers.insert("MS-ASProtocolVersions", HeaderValue::from_static(VERSIONS));
    headers.insert("MS-ASProtocolCommands", HeaderValue::from_static(COMMANDS));
    response
}

fn wbxml_reply(root: &Element) -> Response {
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static(WBXML))],
        wbxml::encode(root),
    )
        .into_response()
}

/// The request body, at most `limit` bytes: 413 when it is (or declares
/// itself) larger, 400 when it breaks off, 408 when it misses `deadline`.
pub(crate) async fn read_body(
    headers: &HeaderMap,
    body: axum::body::Body,
    limit: usize,
    deadline: Duration,
) -> Result<Bytes, StatusCode> {
    if declared_length(headers).is_some_and(|n| n > limit as u64) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    // The base deadline plus the declared size at a 64 KiB/s floor: a slow
    // mobile link still gets a large attachment through, a trickling client
    // cannot hold its slot much longer than an honest one would need.
    const MIN_BODY_RATE: u64 = 64 * 1024;
    let deadline = deadline
        + declared_length(headers)
            .map_or(Duration::ZERO, |n| Duration::from_secs(n / MIN_BODY_RATE));
    use http_body_util::BodyExt;
    let collect = http_body_util::Limited::new(body, limit).collect();
    match tokio::time::timeout(deadline, collect).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        }
        Ok(Err(_)) => Err(StatusCode::BAD_REQUEST),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    }
}

fn declared_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
}

/// A browser may hold Basic credentials for us: refuse requests a web page
/// makes it send (CSRF). Native EAS clients send neither header.
fn from_browser_page(headers: &HeaderMap) -> bool {
    let value = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    value("sec-fetch-site").is_some_and(|site| site.eq_ignore_ascii_case("cross-site"))
        || headers.contains_key(header::ORIGIN)
}

async fn endpoint(
    State(state): State<Arc<ActiveSync>>,
    method: Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    client: Option<axum::extract::Extension<crate::http_guard::ClientAddr>>,
    body: axum::body::Body,
) -> Response {
    if from_browser_page(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let client = client.map(|axum::extract::Extension(addr)| addr.0);
    let (address, grant) = match crate::dav_server::basic_sign_in(
        &state.auth,
        &state.throttle,
        &headers,
        client,
    )
    .await
    {
        Ok(signed_in) => signed_in,
        Err(error) => return error.response(unauthorized),
    };
    // Large or unsized bodies (SendMail with attachments) take a slot from
    // a global and per-account cap: each is copied several times on submit.
    static LARGE_BODIES: crate::webmail::BodySlots =
        crate::webmail::BodySlots::new(LARGE_BODY_PERMITS, LARGE_BODY_PER_USER);
    let small = axum::body::HttpBody::size_hint(&body)
        .upper()
        .is_some_and(|n| n <= SMALL_REQUEST as u64);
    let slot = if !small {
        match LARGE_BODIES.try_acquire(&address) {
            Some(slot) => Some(slot),
            None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    } else {
        None
    };
    if method == Method::OPTIONS {
        return with_eas_headers(StatusCode::OK.into_response());
    }
    let raw_query = uri.query().unwrap_or("");
    let query = if raw_query.contains('=') && raw_query.contains("Cmd") {
        Query::<EasQuery>::try_from_uri(&uri)
            .map(|q| q.0)
            .unwrap_or_default()
    } else {
        match base64_query(raw_query) {
            Some(query) => query,
            None => return StatusCode::BAD_REQUEST.into_response(),
        }
    };
    if method != Method::POST {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(device_dir) = state.device_dir(&address, &query.device_id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let check_dir = device_dir.clone();
    let check_root = state.state_root.clone();
    let check_cmd = query.cmd.clone();
    let gate = tokio::task::spawn_blocking(move || {
        if check_dir.join("blocked").exists() || !device_admitted(&check_dir) {
            return Err(StatusCode::FORBIDDEN);
        }
        if check_cmd != "Provision" {
            let policy = load_policy(&check_root);
            let accepted =
                std::fs::read_to_string(check_dir.join("policy_key")).unwrap_or_default();
            let must_accept =
                policy.require_password && accepted.trim() != policy.key().to_string();
            if check_dir.join("wipe").exists() || must_accept {
                return Err(StatusCode::from_u16(449).unwrap_or(StatusCode::FORBIDDEN));
            }
        }
        Ok(())
    })
    .await;
    match gate {
        Ok(Ok(())) => {}
        Ok(Err(status)) if status.as_u16() == 449 => {
            return with_eas_headers(status.into_response());
        }
        Ok(Err(status)) => return status.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    // Read the body only after auth, method, device and policy checks pass.
    let body = match read_body(
        &headers,
        body,
        MAX_REQUEST,
        crate::webmail::BODY_READ_DEADLINE,
    )
    .await
    {
        Ok(body) => body,
        Err(status) => return status.into_response(),
    };
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let touch_dir = device_dir.clone();
    let touch_query = query.clone();
    let touch_ua = user_agent.clone();
    let _ = tokio::task::spawn_blocking(move || {
        touch_device(&touch_dir, &touch_query, &touch_ua);
    })
    .await;
    let is_mime = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("message/rfc822"));
    let request = if body.is_empty() || is_mime {
        None
    } else {
        match wbxml::decode(&body) {
            Ok(doc) => Some(doc),
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        }
    };
    // Only submissions and Sync (drafts with attachments) keep their slot
    // (Ping may hold the request for minutes).
    let _slot = slot.filter(|_| {
        matches!(
            query.cmd.as_str(),
            "SendMail" | "SmartReply" | "SmartForward" | "Sync"
        )
    });
    let version = protocol_version(
        headers
            .get("MS-ASProtocolVersion")
            .and_then(|v| v.to_str().ok()),
        query.version,
    );
    let grant = Arc::new(grant);
    let session = Session {
        state: state.clone(),
        address,
        device_dir,
        version,
        grant: Some(grant.clone()),
    };
    let response = match query.cmd.as_str() {
        "FolderSync" => {
            session
                .blocking(move |s| s.folder_sync(request.as_ref()))
                .await
        }
        "Sync" => session.blocking(move |s| s.sync(request.as_ref())).await,
        "GetItemEstimate" => {
            session
                .blocking(move |s| s.estimate(request.as_ref()))
                .await
        }
        "MoveItems" => {
            session
                .blocking(move |s| s.move_items(request.as_ref()))
                .await
        }
        "ItemOperations" => {
            session
                .blocking(move |s| s.item_operations(request.as_ref()))
                .await
        }
        "MeetingResponse" => {
            session
                .blocking(move |s| s.meeting_response(request.as_ref()))
                .await
        }
        "Ping" => session.ping(request).await,
        "Settings" => {
            session
                .blocking(move |s| s.settings(request.as_ref()))
                .await
        }
        "Search" => session.search(request).await,
        "Provision" => {
            let root = state.state_root.clone();
            let dir = session.device_dir.clone();
            tokio::task::spawn_blocking(move || provision(request.as_ref(), &root, &dir))
                .await
                .unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())
        }
        "SendMail" | "SmartReply" | "SmartForward" => {
            let save = query.save_in_sent.eq_ignore_ascii_case("T");
            session
                .send(&query.cmd, request, is_mime.then_some(body), save)
                .await
        }
        _ => StatusCode::NOT_IMPLEMENTED.into_response(),
    };
    with_eas_headers(response)
}

#[derive(Default, Deserialize, Serialize)]
struct DeviceRecord {
    device_type: String,
    user_agent: String,
    first_seen: u64,
    last_seen: u64,
    last_command: String,
}

fn touch_device(dir: &Path, query: &EasQuery, user_agent: &str) {
    let path = dir.join("device.json");
    let mut record: DeviceRecord = read_json(&path).unwrap_or_default();
    let now = crate::util::unix_now();
    // The device folder sits in the folder named after the mailbox address.
    if let Some(address) = dir.parent().and_then(Path::file_name) {
        crate::last_seen::touch(&address.to_string_lossy(), "activesync");
    }
    if record.first_seen == 0 {
        record.first_seen = now;
    }
    // Write at most once a minute per device (Ping arrives constantly).
    if now.saturating_sub(record.last_seen) < 60 && record.last_command == query.cmd {
        return;
    }
    record.last_seen = now;
    record.last_command = query.cmd.chars().take(32).collect();
    record.device_type = query.device_type.chars().take(64).collect();
    record.user_agent = user_agent.chars().take(200).collect();
    let _ = write_json(&path, &record);
}

/// Known devices always; a new one only while the user has fewer than
/// [`MAX_DEVICES`] partnerships; at the cap, stale ones are pruned first.
fn device_admitted(device_dir: &Path) -> bool {
    let under_cap = |user: &Path| {
        std::fs::read_dir(user).map_or(true, |entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.path().is_dir())
                .take(MAX_DEVICES)
                .count()
                < MAX_DEVICES
        })
    };
    device_dir.is_dir()
        || device_dir
            .parent()
            .is_none_or(|user| under_cap(user) || (prune_stale_devices(user) && under_cap(user)))
}

/// Remove partnerships not seen for [`STALE_DEVICE_SECS`]; blocked or
/// wipe-pending ones stay so the block cannot be shed by idling. True if any
/// was removed.
fn prune_stale_devices(user: &Path) -> bool {
    let cutoff = crate::util::unix_now().saturating_sub(STALE_DEVICE_SECS);
    let mut pruned = false;
    for entry in std::fs::read_dir(user).into_iter().flatten().flatten() {
        let dir = entry.path();
        let stale = read_json::<DeviceRecord>(&dir.join("device.json"))
            .is_some_and(|r| r.last_seen != 0 && r.last_seen < cutoff);
        if stale
            && !dir.join("blocked").exists()
            && !dir.join("wipe").exists()
            && std::fs::remove_dir_all(&dir).is_ok()
        {
            pruned = true;
        }
    }
    pruned
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Atomic write (unique temp file, fsync, rename).
fn write_json<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    std::fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    crate::dav_server::write_atomic(parent, name, &bytes)
}

/// Sync state of one folder: what the phone holds after `key`.
#[derive(Clone, Default, Deserialize, Serialize)]
struct Snapshot {
    key: u32,
    /// UID -> read.
    items: BTreeMap<u32, bool>,
    /// UIDs the phone holds as flagged.
    #[serde(default)]
    flagged: BTreeSet<u32>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct CollectionState {
    current: Snapshot,
    previous: Option<Snapshot>,
    uid_validity: u32,
    filter_days: Option<u64>,
    body_type: u8,
    truncation: Option<usize>,
    /// ClientId -> UID of the drafts the last Add request filed, so a
    /// retried request answers with them instead of filing copies.
    #[serde(default)]
    added: BTreeMap<String, u32>,
    /// Drafts sent with Email2:Send (`<SyncKey> c:<ClientId>` or
    /// `<SyncKey> s:<UID>` -> draft UID), newest last: a retried request
    /// never sends them twice.
    #[serde(default)]
    sent: Vec<(String, u32)>,
    /// Drafts edited on the phone: current UID -> the UID of the ServerId
    /// the phone knows (an edit files a new copy, but the phone keeps its
    /// item: a Change, not Delete + Add). Superseded UIDs stay while a
    /// snapshot still holds them.
    #[serde(default)]
    aliases: BTreeMap<u32, u32>,
}

impl CollectionState {
    /// The UID in the ServerId of message `uid`.
    fn shown(&self, uid: u32) -> u32 {
        self.aliases.get(&uid).copied().unwrap_or(uid)
    }

    /// The current UID of the message whose ServerId has UID `id`.
    fn current(&self, id: u32) -> u32 {
        self.aliases
            .iter()
            .rev()
            .find(|(_, shown)| **shown == id)
            .map_or(id, |(uid, _)| *uid)
    }
}

#[derive(Default, Deserialize, Serialize)]
struct FolderState {
    key: u32,
    folders: Vec<String>,
}

struct Session {
    state: Arc<ActiveSync>,
    address: String,
    device_dir: PathBuf,
    /// Protocol version times ten (141, 160, 161).
    version: u16,
    /// The sign-in, for mail sent from Drafts (EAS 16 Sync with Send).
    grant: Option<Arc<crate::smtp_auth::SmtpAuthGrant>>,
}

impl Session {
    async fn blocking<F>(self, work: F) -> Response
    where
        F: FnOnce(&Session) -> Response + Send + 'static,
    {
        tokio::task::spawn_blocking(move || work(&self))
            .await
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    }

    fn mailbox(&self) -> Option<UserMailbox> {
        let (user, domain) = self.address.split_once('@')?;
        let mut mailbox =
            UserMailbox::new(&self.state.mail_root, MaildirMailboxLimits::default()).ok()?;
        // Moves and deletes keep IMAP annotations (RFC 5257) in step.
        if let (Some(pool), Ok(runtime)) = (&self.state.pool, tokio::runtime::Handle::try_current())
        {
            mailbox = mailbox.with_annotation_hooks(
                crate::imap_annotate::AnnotationStore::postgres(pool.clone(), runtime),
            );
        }
        mailbox
            .activate(&AuthenticatedUser {
                username: user.to_owned(),
                domain: Some(domain.to_owned()),
            })
            .ok()?;
        Some(mailbox)
    }

    fn collection_path(&self, folder: &str) -> PathBuf {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(folder.as_bytes());
        let name: String = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
        self.device_dir.join(format!("c-{name}.json"))
    }

    /// The current UID of the message a ServerId names by `id`: only phone
    /// drafts change UID under a kept ServerId.
    fn current_uid(&self, folder: &str, id: u32) -> u32 {
        if folder != "Drafts" {
            return id;
        }
        read_json::<CollectionState>(&self.collection_path(folder)).map_or(id, |s| s.current(id))
    }

    // ---- FolderSync ----

    fn folder_sync(&self, request: Option<&Element>) -> Response {
        let key = request
            .and_then(|r| r.child_text("FolderHierarchy:SyncKey"))
            .unwrap_or("0");
        let Some(mailbox) = self.mailbox() else {
            return folder_status(6);
        };
        let Ok(entries) = mailbox.entries() else {
            return folder_status(6);
        };
        let delimiter = mailbox.delimiter();
        let mut current: Vec<String> = entries
            .into_iter()
            .map(|e| e.name)
            .filter(|n| n.len() <= 64 && !n.starts_with('@'))
            .collect();
        if self.state.dav_root.is_some() {
            current.push(CONTACTS_ID.to_owned());
            current.push(CALENDAR_ID.to_owned());
        }
        let path = self.device_dir.join("folders.json");
        let Ok(_held) = self.state.collection_lock(&path) else {
            return folder_status(6);
        };
        let stored: FolderState = read_json(&path).unwrap_or_default();
        let known: Vec<String> = match key {
            "0" => Vec::new(),
            key if key.parse::<u32>().ok() == Some(stored.key) && stored.key > 0 => stored.folders,
            _ => return folder_status(9),
        };
        let mut changes = Element::new("FolderHierarchy:Changes");
        let added: Vec<&String> = current.iter().filter(|f| !known.contains(f)).collect();
        let removed: Vec<&String> = known.iter().filter(|f| !current.contains(f)).collect();
        changes.push(Element::text(
            "FolderHierarchy:Count",
            (added.len() + removed.len()).to_string(),
        ));
        for folder in removed {
            changes.push(
                Element::new("FolderHierarchy:Delete")
                    .with(Element::text("FolderHierarchy:ServerId", folder.as_str())),
            );
        }
        for folder in added {
            let (parent, display) = match folder.as_str() {
                CONTACTS_ID => ("0", "Contacts"),
                CALENDAR_ID => ("0", "Calendar"),
                _ => match folder.rsplit_once(delimiter) {
                    Some((parent, name)) if current.iter().any(|f| f == parent) => (parent, name),
                    _ => ("0", folder.as_str()),
                },
            };
            changes.push(
                Element::new("FolderHierarchy:Add")
                    .with(Element::text("FolderHierarchy:ServerId", folder.as_str()))
                    .with(Element::text("FolderHierarchy:ParentId", parent))
                    .with(Element::text("FolderHierarchy:DisplayName", display))
                    .with(Element::text(
                        "FolderHierarchy:Type",
                        folder_type(folder, &current).to_string(),
                    )),
            );
        }
        let next = if key == "0" { 1 } else { stored.key + 1 };
        if write_json(
            &path,
            &FolderState {
                key: next,
                folders: current,
            },
        )
        .is_err()
        {
            return folder_status(6);
        }
        wbxml_reply(
            &Element::new("FolderHierarchy:FolderSync")
                .with(Element::text("FolderHierarchy:Status", "1"))
                .with(Element::text("FolderHierarchy:SyncKey", next.to_string()))
                .with(changes),
        )
    }

    // ---- Sync ----

    fn sync(&self, request: Option<&Element>) -> Response {
        let Some(collections) = request.and_then(|r| r.child("AirSync:Collections")) else {
            // An empty Sync repeats the previous request; ask for a full one.
            return wbxml_reply(
                &Element::new("AirSync:Sync").with(Element::text("AirSync:Status", "13")),
            );
        };
        let window = request
            .and_then(|r| r.child_text("AirSync:WindowSize"))
            .and_then(|w| w.parse::<usize>().ok());
        if collections.children_named("AirSync:Collection").count() > MAX_SYNC_COLLECTIONS {
            // MS-ASCMD 2.2.3.177.17: too many collections, with the limit.
            return wbxml_reply(
                &Element::new("AirSync:Sync")
                    .with(Element::text("AirSync:Status", "15"))
                    .with(Element::text(
                        "AirSync:Limit",
                        MAX_SYNC_COLLECTIONS.to_string(),
                    )),
            );
        }
        let Some(mut mailbox) = self.mailbox() else {
            return sync_status(5);
        };
        let mut out = Element::new("AirSync:Collections");
        let mut budget = FetchBudget::default();
        for collection in collections.children_named("AirSync:Collection") {
            let folder = collection.child_text("AirSync:CollectionId").unwrap_or("");
            if folder.starts_with('@') {
                out.push(self.sync_pim_within(collection, window, &mut budget));
            } else {
                out.push(self.sync_collection(&mut mailbox, collection, window, &mut budget));
            }
        }
        wbxml_reply(&Element::new("AirSync:Sync").with(out))
    }

    fn sync_collection(
        &self,
        mailbox: &mut UserMailbox,
        request: &Element,
        window: Option<usize>,
        budget: &mut FetchBudget,
    ) -> Element {
        let folder = request.child_text("AirSync:CollectionId").unwrap_or("");
        let key = request.child_text("AirSync:SyncKey").unwrap_or("0");
        let reply = |key: &str, status: &str| {
            Element::new("AirSync:Collection")
                .with(Element::text("AirSync:SyncKey", key))
                .with(Element::text("AirSync:CollectionId", folder))
                .with(Element::text("AirSync:Status", status))
        };
        let path = self.collection_path(folder);
        let Ok(_held) = self.state.collection_lock(&path) else {
            return reply(key, "5");
        };
        let mut state: CollectionState = read_json(&path).unwrap_or_default();
        apply_options(&mut state, request.child("AirSync:Options"));
        let Ok(Some(snapshot)) = mailbox.snapshot(folder) else {
            return reply(key, "8"); // object not found
        };
        if key == "0" {
            state.current = Snapshot {
                key: 1,
                ..Snapshot::default()
            };
            state.previous = None;
            state.uid_validity = snapshot.uid_validity;
            // A phone starting over may count its ClientIds from 1 again.
            state.added.clear();
            state.sent.clear();
            state.aliases.clear();
            return match write_json(&path, &state) {
                Ok(()) => reply("1", "1"),
                Err(_) => reply(key, "5"),
            };
        }
        let base = match key.parse::<u32>() {
            Ok(k) if k == state.current.key => state.current.clone(),
            Ok(k) if state.previous.as_ref().is_some_and(|p| p.key == k) => {
                state.previous.clone().unwrap_or_default()
            }
            _ => return reply("0", "3"),
        };
        if snapshot.uid_validity != state.uid_validity {
            return reply("0", "3"); // folder was recreated: start over
        }
        // Drafts edited since `base` (a retried request) count as their copy.
        let mut held: BTreeMap<u32, bool> = base
            .items
            .iter()
            .map(|(&uid, &read)| (state.current(state.shown(uid)), read))
            .collect();
        let mut held_flagged: BTreeSet<u32> = base
            .flagged
            .iter()
            .map(|&uid| state.current(state.shown(uid)))
            .collect();
        // Resolved on the first Delete: the existing folder with the Trash role.
        let mut trash: Option<String> = None;
        // Sent drafts: deleted on the phone with the next Sync, not this one.
        let mut deferred = HashSet::new();
        // Edited drafts: sent back as a Change (new file references).
        let mut rebuilt = Vec::new();
        let mut responses = Element::new("AirSync:Responses");
        // Phone -> server changes.
        if let Some(commands) = request.child("AirSync:Commands") {
            let deletes_as_moves = request
                .child_text("AirSync:DeletesAsMoves")
                .is_none_or(|v| v != "0");
            let mut drafts = 0usize;
            let mut added_now = BTreeMap::new();
            for command in &commands.children {
                if command.name == "AirSync:Add" {
                    let client_id = command.child_text("AirSync:ClientId").unwrap_or("");
                    drafts += 1;
                    let send = self.version >= 160 && command.child("Email2:Send").is_some();
                    // Only a retry (same SyncKey) is answered from this.
                    let sent_key = format!("{key} c:{client_id}");
                    let sent_before = state
                        .sent
                        .iter()
                        .find(|(key, _)| *key == sent_key)
                        .map(|(_, uid)| *uid);
                    let is_retry = state
                        .previous
                        .as_ref()
                        .is_some_and(|p| p.key.to_string() == key);
                    let retried = is_retry
                        .then(|| state.added.get(client_id).copied())
                        .flatten()
                        .filter(|uid| snapshot.messages.iter().any(|m| m.uid == *uid));
                    let mut references = Vec::new();
                    let mut filed = None;
                    let saved = if client_id.is_empty() || client_id.len() > 64 {
                        Err("6")
                    } else if drafts > MAX_WINDOW {
                        Err("5")
                    } else if let Some(uid) = sent_before {
                        Ok(uid)
                    } else if let Some(uid) = retried {
                        // Filed by an earlier try whose send failed: send now.
                        if send {
                            self.send_draft(mailbox, folder, uid)
                                .map(|()| remember_sent(&mut state, sent_key, uid, &path))
                                .map(|()| uid)
                        } else {
                            Ok(uid)
                        }
                    } else {
                        self.save_draft(mailbox, folder, command, None)
                            .and_then(|(uid, refs)| {
                                references = refs;
                                filed = Some(uid);
                                if send {
                                    self.send_draft(mailbox, folder, uid)?;
                                    remember_sent(&mut state, sent_key, uid, &path);
                                }
                                Ok(uid)
                            })
                    };
                    let sent = send && saved.is_ok();
                    // Also a draft whose send failed: a retry sends it instead
                    // of filing a copy.
                    if let (Some(uid), false) = (saved.ok().or(filed), sent) {
                        added_now.insert(client_id.to_owned(), uid);
                    }
                    let mut added = Element::new("AirSync:Add")
                        .with(Element::text("AirSync:ClientId", client_id));
                    match saved {
                        Ok(uid) => {
                            // Held already, so it is not sent back as a new item;
                            // a sent draft is deleted on the phone next Sync,
                            // once the phone has its ServerId.
                            held.insert(uid, true);
                            if sent {
                                deferred.insert(uid);
                            }
                            added.push(Element::text("AirSync:ServerId", server_id(folder, uid)));
                            added.push(Element::text("AirSync:Status", "1"));
                            if !references.is_empty() {
                                added.push(attachment_references(&references));
                            }
                        }
                        Err(status) => added.push(Element::text("AirSync:Status", status)),
                    }
                    responses.push(added);
                    continue;
                }
                let Some(uid) = command
                    .child_text("AirSync:ServerId")
                    .and_then(|id| uid_of(id, folder))
                else {
                    continue;
                };
                // `shown` names the item to the phone, `uid` in the folder.
                let (shown, uid) = (uid, state.current(uid));
                match command.name {
                    "AirSync:Change" => {
                        let data = command.child("AirSync:ApplicationData");
                        // The snapshot's path spares a folder listing per change.
                        let message = snapshot
                            .messages
                            .binary_search_by_key(&uid, |m| m.uid)
                            .ok()
                            .map(|at| &snapshot.messages[at]);
                        let mut store = |update: FlagUpdate| match message {
                            Some(message) => mailbox.store_flags_at(folder, message, &update),
                            None => mailbox.store_flags(folder, uid, &update),
                        };
                        if let Some(read) = data.and_then(|d| d.child_text("Email:Read")) {
                            let read = read == "1";
                            let _ = store(FlagUpdate {
                                mode: if read {
                                    StoreMode::Add
                                } else {
                                    StoreMode::Remove
                                },
                                flags: vec!["\\Seen".into()],
                            });
                            held.insert(uid, read);
                        }
                        // \Flagged after this Change: an edited draft's copy keeps it.
                        let mut keep_flag =
                            message.is_some_and(|m| m.flags.iter().any(|f| f == "\\Flagged"));
                        if let Some(flag) = data.and_then(|d| d.child("Email:Flag")) {
                            let flagged = flag.child_text("Email:FlagStatus") == Some("2");
                            keep_flag = flagged;
                            let _ = store(FlagUpdate {
                                mode: if flagged {
                                    StoreMode::Add
                                } else {
                                    StoreMode::Remove
                                },
                                flags: vec!["\\Flagged".into()],
                            });
                            if flagged {
                                held_flagged.insert(uid);
                            } else {
                                held_flagged.remove(&uid);
                            }
                        }
                        let send = self.version >= 160 && command.child("Email2:Send").is_some();
                        let edited = (command.child("Email2:Send").is_some() && !send)
                            || data.is_some_and(|d| {
                                d.children.iter().any(|c| {
                                    DRAFT_FIELDS.contains(&c.name)
                                        || c.name == "AirSyncBase:Attachments"
                                })
                            });
                        let sent_key = format!("{key} s:{shown}");
                        if send && state.sent.iter().any(|(key, _)| *key == sent_key) {
                            continue; // a retry: sent already
                        }
                        if edited || send {
                            drafts += 1;
                            let mut references = Vec::new();
                            let saved = if drafts > MAX_WINDOW {
                                Err("5")
                            } else if edited {
                                self.save_draft(mailbox, folder, command, Some((uid, shown)))
                                    .map(|(new, refs)| {
                                        references = refs;
                                        new
                                    })
                            } else if folder == "Drafts" {
                                Ok(uid) // sent as stored
                            } else {
                                Err("6")
                            };
                            let done = saved.and_then(|new| {
                                if send {
                                    self.send_draft(mailbox, folder, new)?;
                                    remember_sent(&mut state, sent_key, new, &path);
                                }
                                Ok(new)
                            });
                            // An edited draft's copy takes over its ServerId; a
                            // sent one stays held, so this response deletes it.
                            if let (Ok(new), false) = (&done, send)
                                && *new != uid
                            {
                                held.remove(&uid);
                                held.insert(*new, true);
                                held_flagged.remove(&uid);
                                // The copy is filed as \Draft \Seen only.
                                if keep_flag
                                    && mailbox
                                        .store_flags(
                                            folder,
                                            *new,
                                            &FlagUpdate {
                                                mode: StoreMode::Add,
                                                flags: vec!["\\Flagged".into()],
                                            },
                                        )
                                        .is_ok()
                                {
                                    held_flagged.insert(*new);
                                }
                                state.aliases.insert(*new, shown);
                                rebuilt.push(*new);
                            }
                            let done = done.map(|_| ());
                            let mut response = Element::new("AirSync:Change")
                                .with(Element::text("AirSync:ServerId", server_id(folder, shown)));
                            match done {
                                Err(status) => {
                                    response.push(Element::text("AirSync:Status", status));
                                    responses.push(response);
                                }
                                Ok(()) if !references.is_empty() && !send => {
                                    response.push(Element::text("AirSync:Status", "1"));
                                    response.push(attachment_references(&references));
                                    responses.push(response);
                                }
                                Ok(()) => {}
                            }
                        }
                    }
                    "AirSync:Delete" => {
                        let trash = trash.get_or_insert_with(|| trash_folder(mailbox)).as_str();
                        let hard = !deletes_as_moves || folder == trash;
                        if !hard {
                            let moved = mailbox
                                .copy(folder, &[uid], trash, true)
                                .is_ok_and(|moved| moved.contains(&uid));
                            if !moved {
                                // Never erase what could not go to Trash: the
                                // phone gets the item back with the status.
                                responses.push(
                                    Element::new("AirSync:Delete")
                                        .with(Element::text(
                                            "AirSync:ServerId",
                                            server_id(folder, shown),
                                        ))
                                        .with(Element::text("AirSync:Status", "5")),
                                );
                                held.remove(&uid);
                                continue;
                            }
                        }
                        // Expunge only removes messages marked \Deleted.
                        if hard
                            && mailbox
                                .store_flags(
                                    folder,
                                    uid,
                                    &FlagUpdate {
                                        mode: StoreMode::Add,
                                        flags: vec!["\\Deleted".into()],
                                    },
                                )
                                .is_ok()
                        {
                            let _ = mailbox.expunge(folder, &[uid]);
                        }
                        held.remove(&uid);
                    }
                    "AirSync:Fetch" => {
                        let mut fetched = Element::new("AirSync:Fetch")
                            .with(Element::text("AirSync:ServerId", server_id(folder, shown)));
                        match snapshot.messages.iter().find(|m| m.uid == uid) {
                            // Over the request's budget: a server error, as
                            // for drafts over MAX_WINDOW; a later Sync gets it.
                            Some(message) if !budget.take(message.size as usize) => {
                                fetched.push(Element::text("AirSync:Status", "5"));
                            }
                            Some(message) => {
                                let mut message = message.clone();
                                let _ = mailbox.load_body(folder, &mut message);
                                fetched.push(Element::text("AirSync:Status", "1"));
                                fetched.push(application_data(
                                    &message,
                                    &state,
                                    folder,
                                    self.version,
                                ));
                            }
                            None => fetched.push(Element::text("AirSync:Status", "8")),
                        }
                        responses.push(fetched);
                    }
                    _ => {}
                }
            }
            state.added = added_now;
        } else if base.key == state.current.key {
            state.added.clear();
        }
        // Server -> phone changes.
        let Ok(Some(snapshot)) = mailbox.snapshot(folder) else {
            return reply(key, "8");
        };
        let since = state
            .filter_days
            .map(|days| crate::util::unix_now().saturating_sub(days * 86_400));
        let visible: Vec<&Message> = snapshot
            .messages
            .iter()
            .filter(|m| since.is_none_or(|s| internal_date_secs(&m.internal_date) >= s))
            .collect();
        let window = window.unwrap_or(100).clamp(1, MAX_WINDOW);
        let get_changes = key != "0"
            && request
                .child("AirSync:GetChanges")
                .is_none_or(|g| g.text.as_deref() != Some("0"));
        let mut commands = Element::new("AirSync:Commands");
        let mut more = false;
        if get_changes {
            let present: BTreeMap<u32, bool> = visible
                .iter()
                .map(|m| (m.uid, m.flags.iter().any(|f| f == "\\Seen")))
                .collect();
            let present_flagged = flagged_uids(&visible);
            let gone: Vec<u32> = held
                .keys()
                .filter(|uid| !present.contains_key(uid) && !deferred.contains(*uid))
                .copied()
                .collect();
            let mut sent = 0;
            for uid in gone {
                if sent >= window {
                    more = true;
                    break;
                }
                commands.push(Element::new("AirSync:Delete").with(Element::text(
                    "AirSync:ServerId",
                    server_id(folder, state.shown(uid)),
                )));
                held.remove(&uid);
                sent += 1;
            }
            for (&uid, &read) in &present {
                // A rebuilt draft gets one full Change below, not two.
                let Some(old) = held.get_mut(&uid).filter(|_| !rebuilt.contains(&uid)) else {
                    continue;
                };
                let flagged = present_flagged.contains(&uid);
                let flag_changed = held_flagged.contains(&uid) != flagged;
                if *old == read && !flag_changed {
                    continue;
                }
                if sent >= window {
                    more = true;
                    break;
                }
                let mut data = Element::new("AirSync:ApplicationData");
                if *old != read {
                    data.push(Element::text("Email:Read", if read { "1" } else { "0" }));
                }
                if flag_changed {
                    // An empty Flag clears it, as in application_data.
                    let mut flag = Element::new("Email:Flag");
                    if flagged {
                        flag.push(Element::text("Email:FlagStatus", "2"));
                    }
                    data.push(flag);
                }
                commands.push(
                    Element::new("AirSync:Change")
                        .with(Element::text(
                            "AirSync:ServerId",
                            server_id(folder, state.shown(uid)),
                        ))
                        .with(data),
                );
                *old = read;
                if flagged {
                    held_flagged.insert(uid);
                } else {
                    held_flagged.remove(&uid);
                }
                sent += 1;
            }
            for message in visible.iter().filter(|m| rebuilt.contains(&m.uid)) {
                let mut message = (*message).clone();
                let _ = mailbox.load_body(folder, &mut message);
                commands.push(
                    Element::new("AirSync:Change")
                        .with(Element::text(
                            "AirSync:ServerId",
                            server_id(folder, state.shown(message.uid)),
                        ))
                        .with(application_data(&message, &state, folder, self.version)),
                );
                // The full item carries Read and Flag: the phone now has them.
                held.insert(
                    message.uid,
                    present.get(&message.uid).copied().unwrap_or(true),
                );
                if present_flagged.contains(&message.uid) {
                    held_flagged.insert(message.uid);
                } else {
                    held_flagged.remove(&message.uid);
                }
                sent += 1;
            }
            // Newest mail first.
            for message in visible.iter().rev() {
                if held.contains_key(&message.uid) {
                    continue;
                }
                if sent >= window || !budget.take(message.size as usize) {
                    more = true;
                    break;
                }
                let mut message = (*message).clone();
                let _ = mailbox.load_body(folder, &mut message);
                commands.push(
                    Element::new("AirSync:Add")
                        .with(Element::text(
                            "AirSync:ServerId",
                            server_id(folder, message.uid),
                        ))
                        .with(application_data(&message, &state, folder, self.version)),
                );
                held.insert(
                    message.uid,
                    present.get(&message.uid).copied().unwrap_or(false),
                );
                if present_flagged.contains(&message.uid) {
                    held_flagged.insert(message.uid);
                }
                sent += 1;
            }
        }
        let next = base.key + 1;
        // Aliases live while the folder or a snapshot the phone may retry has the UID.
        let in_folder: HashSet<u32> = snapshot.messages.iter().map(|m| m.uid).collect();
        state.aliases.retain(|uid, _| {
            in_folder.contains(uid) || held.contains_key(uid) || base.items.contains_key(uid)
        });
        state.previous = Some(base);
        held_flagged.retain(|uid| held.contains_key(uid));
        state.current = Snapshot {
            key: next,
            items: held,
            flagged: held_flagged,
        };
        if write_json(&path, &state).is_err() {
            return reply(key, "5");
        }
        let mut element = reply(&next.to_string(), "1");
        if !commands.children.is_empty() {
            element.push(commands);
        }
        if !responses.children.is_empty() {
            element.push(responses);
        }
        if more {
            element.push(Element::new("AirSync:MoreAvailable"));
        }
        element
    }

    /// A draft written on the phone (EAS 16 Sync Add/Change in Drafts), filed
    /// like webmail drafts: its UID and, per attachment the request added,
    /// `(ClientId, FileReference)`. `replace` is the edited draft: its UID
    /// and the UID of its ServerId (the copy keeps that ServerId, and its
    /// files' references name it). `Err` is the item status.
    fn save_draft(
        &self,
        mailbox: &mut UserMailbox,
        folder: &str,
        command: &Element,
        replace: Option<(u32, u32)>,
    ) -> Result<(u32, Vec<AttachmentRef>), &'static str> {
        // Plain, HTML and MIME bodies are mapped; Send and attachment changes
        // exist from 16.0 on. All refused before anything is touched.
        let data = command.child("AirSync:ApplicationData").ok_or("6")?;
        let body_type = data
            .child("AirSyncBase:Body")
            .map(|b| b.child_text("AirSyncBase:Type"));
        let changes = data.child("AirSyncBase:Attachments");
        if folder != "Drafts"
            || (self.version < 160 && (command.child("Email2:Send").is_some() || changes.is_some()))
            || body_type.is_some_and(|t| !matches!(t, Some("1" | "2" | "4")))
        {
            return Err("6");
        }
        // A MIME draft (type 4) is the whole message, filed as sent (only
        // line ends made CRLF): its headers, body and files take the place
        // of the stored draft's, and a signed or encrypted one stays intact.
        // With attachment changes it is rebuilt like a field edit instead.
        let mime = data
            .child("AirSyncBase:Body")
            .filter(|_| body_type == Some(Some("4")))
            .map(|body| {
                body.child("AirSyncBase:Data")
                    .and_then(|d| {
                        d.opaque
                            .clone()
                            .or_else(|| d.text.clone().map(String::into_bytes))
                    })
                    .map(|m| crlf_lines(&m))
                    .unwrap_or_default()
            });
        // Attachment changes beside a MIME body rebuild the phone's message
        // like a field edit (below), which would break a signed or encrypted
        // one: refused there.
        if let Some(mime) = &mime
            && (mime.is_empty() || (changes.is_some() && sealed(mime)))
        {
            return Err("6");
        }
        let old = match replace {
            Some((uid, _)) => Some(load_message(mailbox, folder, uid).ok_or("8")?),
            None => None,
        };
        let file_copy = |mailbox: &mut UserMailbox, message: &[u8]| match crate::webmail::file_draft(
            &self.state.mail_root,
            &self.address,
            mailbox,
            message,
            replace.map(|(uid, _)| uid),
        ) {
            Ok(Some(uid)) => Ok(uid),
            _ => Err("5"),
        };
        if let Some(mime) = mime.as_ref().filter(|_| changes.is_none()) {
            return Ok((file_copy(mailbox, mime)?, Vec::new()));
        }
        // The message rebuilt: the phone's MIME (its attachments changed),
        // else the stored draft. A signed one loses its signature (phones
        // sign when they send); an encrypted one cannot be read: refused.
        let stored_raw = old.as_ref().map_or(&[][..], |old| &old.raw[..]);
        let unwrapped;
        let raw = match &mime {
            Some(mime) => &mime[..],
            None if sealed(stored_raw) => {
                // Encrypted inside the signature: unreadable too.
                unwrapped = unsigned(stored_raw)
                    .filter(|inner| !sealed(inner))
                    .ok_or("6")?;
                &unwrapped[..]
            }
            None => stored_raw,
        };
        // Fields the phone left out keep their stored value.
        let fields = crate::mime::header_fields(crate::mime::split(raw).0);
        let stored = |header: &str| {
            crate::mime::header(&fields, header)
                .map(crate::mime::decode_words)
                .unwrap_or_default()
        };
        // Beside a MIME body the MIME is the message: its fields win.
        let pick =
            |element: &str, header: &str| match data.child(element).filter(|_| mime.is_none()) {
                Some(value) => value.value().unwrap_or_default(),
                None => stored(header),
            };
        let parts = if raw.is_empty() {
            Vec::new()
        } else {
            crate::mime::parts(raw)
        };
        // Up to 14.1 a draft with files is not rebuilt (as before 16.x).
        if self.version < 160 && parts.iter().any(|p| p.attachment || p.content_id.is_some()) {
            return Err("6");
        }
        let body_part = |media: &str| {
            parts.iter().position(|p| {
                !p.attachment
                    && p.filename.is_none()
                    && p.content_id.is_none()
                    && p.media_type == media
            })
        };
        // Only the parts used as the body are rebuilt; any other text part stays a file.
        let body_parts = [body_part("text/plain"), body_part("text/html")];
        let is_body_at = |index: usize| body_parts.contains(&Some(index));
        // A MIME body is not text: its parts give the body.
        let (text, html) = match data.child("AirSyncBase:Body").filter(|_| mime.is_none()) {
            Some(body) => {
                let content = body
                    .child("AirSyncBase:Data")
                    .and_then(Element::value)
                    .unwrap_or_default();
                if content.len() > MAX_DRAFT_BODY {
                    return Err("6");
                }
                if body.child_text("AirSyncBase:Type") == Some("2") {
                    (crate::sieve_exec::html_lines(&content), Some(content))
                } else {
                    (content, None)
                }
            }
            None => {
                let text = |at: Option<usize>| at.map(|i| parts[i].text());
                let html = text(body_parts[1]);
                // An HTML-only message gets its plain text from the HTML.
                let plain = text(body_parts[0])
                    .or_else(|| html.as_deref().map(crate::sieve_exec::html_lines));
                (plain.unwrap_or_default(), html)
            }
        };
        // Files stay unless the phone deleted them. A FileReference names a
        // part of the stored draft; it is matched by name and content, as
        // the rebuilt message (the phone's MIME, an unsigned copy) has its
        // own part numbers.
        let stored_parts = if stored_raw.is_empty() {
            Vec::new()
        } else {
            crate::mime::parts(stored_raw)
        };
        let mut deleted: Vec<&crate::mime::Part> = changes
            .iter()
            .flat_map(|c| c.children_named("AirSyncBase:Delete"))
            .filter_map(|d| d.child_text("AirSyncBase:FileReference"))
            .filter_map(|reference| {
                let (rest, index) = reference.rsplit_once(':')?;
                let (uid, shown) = replace?;
                let (named_folder, named) = split_id(rest)?;
                (named_folder == folder && (named == uid || named == shown)).then_some(())?;
                stored_parts.get(index.parse::<usize>().ok()?)
            })
            .collect();
        let mut files = Vec::new();
        for (index, part) in parts.iter().enumerate() {
            if is_body_at(index) {
                continue;
            }
            if let Some(at) = deleted
                .iter()
                .position(|d| d.filename == part.filename && d.body == part.body)
            {
                deleted.swap_remove(at);
                continue;
            }
            files.push(crate::webmail::DraftFile {
                name: part
                    .filename
                    .clone()
                    .unwrap_or_else(|| format!("part-{index}")),
                content_type: Some(part.media_type.clone()),
                data: part.body.clone(),
                cid: part.content_id.clone().filter(|_| !part.attachment),
            });
        }
        let mut added = Vec::new();
        for add in changes
            .iter()
            .flat_map(|c| c.children_named("AirSyncBase:Add"))
        {
            let client = add
                .child_text("AirSyncBase:ClientId")
                .filter(|c| !c.is_empty() && c.len() <= 64)
                .ok_or("6")?;
            let content = add
                .child("AirSyncBase:Content")
                .and_then(|c| {
                    c.opaque
                        .clone()
                        .or_else(|| c.text.clone().map(String::into_bytes))
                })
                .ok_or("6")?;
            let name = add
                .child("AirSyncBase:DisplayName")
                .and_then(Element::value)
                .filter(|n| !n.trim().is_empty())
                .ok_or("6")?;
            let cid = add
                .child_text("AirSyncBase:ContentId")
                .filter(|_| add.child_text("AirSyncBase:IsInline") == Some("1"))
                .map(|c| c.trim_matches(['<', '>']).to_owned());
            added.push((client.to_owned(), content.clone()));
            files.push(crate::webmail::DraftFile {
                name,
                content_type: add.child_text("AirSyncBase:ContentType").map(str::to_owned),
                data: content,
                cid,
            });
        }
        let reference = |header: &str| Some(stored(header)).filter(|v| !v.trim().is_empty());
        // The draft's From address stays (a send-as identity goes out as
        // such; send_draft decides), else it is the user's.
        let from = Some(raw)
            .filter(|raw| crate::dkim::from_count(raw) == 1)
            .and_then(crate::dkim::from_address)
            .filter(|from| crate::webmail::valid_address(from))
            .unwrap_or_else(|| self.address.clone());
        let message = crate::webmail::compose_draft(
            &from,
            crate::webmail::PhoneDraft {
                to: addresses(&pick("Email:To", "to")),
                cc: addresses(&pick("Email:Cc", "cc")),
                bcc: addresses(&pick("Email2:Bcc", "bcc")),
                subject: pick("Email:Subject", "subject"),
                text,
                html,
                in_reply_to: reference("in-reply-to"),
                references: reference("references"),
                files,
            },
        )
        .map_err(|_| "6")?;
        let uid = file_copy(mailbox, &message)?;
        let shown = replace.map_or(uid, |(_, shown)| shown);
        // The new parts, matched by content, give the added files' references.
        let mut references = Vec::new();
        if !added.is_empty() {
            let parts = crate::mime::parts(&message);
            let mut used = HashSet::new();
            for (client, content) in added {
                let file = |p: &crate::mime::Part| p.attachment || p.filename.is_some();
                if let Some(index) = (0..parts.len())
                    .find(|i| !used.contains(i) && file(&parts[*i]) && parts[*i].body == content)
                {
                    used.insert(index);
                    references.push((client, format!("{folder}:{shown}:{index}")));
                }
            }
        }
        Ok((uid, references))
    }

    /// Send draft `uid` through SendMail's path (always with a Sent copy, as
    /// Exchange does), then remove it from Drafts. The draft stays when the
    /// submission fails. `Err` is the item status.
    fn send_draft(
        &self,
        mailbox: &mut UserMailbox,
        folder: &str,
        uid: u32,
    ) -> Result<(), &'static str> {
        let message = load_message(mailbox, folder, uid).ok_or("8")?;
        let (raw, sender) =
            restamp(&message.raw, &self.address, &self.send_as(&message.raw)).ok_or("5")?;
        self.submit_mime_as(&raw, true, &sender)
            .map_err(|failure| match failure {
                SendFailure::Temporary | SendFailure::Unavailable => "5",
                SendFailure::Invalid | SendFailure::Refused | SendFailure::NotFound => "6",
            })?;
        // Only Drafts gets here (save_draft and Change + Send check it).
        crate::webmail::drop_draft(mailbox, uid);
        Ok(())
    }

    /// Submit a phone's message as the signed-in user: line ends fixed, Bcc
    /// taken out of the header into the recipients, the same checks, limits
    /// and queue as SMTP submission, and a Sent copy when `save`. Blocks.
    fn submit_mime(&self, mime: &[u8], save: bool) -> Result<(), SendFailure> {
        self.submit_mime_as(mime, save, &self.address)
    }

    /// The user's send-as identities (webmail's list: own address and the
    /// aliases delivering to it), read only for a draft from another
    /// address. Without a database: the user's address alone. Blocks.
    fn send_as(&self, draft: &[u8]) -> Vec<String> {
        let other = crate::dkim::from_address(draft).is_some_and(|from| from != self.address);
        #[cfg(test)]
        if self.state.pool.is_none() {
            return self.state.send_as.clone();
        }
        match &self.state.pool {
            Some(pool) if other => tokio::runtime::Handle::current()
                .block_on(crate::webmail::identity_list(pool, &self.address)),
            _ => Vec::new(),
        }
    }

    /// [`Self::submit_mime`] from `sender`: the user's address or one of
    /// its send-as identities (submission checks it again).
    fn submit_mime_as(&self, mime: &[u8], save: bool, sender: &str) -> Result<(), SendFailure> {
        // The Sent copy keeps Bcc; only the copy on the wire loses it.
        let full = crlf_lines(mime);
        let (message, recipients) = strip_bcc(&full);
        if recipients.is_empty() {
            return Err(SendFailure::Invalid);
        }
        #[cfg(test)]
        if let Some(outbox) = &self.state.outbox {
            outbox
                .lock()
                .map_err(|_| SendFailure::Unavailable)?
                .push((recipients, message));
            return self.file_sent(&full, save);
        }
        let (Some((services, runtime)), Some(grant)) =
            (self.state.submit.get().cloned(), self.grant.clone())
        else {
            return Err(SendFailure::Unavailable);
        };
        services
            .submit_as(runtime, grant, sender, &recipients, &message)
            .map_err(|failure| {
                if failure.code < 500 {
                    SendFailure::Temporary
                } else {
                    SendFailure::Refused
                }
            })?;
        self.file_sent(&full, save)
    }

    fn file_sent(&self, message: &[u8], save: bool) -> Result<(), SendFailure> {
        if save
            && crate::webmail::file_copy(
                &self.state.mail_root,
                &self.address,
                "Sent",
                message,
                &['S'],
            )
            .is_err()
        {
            eprintln!("activesync: could not file the Sent copy");
        }
        Ok(())
    }

    // ---- GetItemEstimate ----

    fn estimate(&self, request: Option<&Element>) -> Response {
        let Some(mailbox) = self.mailbox() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let mut root = Element::new("GetItemEstimate:GetItemEstimate");
        let collections = request.and_then(|r| r.child("GetItemEstimate:Collections"));
        for collection in collections
            .iter()
            .flat_map(|c| c.children_named("GetItemEstimate:Collection"))
            .take(MAX_SYNC_COLLECTIONS)
        {
            let folder = collection
                .child_text("GetItemEstimate:CollectionId")
                .unwrap_or("");
            let state: CollectionState =
                read_json(&self.collection_path(folder)).unwrap_or_default();
            let mut response = Element::new("GetItemEstimate:Response");
            if self.pim_dir(folder).is_some() {
                response.push(Element::text("GetItemEstimate:Status", "1"));
                response.push(
                    Element::new("GetItemEstimate:Collection")
                        .with(Element::text("GetItemEstimate:CollectionId", folder))
                        .with(Element::text(
                            "GetItemEstimate:Estimate",
                            self.pim_pending(folder).to_string(),
                        )),
                );
                root.push(response);
                continue;
            }
            match mailbox.snapshot(folder) {
                Ok(Some(snapshot)) => {
                    let live: HashSet<u32> = snapshot.messages.iter().map(|m| m.uid).collect();
                    let pending = snapshot
                        .messages
                        .iter()
                        .filter(|m| !state.current.items.contains_key(&m.uid))
                        .count()
                        + state
                            .current
                            .items
                            .keys()
                            .filter(|uid| !live.contains(uid))
                            .count();
                    response.push(Element::text("GetItemEstimate:Status", "1"));
                    response.push(
                        Element::new("GetItemEstimate:Collection")
                            .with(Element::text("GetItemEstimate:CollectionId", folder))
                            .with(Element::text(
                                "GetItemEstimate:Estimate",
                                pending.to_string(),
                            )),
                    );
                }
                _ => response.push(Element::text("GetItemEstimate:Status", "2")),
            }
            root.push(response);
        }
        wbxml_reply(&root)
    }

    // ---- MoveItems ----

    fn move_items(&self, request: Option<&Element>) -> Response {
        let Some(mut mailbox) = self.mailbox() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let mut root = Element::new("Move:MoveItems");
        // Whether each destination exists, read once per folder.
        let mut exists: HashMap<String, bool> = HashMap::new();
        for item in request
            .iter()
            .flat_map(|r| r.children_named("Move:Move"))
            .take(MAX_WINDOW)
        {
            let source_id = item.child_text("Move:SrcMsgId").unwrap_or("");
            let from = item.child_text("Move:SrcFldId").unwrap_or("");
            let to = item.child_text("Move:DstFldId").unwrap_or("");
            let mut response =
                Element::new("Move:Response").with(Element::text("Move:SrcMsgId", source_id));
            let found = *exists
                .entry(to.to_owned())
                .or_insert_with(|| matches!(mailbox.snapshot(to), Ok(Some(_))));
            let source = uid_of(source_id, from).map(|id| self.current_uid(from, id));
            let status = match source {
                None => "1",            // invalid source
                _ if !found => "2",     // invalid destination
                _ if from == to => "4", // same folder
                Some(uid) => {
                    // Body read before the move, as webmail's move_and_learn does.
                    let learn = self.state.learner.as_ref().and_then(|learner| {
                        let spam = crate::spam_learn::learn_class(from, to)?;
                        Some((learner, spam, load_message(&mailbox, from, uid)?.raw))
                    });
                    // The UID the message really got: a guess from UIDNEXT is
                    // wrong once anything else lands there meanwhile.
                    match mailbox.copy_mapped(from, &[uid], to, true) {
                        Ok((moved, pairs)) if moved.contains(&uid) => {
                            if let Some((learner, spam, raw)) = learn {
                                learner.offer(&self.address, spam, &raw);
                            }
                            match pairs.iter().find(|(source, _)| *source == uid) {
                                Some(&(_, target)) => {
                                    response.push(Element::text(
                                        "Move:DstMsgId",
                                        server_id(to, target),
                                    ));
                                    "3"
                                }
                                None => "5", // moved, but its new UID is unknown
                            }
                        }
                        _ => "5",
                    }
                }
            };
            response
                .children
                .insert(1, Element::text("Move:Status", status));
            root.push(response);
        }
        wbxml_reply(&root)
    }

    // ---- ItemOperations ----

    fn item_operations(&self, request: Option<&Element>) -> Response {
        let Some(mailbox) = self.mailbox() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let mut response = Element::new("ItemOperations:Response");
        let mut budget = FetchBudget::default();
        for fetch in request
            .iter()
            .flat_map(|r| r.children_named("ItemOperations:Fetch"))
            .take(MAX_WINDOW)
        {
            response.push(self.fetch_item(&mailbox, fetch, &mut budget));
        }
        wbxml_reply(
            &Element::new("ItemOperations:ItemOperations")
                .with(Element::text("ItemOperations:Status", "1"))
                .with(response),
        )
    }

    fn fetch_item(
        &self,
        mailbox: &UserMailbox,
        fetch: &Element,
        budget: &mut FetchBudget,
    ) -> Element {
        let failed = |status: &str| {
            Element::new("ItemOperations:Fetch")
                .with(Element::text("ItemOperations:Status", status))
        };
        // MS-ASCMD ItemOperations Status 11: the requested data is too large.
        let too_large = "11";
        if budget.count >= MAX_WINDOW {
            return failed(too_large);
        }
        // Attachment: FileReference "<folder>:<uid>:<part>".
        if let Some(reference) = fetch.child_text("AirSyncBase:FileReference") {
            let Some((rest, part)) = reference.rsplit_once(':') else {
                return failed("15");
            };
            let (Some((folder, uid)), Ok(part)) = (split_id(rest), part.parse::<usize>()) else {
                return failed("15");
            };
            let resolved_uid = self.current_uid(folder, uid);
            let Some(meta) = mailbox.message_by_uid(folder, resolved_uid).ok().flatten() else {
                return failed("15");
            };
            if meta.size > MAX_FETCH_BYTES as u64 {
                return failed(too_large);
            }
            let Some(message) = load_message(mailbox, folder, resolved_uid) else {
                return failed("15");
            };
            let parts = crate::mime::parts(&message.raw);
            let Some(part) = parts.get(part) else {
                return failed("15");
            };
            if !budget.take(part.body.len()) {
                return failed(too_large);
            }
            return Element::new("ItemOperations:Fetch")
                .with(Element::text("ItemOperations:Status", "1"))
                .with(Element::text("AirSyncBase:FileReference", reference))
                .with(
                    Element::new("ItemOperations:Properties")
                        .with(Element::text(
                            "AirSyncBase:ContentType",
                            part.media_type.as_str(),
                        ))
                        .with(Element::text(
                            "ItemOperations:Data",
                            base64::engine::general_purpose::STANDARD.encode(&part.body),
                        )),
                );
        }
        let Some(id) = fetch.child_text("AirSync:ServerId") else {
            return failed("2");
        };
        let folder = fetch.child_text("AirSync:CollectionId");
        let Some((folder, uid)) = folder
            .and_then(|f| uid_of(id, f).map(|uid| (f, uid)))
            .or_else(|| split_id(id))
        else {
            return failed("6");
        };
        let resolved_uid = self.current_uid(folder, uid);
        let Some(meta) = mailbox.message_by_uid(folder, resolved_uid).ok().flatten() else {
            return failed("6");
        };
        if !budget.take(meta.size as usize) {
            return failed(too_large);
        }
        let Some(message) = load_message(mailbox, folder, resolved_uid) else {
            return failed("6");
        };
        let mut state: CollectionState =
            read_json(&self.collection_path(folder)).unwrap_or_default();
        apply_options(&mut state, fetch.child("ItemOperations:Options"));
        let mut data = application_data(&message, &state, folder, self.version);
        data.name = "ItemOperations:Properties";
        Element::new("ItemOperations:Fetch")
            .with(Element::text("ItemOperations:Status", "1"))
            .with(Element::text("AirSync:CollectionId", folder))
            .with(Element::text("AirSync:ServerId", id))
            .with(Element::text("AirSync:Class", "Email"))
            .with(data)
    }

    // ---- Ping ----

    async fn ping(self, request: Option<Element>) -> Response {
        let saved = self.device_dir.join("ping.json");
        #[derive(Default, Deserialize, Serialize)]
        struct PingSettings {
            heartbeat: u64,
            folders: Vec<String>,
        }
        let saved_clone = saved.clone();
        let req_clone = request.clone();
        let settings = tokio::task::spawn_blocking(move || {
            let mut settings: PingSettings = read_json(&saved_clone).unwrap_or_default();
            if let Some(request) = &req_clone {
                if let Some(beat) = request
                    .child_text("Ping:HeartbeatInterval")
                    .and_then(|h| h.parse::<u64>().ok())
                {
                    settings.heartbeat = beat;
                }
                if let Some(folders) = request.child("Ping:Folders") {
                    settings.folders = folders
                        .children_named("Ping:Folder")
                        .filter(|f| {
                            f.child_text("Ping:Class")
                                .is_none_or(|c| matches!(c, "Email" | "Contacts" | "Calendar"))
                        })
                        .filter_map(|f| f.child_text("Ping:Id").map(str::to_owned))
                        .take(64)
                        .collect();
                }
                let _ = write_json(&saved_clone, &settings);
            }
            settings
        })
        .await
        .unwrap_or_default();
        if settings.folders.is_empty() || settings.heartbeat == 0 {
            return wbxml_reply(&Element::new("Ping:Ping").with(Element::text("Ping:Status", "3")));
        }
        if !(60..=3540).contains(&settings.heartbeat) {
            return wbxml_reply(
                &Element::new("Ping:Ping")
                    .with(Element::text("Ping:Status", "5"))
                    .with(Element::text(
                        "Ping:HeartbeatInterval",
                        settings.heartbeat.clamp(60, 3540).to_string(),
                    )),
            );
        }
        // Answer before common proxies cut idle requests.
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(settings.heartbeat.min(540));
        let session = Arc::new(self);
        let mut stop = session.state.stop.clone();
        let mut tokens = HashMap::new();
        loop {
            let folders = settings.folders.clone();
            let check = session.clone();
            let changed;
            (changed, tokens) = tokio::task::spawn_blocking(move || {
                let changed = check.changed_folders(&folders, &mut tokens);
                (changed, tokens)
            })
            .await
            .unwrap_or_default();
            if !changed.is_empty() {
                let mut list = Element::new("Ping:Folders");
                for folder in changed {
                    list.push(Element::text("Ping:Folder", folder));
                }
                return wbxml_reply(
                    &Element::new("Ping:Ping")
                        .with(Element::text("Ping:Status", "2"))
                        .with(list),
                );
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep(PING_CHECK.min(deadline - now)) => {}
                _ = stop.changed() => break,
            }
        }
        wbxml_reply(&Element::new("Ping:Ping").with(Element::text("Ping:Status", "1")))
    }

    /// Folders whose messages or read flags differ from what the phone has.
    /// `tokens` holds each mail folder's change token from its last check
    /// without a change; while it stays equal the folder is not listed again.
    fn changed_folders(
        &self,
        folders: &[String],
        tokens: &mut HashMap<String, Vec<std::time::SystemTime>>,
    ) -> Vec<String> {
        let Some(mailbox) = self.mailbox() else {
            return Vec::new();
        };
        folders
            .iter()
            .filter(|folder| {
                if self.pim_dir(folder).is_some() {
                    // Items are only read and hashed when the cheap token moved.
                    let token = self.pim_token(folder);
                    if token.is_some() && tokens.get(folder.as_str()) == token.as_ref() {
                        return false;
                    }
                    let changed = self.pim_pending(folder) > 0;
                    if let (false, Some(token)) = (changed, token) {
                        tokens.insert(folder.to_string(), token);
                    }
                    return changed;
                }
                // Taken before the snapshot: a change in between shows there.
                // shortcut: a skipped folder misses phone-side state changes and
                // filter_days ageing until the next Ping (tokens live per request).
                let token = mailbox.change_token(folder);
                if token.is_some() && tokens.get(folder.as_str()) == token.as_ref() {
                    return false;
                }
                let state: CollectionState =
                    read_json(&self.collection_path(folder)).unwrap_or_default();
                let Ok(Some(snapshot)) = mailbox.snapshot(folder) else {
                    return false;
                };
                let since = state
                    .filter_days
                    .map(|days| crate::util::unix_now().saturating_sub(days * 86_400));
                let visible: Vec<&Message> = snapshot
                    .messages
                    .iter()
                    .filter(|m| since.is_none_or(|s| internal_date_secs(&m.internal_date) >= s))
                    .collect();
                let present: BTreeMap<u32, bool> = visible
                    .iter()
                    .map(|m| (m.uid, m.flags.iter().any(|f| f == "\\Seen")))
                    .collect();
                let changed = present != state.current.items
                    || flagged_uids(&visible) != state.current.flagged;
                if let (false, Some(token)) = (changed, token) {
                    tokens.insert(folder.to_string(), token);
                }
                changed
            })
            .cloned()
            .collect()
    }

    // ---- SendMail / SmartReply / SmartForward ----

    async fn send(
        self,
        command: &str,
        request: Option<Element>,
        raw: Option<Bytes>,
        save_query: bool,
    ) -> Response {
        let (mime, save) = match (&request, raw) {
            (Some(doc), _) => (
                doc.child("ComposeMail:Mime").and_then(|m| {
                    m.opaque
                        .clone()
                        .or_else(|| m.text.clone().map(String::into_bytes))
                }),
                doc.child("ComposeMail:SaveInSentItems").is_some(),
            ),
            (None, Some(raw)) => (Some(raw.to_vec()), save_query),
            (None, None) => (None, false),
        };
        let status_reply = |status: &str| {
            let name = match command {
                "SmartReply" => "ComposeMail:SmartReply",
                "SmartForward" => "ComposeMail:SmartForward",
                _ => "ComposeMail:SendMail",
            };
            wbxml_reply(&Element::new(name).with(Element::text("ComposeMail:Status", status)))
        };
        let Some(mime) = mime else {
            return status_reply("103"); // invalid request
        };
        let source = request
            .as_ref()
            .and_then(|doc| doc.child("ComposeMail:Source"))
            .and_then(|source| {
                let folder = source.child_text("ComposeMail:FolderId")?;
                let uid = uid_of(source.child_text("ComposeMail:ItemId")?, folder)?;
                Some((folder.to_owned(), uid))
            });
        let verb = match command {
            "SmartReply" => Some("\\Answered"),
            "SmartForward" => Some("$Forwarded"),
            _ => None,
        };
        // 16.x forwards a meeting to its Forwardees (MS-ASCMD SmartForward).
        let forwardees = request
            .as_ref()
            .filter(|_| command == "SmartForward" && self.version >= 160)
            .map(|doc| forwardees(doc, &self.address))
            .unwrap_or_default();
        let meeting = request
            .as_ref()
            .and_then(|doc| doc.child("ComposeMail:Source"))
            .filter(|_| !forwardees.is_empty())
            .and_then(|source| {
                Some((
                    source.child_text("ComposeMail:FolderId")?.to_owned(),
                    source.child_text("ComposeMail:ItemId")?.to_owned(),
                    source
                        .child_text("ComposeMail:InstanceId")
                        .map(str::to_owned),
                ))
            });
        let outcome = tokio::task::spawn_blocking(move || {
            let mut mime = mime;
            let mut invite = None;
            if let Some(((ics, path), instance)) = meeting.as_ref().and_then(|(folder, item, i)| {
                Some((self.forwarded_meeting(folder, item)?, i.as_deref()))
            }) {
                let forward =
                    forward_meeting(&ics, instance, &forwardees).ok_or(SendFailure::NotFound)?;
                // Forwardees the mail does not reach get the invitation alone.
                let (_, recipients) = strip_bcc(&crlf_lines(&mime));
                let missing: Vec<String> = forwardees
                    .iter()
                    .map(|(_, email)| email.clone())
                    .filter(|email| !recipients.contains(email))
                    .collect();
                mime = with_invitation(&mime, &forward.request);
                invite = Some((forward, missing, path, ics));
            }
            self.submit_mime(&mime, save)?;
            if let Some((forward, missing, path, ics)) = invite {
                if !missing.is_empty() {
                    let mail = crate::itip::compose(
                        &self.address,
                        &missing,
                        crate::itip::Method::Request,
                        &forward.request,
                        crate::util::unix_now(),
                    );
                    if self.submit_mime(&mail, false).is_err() {
                        eprintln!("activesync: could not send a forwarded invitation");
                    }
                }
                if organised_by(&ics, &self.address) {
                    // The organiser's own event lists the forwardees as attendees.
                    // Nobody new: no write (an occurrence would get an
                    // edited copy for nothing).
                    if let Some(path) = path.filter(|_| !forward.added.is_empty()) {
                        let written = path
                            .parent()
                            .zip(path.file_name().and_then(|n| n.to_str()))
                            .map(|(dir, name)| {
                                let _col_lock = crate::dav_server::lock_collection(dir)?;
                                if !crate::dav_server::fits(&path, forward.stored.len()) {
                                    return Err(std::io::Error::other("calendar full"));
                                }
                                crate::dav_server::write_atomic(
                                    dir,
                                    name,
                                    forward.stored.as_bytes(),
                                )
                            });
                        if !matches!(written, Some(Ok(()))) {
                            eprintln!("activesync: could not add forwardees to the event");
                        }
                    }
                } else if let Some(mail) = forward_notification(&self.address, &forward)
                    && self.submit_mime(&mail, false).is_err()
                {
                    eprintln!("activesync: could not notify the organiser of a forward");
                }
            }
            // The original shows as answered or forwarded (LastVerbExecuted).
            if let (Some((folder, uid)), Some(flag), Some(mut mailbox)) =
                (source, verb, self.mailbox())
            {
                let uid = self.current_uid(&folder, uid);
                let _ = mailbox.store_flags(
                    &folder,
                    uid,
                    &FlagUpdate {
                        mode: StoreMode::Add,
                        flags: vec![flag.into()],
                    },
                );
            }
            Ok::<(), SendFailure>(())
        })
        .await;
        match outcome {
            Ok(Ok(())) => StatusCode::OK.into_response(),
            Ok(Err(SendFailure::Invalid)) => status_reply("103"),
            Ok(Err(SendFailure::Temporary)) => status_reply("111"),
            Ok(Err(SendFailure::NotFound)) => status_reply("150"),
            _ => status_reply("110"),
        }
    }
}

/// Forwardees per SmartForward (as for attendees of a phone's event).
const MAX_FORWARDEES: usize = 100;

/// `(name, address)` of a SmartForward's Forwardees: valid addresses,
/// lowercased, each once, never the user.
fn forwardees(request: &Element, me: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for forwardee in request
        .children_named("ComposeMail:Forwardees")
        .flat_map(|f| f.children_named("ComposeMail:Forwardee"))
    {
        let value = |name: &str| {
            forwardee
                .child(name)
                .and_then(Element::value)
                .unwrap_or_default()
        };
        let email = value("ComposeMail:Email").trim().to_ascii_lowercase();
        if !valid_address(&email)
            || email.eq_ignore_ascii_case(me)
            || out.iter().any(|(_, e)| *e == email)
        {
            continue;
        }
        out.push((value("ComposeMail:Name"), email));
        if out.len() == MAX_FORWARDEES {
            break;
        }
    }
    out
}

/// Whether `address` organises the (master) event of `ics`.
fn organised_by(ics: &str, address: &str) -> bool {
    props(ics, "VEVENT")
        .iter()
        .find(|(name, _, _)| name == "ORGANIZER")
        .is_some_and(|(_, _, value)| mailto(value).eq_ignore_ascii_case(address))
}

/// The organiser's notice of a meeting `user` forwarded (the Meeting
/// Forward Notification of MS-OXOCAL 3.1.4.10.1): a plain mail naming the
/// new attendees. That object exists only in MAPI and Outlook skips it for
/// organisers outside Exchange; there is no iTIP form (a REQUEST to the
/// organiser would read as an invitation), so everyone gets this mail,
/// whose Subject prefix is Exchange's. `None` without new attendees or a
/// valid organiser other than the user.
fn forward_notification(user: &str, forward: &Forward) -> Option<Vec<u8>> {
    let organiser = props(&forward.base, "VEVENT")
        .into_iter()
        .find(|(name, _, _)| name == "ORGANIZER")
        .map(|(_, _, value)| mailto(&value).to_ascii_lowercase())
        .filter(|o| valid_address(o) && !o.eq_ignore_ascii_case(user))?;
    if forward.added.is_empty() {
        return None;
    }
    let summary = crate::pim::unescape(&crate::itip::shown(&forward.base, "SUMMARY"));
    let occurrence = if forward.base.contains("RECURRENCE-ID") {
        ", one occurrence"
    } else {
        ""
    };
    let mut text = format!(
        "{user} forwarded your meeting \"{summary}\" ({}{occurrence}) to:\n\n",
        crate::itip::when(&forward.base)
    );
    for (name, email) in &forward.added {
        let name: String = name.chars().filter(|c| !c.is_control()).collect();
        match name.trim() {
            "" => text.push_str(&format!("  {email}\n")),
            name => text.push_str(&format!("  {name} <{email}>\n")),
        }
    }
    text.push_str("\nThey received your invitation and can answer it.\n");
    let message = crate::webmail::compose_draft(
        user,
        crate::webmail::PhoneDraft {
            to: vec![organiser],
            subject: format!("Meeting Forward Notification: {summary}"),
            text,
            ..Default::default()
        },
    )
    .ok()?;
    // Automatic (RFC 3834): no vacation reply comes back for it.
    Some([b"Auto-Submitted: auto-generated\r\n".as_slice(), &message].concat())
}

/// A meeting forwarded to Forwardees (SmartForward).
struct Forward {
    /// The calendar forwarded: the whole event, or one occurrence of it.
    base: String,
    /// `base` as an iTIP REQUEST with the new attendees.
    request: String,
    /// The stored file with the new attendees (on that occurrence only).
    stored: String,
    /// The forwardees not invited (or organising) already.
    added: Vec<(String, String)>,
}

/// `ics` forwarded to `forwardees`; with a 16.x Source InstanceId only that
/// occurrence of a series: a RECURRENCE-ID event (its edited copy, or the
/// master's properties at that time without the rule) with the calendar's
/// time zones, and in the stored file the forwardees are added to that
/// occurrence alone (as an edited copy, like Exchange). A forwarded
/// invitation for one occurrence (no series master) is forwarded as it is.
/// `None` when the occurrence does not exist (cancelled, no time, or no
/// occurrence of the rule).
fn forward_meeting(
    ics: &str,
    instance: Option<&str>,
    forwardees: &[(String, String)],
) -> Option<Forward> {
    let occurrence = match instance.zip(Series::parse(ics)) {
        None => None,
        Some((instance, series)) => {
            let when = series.instance(instance)?;
            if series.cancelled(&when) || !series.occurs(&when) {
                return None;
            }
            let edited = edit_occurrence(ics, instance, &Element::new("AirSync:ApplicationData"))?;
            let with = Series::parse(&edited)?;
            let range = with.edited(&when)?;
            Some((with, range))
        }
    };
    let base = match &occurrence {
        None => ics.to_owned(),
        Some((with, range)) => {
            let events = vevent_ranges(&with.lines);
            let mut out = String::new();
            for (i, line) in with.lines.iter().enumerate() {
                if line.eq_ignore_ascii_case("END:VCALENDAR") {
                    for line in &with.lines[range.0..=range.1] {
                        out.push_str(line);
                        out.push_str("\r\n");
                    }
                }
                if !events
                    .iter()
                    .any(|(start, end)| (*start..=*end).contains(&i))
                {
                    out.push_str(line);
                    out.push_str("\r\n");
                }
            }
            out
        }
    };
    let invited: HashSet<String> = logical_lines(&base)
        .iter()
        .filter(|l| matches!(prop_name(l).as_str(), "ATTENDEE" | "ORGANIZER"))
        .filter_map(|l| l.rsplit(':').next())
        .map(|address| address.trim().to_ascii_lowercase())
        .collect();
    let added: Vec<(String, String)> = forwardees
        .iter()
        .filter(|(_, email)| !invited.contains(email))
        .cloned()
        .collect();
    let stored = match &occurrence {
        None => with_attendees(ics, &added, false),
        Some((with, range)) => {
            let lines = logical_lines(&with_attendees(&base, &added, false));
            let event = *vevent_ranges(&lines).first()?;
            with.rebuild(Some(*range), &[], &lines[event.0..=event.1])
        }
    };
    Some(Forward {
        request: with_attendees(&base, &added, true),
        base,
        stored,
        added,
    })
}

/// `ics` with `added` as attendees of each event awaiting an answer; as a
/// REQUEST when `request`.
fn with_attendees(ics: &str, added: &[(String, String)], request: bool) -> String {
    let lines = logical_lines(ics);
    let added: Vec<String> = added
        .iter()
        .map(|(name, email)| {
            let cn: String = name
                .replace(['"', ';', ':', ','], " ")
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            let cn = match cn.trim() {
                "" => String::new(),
                cn => format!(";CN=\"{cn}\""),
            };
            format!(
                "ATTENDEE{cn};ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:{email}"
            )
        })
        .collect();
    let mut out = String::new();
    for line in &lines {
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("METHOD:") {
            continue;
        }
        if upper == "END:VEVENT" {
            for attendee in &added {
                out.push_str(attendee);
                out.push_str("\r\n");
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
        if request && upper == "BEGIN:VCALENDAR" {
            out.push_str("METHOD:REQUEST\r\n");
        }
    }
    out
}

/// A forwarded meeting mail: the phone's `mime` with the invitation `ics`
/// as a `text/calendar; method=REQUEST` part beside its own content.
fn with_invitation(mime: &[u8], ics: &str) -> Vec<u8> {
    let full = crlf_lines(mime);
    let (head, body) = crate::mime::split(&full);
    let text = String::from_utf8_lossy(head);
    let (mut outer, mut inner) = (String::new(), String::new());
    // Content-* fields describe the inner part; MIME-Version is written anew.
    let mut target = 0;
    for line in text.split_inclusive('\n') {
        if !line.starts_with([' ', '\t']) {
            let name = line
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            target = match name.as_str() {
                "mime-version" => 2,
                n if n.starts_with("content-") => 1,
                _ => 0,
            };
        }
        match target {
            0 => outer.push_str(line),
            1 => inner.push_str(line),
            _ => {}
        }
    }
    for part in [&mut outer, &mut inner] {
        if !part.is_empty() && !part.ends_with('\n') {
            part.push_str("\r\n");
        }
    }
    if inner.is_empty() {
        inner.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    }
    let boundary = format!("fwd-{}", crate::pim::new_uid());
    let mut out = format!(
        "{outer}MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n{inner}\r\n"
    )
    .into_bytes();
    out.extend_from_slice(body);
    out.extend_from_slice(
        format!(
            "\r\n--{boundary}\r\nContent-Type: text/calendar; charset=utf-8; method=REQUEST\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{}--{boundary}--\r\n",
            crate::webmail::base64_lines(ics.as_bytes())
        )
        .as_bytes(),
    );
    out
}

/// Note a draft sent with Email2:Send and save it at once: the Sync may
/// still fail later, and its retry must not send the draft again.
fn remember_sent(state: &mut CollectionState, key: String, uid: u32, path: &Path) {
    state.sent.push((key, uid));
    let excess = state.sent.len().saturating_sub(64);
    state.sent.drain(..excess);
    if write_json(path, &*state).is_err() {
        eprintln!("activesync: could not record a sent draft");
    }
}

/// `ApplicationData` with the FileReference of each attachment a Sync added.
fn attachment_references(references: &[(String, String)]) -> Element {
    let mut attachments = Element::new("AirSyncBase:Attachments");
    for (client, reference) in references {
        attachments.push(
            Element::new("AirSyncBase:Attachment")
                .with(Element::text("AirSyncBase:ClientId", client.as_str()))
                .with(Element::text(
                    "AirSyncBase:FileReference",
                    reference.as_str(),
                )),
        );
    }
    Element::new("AirSync:ApplicationData").with(attachments)
}

/// Why a phone's message was not sent.
#[derive(Debug)]
enum SendFailure {
    /// No recipients.
    Invalid,
    /// Submission is not configured.
    Unavailable,
    /// Refused for now (4xx, e.g. a sending limit).
    Temporary,
    /// Refused (5xx: sender, policy, content).
    Refused,
    /// The forwarded occurrence (Source InstanceId) does not exist.
    NotFound,
}

fn folder_status(status: u8) -> Response {
    wbxml_reply(
        &Element::new("FolderHierarchy:FolderSync")
            .with(Element::text("FolderHierarchy:Status", status.to_string())),
    )
}

fn sync_status(status: u8) -> Response {
    wbxml_reply(
        &Element::new("AirSync:Sync").with(Element::text("AirSync:Status", status.to_string())),
    )
}

/// Folder type codes (MS-ASCMD 2.2.3.186.3) among the account's `folders`:
/// a default type goes only to the one folder per role the server uses.
fn folder_type(name: &str, folders: &[String]) -> u8 {
    match name {
        CONTACTS_ID => return 9,
        CALENDAR_ID => return 8,
        _ => {}
    }
    let Some(wanted) = role(name) else {
        return 12;
    };
    if role_folder(folders, wanted) != Some(name) {
        return 12;
    }
    match wanted {
        Role::Inbox => 2,
        Role::Drafts => 3,
        Role::Trash => 4,
        Role::Sent => 5,
        Role::Junk | Role::Archive => 12,
    }
}

/// The one folder per role the server uses: the canonical name ("Trash",
/// "Sent", ...) when it exists, else the first folder with that role.
fn role_folder(folders: &[String], wanted: Role) -> Option<&str> {
    let canonical = match wanted {
        Role::Inbox => "INBOX",
        Role::Sent => "Sent",
        Role::Drafts => "Drafts",
        Role::Trash => "Trash",
        Role::Junk => "Junk",
        Role::Archive => "Archive",
    };
    folders
        .iter()
        .find(|name| *name == canonical)
        .or_else(|| folders.iter().find(|name| role(name) == Some(wanted)))
        .map(String::as_str)
}

fn flagged_uids(messages: &[&Message]) -> BTreeSet<u32> {
    messages
        .iter()
        .filter(|m| m.flags.iter().any(|f| f == "\\Flagged"))
        .map(|m| m.uid)
        .collect()
}

/// Where a phone's delete moves mail: the Trash-role folder, else "Trash".
fn trash_folder(mailbox: &UserMailbox) -> String {
    let names: Vec<String> = mailbox
        .entries()
        .map(|entries| entries.into_iter().map(|e| e.name).collect())
        .unwrap_or_default();
    role_folder(&names, Role::Trash)
        .unwrap_or("Trash")
        .to_owned()
}

fn server_id(folder: &str, uid: u32) -> String {
    format!("{folder}:{uid}")
}

fn uid_of(id: &str, folder: &str) -> Option<u32> {
    id.strip_prefix(folder)?.strip_prefix(':')?.parse().ok()
}

fn split_id(id: &str) -> Option<(&str, u32)> {
    let (folder, uid) = id.rsplit_once(':')?;
    Some((folder, uid.parse().ok()?))
}

fn load_message(mailbox: &UserMailbox, folder: &str, uid: u32) -> Option<Message> {
    let mut message = mailbox.message_by_uid(folder, uid).ok()??;
    mailbox.load_body(folder, &mut message).ok()?;
    Some(message)
}

fn apply_options(state: &mut CollectionState, options: Option<&Element>) {
    let Some(options) = options else {
        if state.body_type == 0 {
            state.body_type = 1;
        }
        return;
    };
    if let Some(filter) = options.child_text("AirSync:FilterType") {
        state.filter_days = match filter {
            "1" => Some(1),
            "2" => Some(3),
            "3" => Some(7),
            "4" => Some(14),
            "5" => Some(31),
            "6" => Some(92),
            "7" => Some(183),
            _ => None,
        };
    }
    // Prefer MIME, then HTML, then plain text among the requested types.
    let preferences: Vec<(u8, Option<usize>)> = options
        .children_named("AirSyncBase:BodyPreference")
        .filter_map(|p| {
            let kind = p.child_text("AirSyncBase:Type")?.parse::<u8>().ok()?;
            let truncation = p
                .child_text("AirSyncBase:TruncationSize")
                .and_then(|t| t.parse().ok());
            Some((kind, truncation))
        })
        .collect();
    let mime_support = options.child_text("AirSync:MIMESupport").unwrap_or("0");
    for wanted in [4u8, 2, 1] {
        if let Some(&(kind, truncation)) = preferences.iter().find(|(k, _)| *k == wanted) {
            if kind == 4 && mime_support == "0" && preferences.len() > 1 {
                continue;
            }
            state.body_type = kind;
            state.truncation = truncation;
            return;
        }
    }
    if state.body_type == 0 {
        state.body_type = 1;
    }
}

/// Email `ApplicationData` for one message (headers, flags and body).
/// `version` is the request's protocol version (x10): 16.x gets the
/// Email2 draft and reply-state elements.
fn application_data(
    message: &Message,
    state: &CollectionState,
    folder: &str,
    version: u16,
) -> Element {
    let (head, _) = crate::mime::split(&message.raw);
    let fields = crate::mime::header_fields(head);
    let field = |name: &str| {
        crate::mime::header(&fields, name)
            .map(crate::mime::decode_words)
            .unwrap_or_default()
    };
    let read = message.flags.iter().any(|f| f == "\\Seen");
    let flagged = message.flags.iter().any(|f| f == "\\Flagged");
    let parts = crate::mime::parts(&message.raw);
    let text = |media: &str| {
        parts
            .iter()
            .find(|p| !p.attachment && p.media_type == media)
            .map(crate::mime::Part::text)
    };
    let html = text("text/html");
    let native = if html.is_some() { "2" } else { "1" };
    let (kind, content) = match state.body_type {
        4 => (4, String::from_utf8_lossy(&message.raw).into_owned()),
        2 => (
            2,
            html.clone().unwrap_or_else(|| {
                format!(
                    "<pre>{}</pre>",
                    escape_html(&text("text/plain").unwrap_or_default())
                )
            }),
        ),
        _ => (
            1,
            text("text/plain")
                .or_else(|| html.as_deref().map(crate::sieve_exec::html_lines))
                .unwrap_or_default(),
        ),
    };
    let full = content.len();
    let (content, truncated) = match state.truncation {
        Some(limit) if limit < full => {
            let mut end = limit;
            while !content.is_char_boundary(end) {
                end -= 1;
            }
            (content[..end].to_owned(), true)
        }
        _ => (content, false),
    };
    let mut body = Element::new("AirSyncBase:Body")
        .with(Element::text("AirSyncBase:Type", kind.to_string()))
        .with(Element::text(
            "AirSyncBase:EstimatedDataSize",
            full.to_string(),
        ));
    if truncated {
        body.push(Element::text("AirSyncBase:Truncated", "1"));
    }
    body.push(Element::text("AirSyncBase:Data", content));
    let to = field("to");
    let mut data = Element::new("AirSync:ApplicationData")
        .with(Element::text("Email:To", to.clone()))
        .with(Element::text("Email:Cc", field("cc")))
        .with(Element::text("Email:From", field("from")))
        .with(Element::text("Email:Subject", field("subject")))
        .with(Element::text("Email:ReplyTo", field("reply-to")))
        .with(Element::text(
            "Email:DateReceived",
            iso_time(internal_date_secs(&message.internal_date)),
        ))
        .with(Element::text("Email:DisplayTo", to))
        .with(Element::text("Email:ThreadTopic", field("subject")))
        .with(Element::text("Email:Importance", "1"))
        .with(Element::text("Email:Read", if read { "1" } else { "0" }))
        .with(body);
    // Attachments are listed for HTML/plain bodies; MIME carries them inline.
    if kind != 4 {
        let mut attachments = Element::new("AirSyncBase:Attachments");
        for (index, part) in parts.iter().enumerate() {
            if !(part.attachment || (part.filename.is_some() && part.content_id.is_none())) {
                continue;
            }
            attachments.push(
                Element::new("AirSyncBase:Attachment")
                    .with(Element::text(
                        "AirSyncBase:DisplayName",
                        part.filename
                            .clone()
                            .unwrap_or_else(|| format!("part-{index}")),
                    ))
                    .with(Element::text(
                        "AirSyncBase:FileReference",
                        format!("{folder}:{}:{index}", state.shown(message.uid)),
                    ))
                    .with(Element::text("AirSyncBase:Method", "1"))
                    .with(Element::text(
                        "AirSyncBase:EstimatedDataSize",
                        part.body.len().to_string(),
                    )),
            );
        }
        if !attachments.children.is_empty() {
            data.push(attachments);
        }
    }
    match meeting_request(&parts, version) {
        Some(request) => {
            data.push(request);
            data.push(Element::text(
                "Email:MessageClass",
                "IPM.Schedule.Meeting.Request",
            ));
        }
        None => data.push(Element::text("Email:MessageClass", "IPM.Note")),
    }
    data.push(Element::text("Email:InternetCPID", "65001"));
    data.push(if flagged {
        Element::new("Email:Flag").with(Element::text("Email:FlagStatus", "2"))
    } else {
        Element::new("Email:Flag")
    });
    data.push(Element::text(
        "Email:ContentClass",
        "urn:content-classes:message",
    ));
    data.push(Element::text("AirSyncBase:NativeBodyType", native));
    if version >= 160 {
        let verb = if message.flags.iter().any(|f| f == "$Forwarded") {
            Some("3")
        } else if message.flags.iter().any(|f| f == "\\Answered") {
            Some("1")
        } else {
            None
        };
        if let Some(verb) = verb {
            data.push(Element::text("Email2:LastVerbExecuted", verb));
        }
        let draft = role(folder) == Some(Role::Drafts);
        data.push(Element::text(
            "Email2:IsDraft",
            if draft { "1" } else { "0" },
        ));
        let bcc = field("bcc");
        if draft && !bcc.is_empty() {
            data.push(Element::text("Email2:Bcc", bcc));
        }
    }
    data
}

/// An event's place: `AirSyncBase:Location` from 16.0 on, else `legacy`
/// (`Calendar:Location` / `Email:Location`).
fn location(value: &str, version: u16, legacy: &'static str) -> Element {
    if version >= 160 {
        Element::new("AirSyncBase:Location").with(Element::text("AirSyncBase:DisplayName", value))
    } else {
        Element::text(legacy, value)
    }
}

/// The place an event from a phone names (either form).
fn location_text(data: &Element) -> Option<String> {
    match data.child("AirSyncBase:Location") {
        Some(place) => Some(
            place
                .child("AirSyncBase:DisplayName")
                .and_then(Element::value)
                .unwrap_or_default(),
        ),
        None => data.child("Calendar:Location").and_then(Element::value),
    }
}

pub(crate) fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// IMAP INTERNALDATE (`07-Feb-2024 12:00:00 +0000`) as Unix seconds.
fn internal_date_secs(value: &str) -> u64 {
    let parse = || -> Option<u64> {
        let mut parts = value.split_whitespace();
        let date = parts.next()?;
        let time = parts.next()?;
        let zone = parts.next().unwrap_or("+0000");
        let mut d = date.split('-');
        let day: i64 = d.next()?.trim().parse().ok()?;
        let month_name = d.next()?;
        let month = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ]
        .iter()
        .position(|m| m.eq_ignore_ascii_case(month_name))? as i64
            + 1;
        let year: i64 = d.next()?.parse().ok()?;
        let mut t = time.split(':');
        let (h, m, s): (i64, i64, i64) = (
            t.next()?.parse().ok()?,
            t.next()?.parse().ok()?,
            t.next()?.parse().ok()?,
        );
        let sign = if zone.starts_with('-') { -1 } else { 1 };
        let digits = zone.trim_start_matches(['+', '-']);
        let offset = digits.get(..2)?.parse::<i64>().ok()? * 3600
            + digits.get(2..4)?.parse::<i64>().ok()? * 60;
        let days = crate::util::days_from_civil(year, month, day);
        let secs = days * 86_400 + h * 3600 + m * 60 + s - sign * offset;
        u64::try_from(secs).ok()
    };
    parse().unwrap_or(0)
}

fn iso_time(secs: u64) -> String {
    let (y, m, d) = crate::util::civil_from_days((secs / 86_400) as i64);
    let s = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// Phones often send LF-only MIME: lone LF becomes CRLF and lone CR is
/// dropped, so submission (which refuses bare CR/LF) accepts it.
pub(crate) fn crlf_lines(mime: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(mime.len() + mime.len() / 32);
    for (i, &byte) in mime.iter().enumerate() {
        match byte {
            b'\r' if mime.get(i + 1) != Some(&b'\n') => {}
            b'\n' if i == 0 || mime[i - 1] != b'\r' => out.extend_from_slice(b"\r\n"),
            _ => out.push(byte),
        }
    }
    out
}

/// A signed or encrypted message: a draft rebuilt from it would break that.
fn sealed(mime: &[u8]) -> bool {
    let fields = crate::mime::header_fields(crate::mime::split(mime).0);
    crate::mime::header(&fields, "content-type").is_some_and(|value| {
        let value = value.trim().to_ascii_lowercase();
        [
            "multipart/signed",
            "multipart/encrypted",
            "application/pkcs7-mime",
            "application/x-pkcs7-mime",
        ]
        .iter()
        .any(|sealed| value.starts_with(sealed))
    })
}

/// A signed draft without its signature, for a field edit (phones sign when
/// they send): the outer headers, but Content-* and MIME-Version, over the
/// signed entity (`multipart/signed`'s first part, or what an S/MIME
/// `signed-data` body carries). `None` for an encrypted draft (the server
/// cannot read it) or a signature that cannot be taken off.
fn unsigned(raw: &[u8]) -> Option<Vec<u8>> {
    let (head, body) = crate::mime::split(raw);
    let fields = crate::mime::header_fields(head);
    let content_type = crate::mime::header(&fields, "content-type")?;
    let media = content_type.split(';').next()?.trim().to_ascii_lowercase();
    let entity = match media.as_str() {
        "multipart/signed" => {
            let boundary = crate::mime::parameter(content_type, "boundary")?;
            crate::mime::split_multipart(body, &boundary)
                .first()?
                .to_vec()
        }
        // Opaque signed-data; enveloped-data (encrypted) does not parse.
        "application/pkcs7-mime" | "application/x-pkcs7-mime" => {
            let encoding = crate::mime::header(&fields, "content-transfer-encoding").unwrap_or("");
            let der = crate::mime::decode(body, encoding);
            crlf_lines(&rmail_tls::cms_signed_content(&der)?)
        }
        _ => return None,
    };
    let text = String::from_utf8_lossy(head);
    let mut out = String::with_capacity(head.len() + 2);
    let mut skipping = false;
    for line in text.split_inclusive('\n') {
        if !line.starts_with([' ', '\t']) {
            skipping = line.split_once(':').is_none_or(|(name, _)| {
                let name = name.trim().to_ascii_lowercase();
                name.starts_with("content-") || name == "mime-version"
            });
        }
        if !skipping {
            out.push_str(line);
        }
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push_str("\r\n");
    }
    out.push_str("MIME-Version: 1.0\r\n");
    // The entity's own header block (or, without one, its blank line) follows on.
    let mut out = out.into_bytes();
    out.extend_from_slice(&entity);
    Some(out)
}

/// `raw` with a fresh Date and Message-ID: a draft goes out later than it
/// was saved, and each send is a new message.
/// It goes out as the user: a From that is neither the user's address nor
/// one of its send-as identities (`identities`, as webmail and submission
/// allow them; a MIME draft is filed as the phone wrote it) becomes the
/// user's, and a Sender naming anyone else is dropped. Outer headers are
/// outside an S/MIME signature, so a signed draft stays valid. Returns the
/// message and the address it is sent from.
fn restamp(raw: &[u8], address: &str, identities: &[String]) -> Option<(Vec<u8>, String)> {
    let (head, body) = crate::mime::split(raw);
    let from = Some(raw)
        .filter(|raw| crate::dkim::from_count(raw) == 1)
        .and_then(crate::dkim::from_address)
        .filter(|from| {
            from.eq_ignore_ascii_case(address)
                || identities.iter().any(|i| i.eq_ignore_ascii_case(from))
        });
    let own_from = from.is_some();
    let sender = from.unwrap_or_else(|| address.to_ascii_lowercase());
    let fields = crate::mime::header_fields(head);
    let own_sender = fields
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("sender"))
        .all(|(_, value)| {
            let named = addresses(value);
            named == [address.to_ascii_lowercase()] || named == [sender.clone()]
        });
    let text = String::from_utf8_lossy(head);
    let mut kept = String::with_capacity(text.len());
    if !own_from {
        kept.push_str(&format!("From: {address}\r\n"));
    }
    let mut skipping = false;
    for line in text.split_inclusive('\n') {
        if !line.starts_with([' ', '\t']) {
            skipping = line.split_once(':').is_some_and(|(name, _)| {
                let name = name.trim().to_ascii_lowercase();
                matches!(name.as_str(), "date" | "message-id")
                    || (name == "from" && !own_from)
                    || (name == "sender" && !own_sender)
            });
        }
        if !skipping {
            kept.push_str(line);
        }
    }
    if !kept.is_empty() && !kept.ends_with('\n') {
        kept.push_str("\r\n");
    }
    let domain = address.rsplit_once('@').map_or("localhost", |(_, d)| d);
    let mut out = format!(
        "Date: {}\r\nMessage-ID: <{}@{domain}>\r\n{kept}\r\n",
        crate::queue_dsn::rfc5322_date(crate::util::unix_now()),
        crate::util::random_hex(16)?
    )
    .into_bytes();
    out.extend_from_slice(body);
    Some((out, sender))
}

/// Recipients from To/Cc/Bcc, and the message without its Bcc header.
pub(crate) fn strip_bcc(mime: &[u8]) -> (Vec<u8>, Vec<String>) {
    let (head, body) = crate::mime::split(mime);
    let fields = crate::mime::header_fields(head);
    let mut recipients = Vec::new();
    for (name, value) in &fields {
        if ["to", "cc", "bcc"].contains(&name.to_ascii_lowercase().as_str()) {
            recipients.extend(addresses(value));
        }
    }
    recipients.sort();
    recipients.dedup();
    let text = String::from_utf8_lossy(head);
    let mut kept = String::with_capacity(text.len());
    let mut skipping = false;
    for line in text.split_inclusive('\n') {
        let continuation = line.starts_with([' ', '\t']);
        if !continuation {
            // Same name rule as `header_fields` (which collected the Bcc
            // recipients above): `Bcc :` is a Bcc field too, and so is
            // `Resent-Bcc`. Never slice by bytes: the line may be non-ASCII.
            skipping = line.split_once(':').is_some_and(|(name, _)| {
                let name = name.trim();
                name.eq_ignore_ascii_case("bcc") || name.eq_ignore_ascii_case("resent-bcc")
            });
        }
        if !skipping {
            kept.push_str(line);
        }
    }
    let mut message = kept.into_bytes();
    if !message.ends_with(b"\n") {
        message.extend_from_slice(b"\r\n");
    }
    message.extend_from_slice(b"\r\n");
    message.extend_from_slice(body);
    (message, recipients)
}

/// Lower-case addr-specs of the mailboxes in a header value.
pub(crate) fn addresses(value: &str) -> Vec<String> {
    crate::imap_mime::split_addresses(value)
        .iter()
        // "team: a@b, c@d;" -> the members (the `;` is already a separator).
        .map(|item| match group_colon(item) {
            Some(colon) => &item[colon + 1..],
            None => item.as_str(),
        })
        .filter_map(crate::dkim::addr_spec)
        .map(|address| address.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|address| {
            address.contains('@') && !address.contains([' ', '"', ',']) && address.len() <= 320
        })
        .collect()
}

/// The `:` ending a group's display name (`"Support: EU": a@b`): the first
/// one outside quotes, before any `<` or `@`.
fn group_colon(item: &str) -> Option<usize> {
    let (mut quoted, mut escaped) = (false, false);
    for (index, c) in item.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ':' if !quoted => return Some(index),
            '<' | '@' if !quoted => return None,
            _ => {}
        }
    }
    None
}

/// GAL results per Search (MS-ASCMD caps a Range at 100) and rows scanned.
const MAX_GAL: usize = 100;
const GAL_SCAN: usize = 1000;

impl Session {
    fn settings(&self, request: Option<&Element>) -> Response {
        let mut root =
            Element::new("Settings:Settings").with(Element::text("Settings:Status", "1"));
        if let Some(request) = request {
            if let Some(oof) = request.child("Settings:Oof") {
                root.push(self.oof(oof));
            }
            if request.child("Settings:DeviceInformation").is_some() {
                root.push(
                    Element::new("Settings:DeviceInformation")
                        .with(Element::text("Settings:Status", "1")),
                );
            }
            if request.child("Settings:UserInformation").is_some() {
                root.push(
                    Element::new("Settings:UserInformation")
                        .with(Element::text("Settings:Status", "1"))
                        .with(
                            Element::new("Settings:Get").with(
                                Element::new("Settings:EmailAddresses").with(Element::text(
                                    "Settings:SmtpAddress",
                                    self.address.as_str(),
                                )),
                            ),
                        ),
                );
            }
        }
        wbxml_reply(&root)
    }

    /// Out of office: the webmail's vacation reply in the user's Sieve script.
    fn oof(&self, request: &Element) -> Element {
        let status =
            |code: &str| Element::new("Settings:Oof").with(Element::text("Settings:Status", code));
        let Some(sieve) = &self.state.sieve else {
            return status("4"); // server unavailable
        };
        if let Some(set) = request.child("Settings:Set") {
            // Read and written under the library's write lock, so a webmail
            // save in between is never lost.
            let saved = sieve.update(&self.address, |script| {
                // A hand-written script is never overwritten, as in webmail.
                let mut settings = crate::webmail::stored_settings(script.as_deref()).ok_or("3")?;
                let window = (
                    set.child_text("Settings:StartTime"),
                    set.child_text("Settings:EndTime"),
                );
                if matches!(window, (Some(_), None) | (None, Some(_))) {
                    return Err("2");
                }
                let state = set.child_text("Settings:OofState");
                match state {
                    Some("0") => settings.vacation.enabled = false,
                    Some("1" | "2") => {
                        settings.vacation.enabled = true;
                        let domain = self.address.rsplit_once('@').map_or("", |(_, d)| d);
                        let (message, external) = oof_messages(set, domain);
                        if let Some(message) = message {
                            settings.vacation.message = message;
                            settings.vacation.external = external;
                        }
                        // MS-ASCMD: StartTime and EndTime only count with OofState 2.
                        (settings.vacation.start, settings.vacation.end) = match (state, window) {
                            (Some("2"), (Some(start), Some(end))) => {
                                match (parse_eas_time(start), parse_eas_time(end)) {
                                    (Some(start), Some(end)) if start < end => {
                                        (Some(start), Some(end))
                                    }
                                    _ => return Err("2"),
                                }
                            }
                            (Some("2"), _) => return Err("2"),
                            _ => (None, None),
                        };
                    }
                    _ => return Err("5"),
                }
                // e.g. no message to reply with
                crate::webmail::settings_script(&settings).map_err(|_| "5")
            });
            return match saved {
                Ok(Ok(())) => status("1"),
                Ok(Err(code)) => status(code),
                Err(_) => status("4"),
            };
        }
        let Ok(script) = sieve.read(&self.address) else {
            return status("4");
        };
        let stored = crate::webmail::stored_settings(script.as_deref());
        let vacation = stored.map(|s| s.vacation).unwrap_or_default();
        let html = request
            .child("Settings:Get")
            .and_then(|g| g.child_text("Settings:BodyType"))
            .is_some_and(|t| t.eq_ignore_ascii_case("HTML"));
        let kind = if html { "HTML" } else { "Text" };
        let enabled = if vacation.enabled { "1" } else { "0" };
        let timed = vacation
            .start
            .zip(vacation.end)
            .filter(|_| vacation.enabled);
        let mut get = Element::new("Settings:Get").with(Element::text(
            "Settings:OofState",
            if timed.is_some() { "2" } else { enabled },
        ));
        if let Some((start, end)) = timed {
            get.push(Element::text("Settings:StartTime", iso_time(start)));
            get.push(Element::text("Settings:EndTime", iso_time(end)));
        }
        let shown = |text: &str| {
            if html {
                escape_html(text).replace('\n', "<br>")
            } else {
                text.to_owned()
            }
        };
        // Sieve's vacation tells senders of the own domain from the rest
        // only: both external audiences share one reply.
        let outside = vacation.external.as_ref().map(|e| e.message.as_str());
        for (audience, text) in [
            (
                "Settings:AppliesToInternal",
                Some(vacation.message.as_str()),
            ),
            ("Settings:AppliesToExternalKnown", outside),
            ("Settings:AppliesToExternalUnknown", outside),
        ] {
            let text = text.unwrap_or(&vacation.message);
            let on = if vacation.enabled && !text.trim().is_empty() {
                "1"
            } else {
                "0"
            };
            get.push(
                Element::new("Settings:OofMessage")
                    .with(Element::new(audience))
                    .with(Element::text("Settings:Enabled", on))
                    .with(Element::text("Settings:ReplyMessage", shown(text)))
                    .with(Element::text("Settings:BodyType", kind)),
            );
        }
        status("1").with(get)
    }

    /// Search: only the address book (GAL), and only the user's own domain.
    async fn search(self, request: Option<Element>) -> Response {
        let reply = |store: Element| {
            wbxml_reply(
                &Element::new("Search:Search")
                    .with(Element::text("Search:Status", "1"))
                    .with(Element::new("Search:Response").with(store)),
            )
        };
        let store_status =
            |code: &str| Element::new("Search:Store").with(Element::text("Search:Status", code));
        let Some(store) = request.as_ref().and_then(|r| r.child("Search:Store")) else {
            return wbxml_reply(
                &Element::new("Search:Search").with(Element::text("Search:Status", "2")),
            );
        };
        let query = store
            .child_text("Search:Query")
            .unwrap_or("")
            .trim()
            .to_lowercase();
        let range = gal_range(
            store
                .child("Search:Options")
                .and_then(|o| o.child_text("Search:Range")),
        );
        let gal = store
            .child_text("Search:Name")
            .is_some_and(|n| n.eq_ignore_ascii_case("GAL"));
        let (true, Some(range), false, true) = (gal, range, query.is_empty(), query.len() <= 256)
        else {
            return reply(store_status("2")); // invalid request
        };
        let domain = self
            .address
            .rsplit_once('@')
            .map(|(_, d)| d.to_ascii_lowercase())
            .unwrap_or_default();
        let Some(pool) = &self.state.pool else {
            return reply(store_status("3"));
        };
        let rows: Result<Vec<(String, Option<String>)>, _> = sqlx::query_as(
            "SELECT m.address, m.name FROM rmail.admin_mailbox_list($1) m \
             WHERE NOT m.disabled \
             AND (strpos(CASE WHEN strpos($2, '@') > 0 THEN lower(m.address) \
             ELSE split_part(lower(m.address), '@', 1) END, $2) > 0 \
             OR strpos(lower(coalesce(m.name, '')), $2) > 0) \
             AND NOT EXISTS (SELECT 1 FROM rmail.alias_expiry e \
             WHERE e.address = m.address AND e.expires_at <= now()) \
             ORDER BY m.address LIMIT $3",
        )
        .bind(&domain)
        .bind(&query)
        .bind(GAL_SCAN as i64)
        .fetch_all(pool)
        .await;
        match rows {
            Ok(rows) => reply(gal_store(&rows, &domain, range)),
            Err(_) => reply(store_status("3")),
        }
    }
}

/// The reply text of an OofMessage, `None` when it is turned off or empty.
fn oof_text(message: &Element) -> Option<String> {
    if message.child_text("Settings:Enabled") == Some("0") {
        return None;
    }
    let text = message.child("Settings:ReplyMessage")?.value()?;
    let html = message
        .child_text("Settings:BodyType")
        .is_some_and(|t| t.eq_ignore_ascii_case("HTML"));
    Some(
        if html {
            crate::sieve_exec::html_lines(&text)
        } else {
            text
        }
        .trim()
        .to_owned(),
    )
    .filter(|t| !t.is_empty())
}

/// The reply for everyone (or the own domain) and, when outside senders get
/// another one (or none), that reply. `None` when the Set has no text.
fn oof_messages(
    set: &Element,
    domain: &str,
) -> (Option<String>, Option<crate::webmail::ExternalReply>) {
    let messages: Vec<&Element> = set.children_named("Settings:OofMessage").collect();
    let audience = |name: &str| messages.iter().copied().find(|m| m.child(name).is_some());
    let internal = audience("Settings:AppliesToInternal");
    let known = audience("Settings:AppliesToExternalKnown");
    let unknown = audience("Settings:AppliesToExternalUnknown");
    let Some(internal) = internal.filter(|_| known.is_some() || unknown.is_some()) else {
        // One audience (or none named): its text goes to everyone.
        return (messages.iter().find_map(|m| oof_text(m)), None);
    };
    let inside = oof_text(internal);
    // Known and unknown outside senders cannot be told apart (no contact
    // lookup): outside senders get a reply only when every external
    // audience the phone sent is on.
    let outside = if [known, unknown]
        .iter()
        .flatten()
        .all(|m| oof_text(m).is_some())
    {
        unknown.or(known).and_then(oof_text)
    } else {
        None
    };
    match (inside, outside) {
        (None, None) => (None, None),
        (Some(inside), Some(outside)) if inside == outside => (Some(inside), None),
        (inside, outside) => (
            Some(inside.unwrap_or_default()),
            Some(crate::webmail::ExternalReply {
                domain: domain.to_owned(),
                message: outside.unwrap_or_default(),
            }),
        ),
    }
}

/// ActiveSync date-time (`2026-12-01T09:00:00.000Z`) as Unix seconds.
fn parse_eas_time(value: &str) -> Option<u64> {
    let value = value.trim().strip_suffix('Z')?;
    let (date, time) = value.split_once('T')?;
    let mut d = date.split('-').map(|p| p.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let time = time.split('.').next()?;
    let mut t = time.split(':').map(|p| p.parse::<i64>().ok());
    let (h, min, s) = (t.next()??, t.next()??, t.next()??);
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) || h > 23 || min > 59 || s > 60 {
        return None;
    }
    let secs = crate::util::days_from_civil(y, m, day) * 86_400 + h * 3600 + min * 60 + s;
    u64::try_from(secs).ok()
}

/// Search Range `first-last` (default 0-99), at most [`MAX_GAL`] long.
fn gal_range(raw: Option<&str>) -> Option<(usize, usize)> {
    let Some(raw) = raw else {
        return Some((0, MAX_GAL - 1));
    };
    let (first, last) = raw.split_once('-')?;
    let (first, last): (usize, usize) = (first.trim().parse().ok()?, last.trim().parse().ok()?);
    (first <= last && first < GAL_SCAN).then(|| (first, last.min(first + MAX_GAL - 1)))
}

/// GAL results for `range`; rows outside `domain` are dropped (never leak
/// other domains even if the query changes).
fn gal_store(
    rows: &[(String, Option<String>)],
    domain: &str,
    (first, last): (usize, usize),
) -> Element {
    let suffix = format!("@{domain}");
    let own: Vec<_> = rows
        .iter()
        .filter(|(address, _)| address.to_ascii_lowercase().ends_with(&suffix))
        .collect();
    let mut store = Element::new("Search:Store").with(Element::text("Search:Status", "1"));
    let page: Vec<_> = own.iter().skip(first).take(last + 1 - first).collect();
    for (address, name) in &page {
        let name = name
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .unwrap_or(address);
        let alias = address.split('@').next().unwrap_or(address);
        store.push(
            Element::new("Search:Result").with(
                Element::new("Search:Properties")
                    .with(Element::text("GAL:DisplayName", name))
                    .with(Element::text("GAL:Alias", alias))
                    .with(Element::text("GAL:EmailAddress", address.as_str())),
            ),
        );
    }
    if page.is_empty() {
        store.push(Element::new("Search:Result"));
    } else {
        store.push(Element::text(
            "Search:Range",
            format!("{first}-{}", first + page.len() - 1),
        ));
    }
    store.push(Element::text("Search:Total", own.len().to_string()));
    store
}

/// Provisioning without enforced policies: the device gets a policy key and
/// an empty policy document, so clients that insist on it can continue.
/// Device policy for every ActiveSync device (`<state>/policy.json`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct DevicePolicy {
    #[serde(default)]
    pub require_password: bool,
    #[serde(default)]
    pub min_password_length: u8,
}

impl DevicePolicy {
    /// Policy key: changes whenever the policy does.
    fn key(&self) -> u32 {
        1_000_000_000
            + u32::from(self.require_password) * 1000
            + u32::from(self.min_password_length)
    }
}

fn load_policy(state_root: &Path) -> DevicePolicy {
    read_json(&state_root.join("policy.json")).unwrap_or_default()
}

fn provision(request: Option<&Element>, state_root: &Path, device_dir: &Path) -> Response {
    let wipe = device_dir.join("wipe");
    // The device confirms a remote wipe: block it from now on.
    if let Some(status) = request
        .and_then(|r| r.child("Provision:RemoteWipe"))
        .and_then(|w| w.child_text("Provision:Status"))
    {
        if status == "1"
            && let Err(error) = std::fs::rename(&wipe, device_dir.join("blocked"))
        {
            eprintln!("rmail: activesync could not mark a wiped device blocked: {error}");
        }
        return wbxml_reply(
            &Element::new("Provision:Provision")
                .with(Element::text("Provision:Status", "1"))
                .with(Element::new("Provision:RemoteWipe")),
        );
    }
    if wipe.exists() {
        return wbxml_reply(
            &Element::new("Provision:Provision")
                .with(Element::text("Provision:Status", "1"))
                .with(Element::new("Provision:RemoteWipe")),
        );
    }
    let device_policy = load_policy(state_root);
    let key = device_policy.key().to_string();
    let policy_type = request
        .and_then(|r| r.child("Provision:Policies"))
        .and_then(|p| p.child("Provision:Policy"))
        .and_then(|p| p.child_text("Provision:PolicyType"))
        .unwrap_or("MS-EAS-Provisioning-WBXML")
        .to_owned();
    let acknowledged = request
        .and_then(|r| r.child("Provision:Policies"))
        .and_then(|p| p.child("Provision:Policy"))
        .and_then(|p| p.child_text("Provision:PolicyKey"))
        .map(str::to_owned);
    let ack_status = request
        .and_then(|r| r.child("Provision:Policies"))
        .and_then(|p| p.child("Provision:Policy"))
        .and_then(|p| p.child_text("Provision:Status"));
    let mut policy =
        Element::new("Provision:Policy").with(Element::text("Provision:PolicyType", policy_type));
    match acknowledged {
        // The device applied the policy it was sent.
        Some(acked) if acked == key && ack_status == Some("1") => {
            policy.push(Element::text("Provision:Status", "1"));
            policy.push(Element::text("Provision:PolicyKey", key.clone()));
            if let Err(error) =
                crate::dav_server::write_atomic(device_dir, "policy_key", key.as_bytes())
            {
                eprintln!("rmail: activesync could not store the policy key: {error}");
            }
        }
        Some(acked) if acked != key => {
            // MS-ASPROV §3.2.5.1.1: invalid/stale PolicyKey.
            policy.push(Element::text("Provision:Status", "5"));
        }
        Some(_) => {
            let status = match ack_status {
                Some("2" | "3" | "4") => ack_status.unwrap_or("2"),
                _ => "2",
            };
            policy.push(Element::text("Provision:Status", status));
        }
        None => {
            policy.push(Element::text("Provision:Status", "1"));
            policy.push(Element::text("Provision:PolicyKey", key.clone()));
            let mut doc = Element::new("Provision:EASProvisionDoc").with(Element::text(
                "Provision:DevicePasswordEnabled",
                if device_policy.require_password {
                    "1"
                } else {
                    "0"
                },
            ));
            if device_policy.require_password {
                doc.push(Element::text("Provision:AllowSimpleDevicePassword", "1"));
                doc.push(Element::text(
                    "Provision:MinDevicePasswordLength",
                    device_policy.min_password_length.clamp(1, 16).to_string(),
                ));
            }
            policy.push(Element::new("Provision:Data").with(doc));
        }
    }
    let mut root = Element::new("Provision:Provision").with(Element::text("Provision:Status", "1"));
    if request
        .and_then(|r| r.child("Settings:DeviceInformation"))
        .is_some()
    {
        root.push(
            Element::new("Settings:DeviceInformation").with(Element::text("Settings:Status", "1")),
        );
    }
    root.push(Element::new("Provision:Policies").with(policy));
    wbxml_reply(&root)
}

// ---- contacts and calendar (DAV files) ---------------------------------

/// Folder ids of the DAV-backed collections (never valid Maildir names).
const CONTACTS_ID: &str = "@contacts";
const CALENDAR_ID: &str = "@calendar";

/// Sync state of a contacts/calendar folder: file stem -> content hash.
#[derive(Clone, Default, Deserialize, Serialize)]
struct PimSnapshot {
    key: u32,
    items: BTreeMap<String, String>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct PimCollection {
    current: PimSnapshot,
    previous: Option<PimSnapshot>,
    /// ClientId -> stem of the items the last Sync added, so a retry of it
    /// (same SyncKey, lost answer) answers with them instead of new copies.
    #[serde(default)]
    added: BTreeMap<String, String>,
}

pub(crate) fn content_hash(text: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(text.as_bytes())[..12]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The version of a synced contact or event the phone holds. Events with
/// TZID times hash differently from before they were sent in their real
/// zone: phones that hold the old rendering get them again (and an edit
/// made on that rendering meets "server wins" instead of shifting times).
fn item_hash(text: &str) -> String {
    match text.contains(";TZID=") {
        true => content_hash(&format!("tz1\n{text}")),
        false => content_hash(text),
    }
}

fn safe_stem(stem: &str) -> bool {
    !stem.is_empty()
        && stem.len() <= 80
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
        && !stem.starts_with('.')
}

impl Session {
    /// `(directory, extension)` of a DAV-backed folder.
    fn pim_dir(&self, folder: &str) -> Option<(PathBuf, &'static str)> {
        let root = self.state.dav_root.as_ref()?.join(&self.address);
        match folder {
            CONTACTS_ID => Some((root.join("addressbooks").join("default"), ".vcf")),
            CALENDAR_ID => Some((root.join("calendars").join("default"), ".ics")),
            _ => None,
        }
    }

    /// Stem -> (hash, text) of the folder's items; `None` when it is no PIM
    /// folder or over the read limits (never a partial list: missing items
    /// would go to the phone as deletions).
    fn pim_items(&self, folder: &str) -> Option<BTreeMap<String, (String, String)>> {
        let (dir, extension) = self.pim_dir(folder)?;
        let _ = std::fs::create_dir_all(&dir);
        Some(
            crate::pim::files(&dir, extension)?
                .into_iter()
                .filter_map(|(file, text)| {
                    let stem = file.strip_suffix(extension)?.to_owned();
                    safe_stem(&stem).then(|| (stem, (item_hash(&text), text)))
                })
                .collect(),
        )
    }

    #[cfg(test)]
    fn sync_pim(&self, request: &Element, window: Option<usize>) -> Element {
        self.sync_pim_within(request, window, &mut FetchBudget::default())
    }

    fn sync_pim_within(
        &self,
        request: &Element,
        window: Option<usize>,
        budget: &mut FetchBudget,
    ) -> Element {
        let folder = request.child_text("AirSync:CollectionId").unwrap_or("");
        let key = request.child_text("AirSync:SyncKey").unwrap_or("0");
        let reply = |key: &str, status: &str| {
            Element::new("AirSync:Collection")
                .with(Element::text("AirSync:SyncKey", key))
                .with(Element::text("AirSync:CollectionId", folder))
                .with(Element::text("AirSync:Status", status))
        };
        let Some((dir, extension)) = self.pim_dir(folder) else {
            return reply(key, "8");
        };
        let _ = std::fs::create_dir_all(&dir);
        let path = self.collection_path(folder);
        let Ok(_held) = self.state.collection_lock(&path) else {
            return reply(key, "5");
        };
        let Ok(_col_lock) = crate::dav_server::lock_collection(&dir) else {
            return reply(key, "5");
        };
        let mut state: PimCollection = read_json(&path).unwrap_or_default();
        if key == "0" {
            state = PimCollection {
                current: PimSnapshot {
                    key: 1,
                    items: BTreeMap::new(),
                },
                ..PimCollection::default()
            };
            return match write_json(&path, &state) {
                Ok(()) => reply("1", "1"),
                Err(_) => reply(key, "5"),
            };
        }
        let base = match key.parse::<u32>() {
            Ok(k) if k == state.current.key => state.current.clone(),
            Ok(k) if state.previous.as_ref().is_some_and(|p| p.key == k) => {
                state.previous.clone().unwrap_or_default()
            }
            _ => return reply("0", "3"),
        };
        let retry = base.key != state.current.key;
        let mut added_now = BTreeMap::new();
        let mut held = base.items.clone();
        let mut responses = Element::new("AirSync:Responses");
        let calendar = folder == CALENDAR_ID;
        let stem_of = |id: &str| {
            id.strip_prefix(folder)
                .and_then(|rest| rest.strip_prefix(':'))
                .filter(|stem| safe_stem(stem))
                .map(str::to_owned)
        };
        // The DAV route's caps on the same collection; scanned once per request.
        let mut usage = crate::dav_server::Usage::of(&dir, extension);
        if !usage.readable() {
            // Refuse before applying commands the reply could not report.
            return reply(key, "5");
        }
        if let Some(commands) = request.child("AirSync:Commands") {
            let old_len = |stem: &str| {
                std::fs::metadata(dir.join(format!("{stem}{extension}")))
                    .ok()
                    .map(|m| m.len())
            };
            for command in &commands.children {
                let data = command.child("AirSync:ApplicationData");
                match command.name {
                    "AirSync:Add" => {
                        let client_id = command.child_text("AirSync:ClientId").unwrap_or("");
                        let mut added = Element::new("AirSync:Add")
                            .with(Element::text("AirSync:ClientId", client_id));
                        // A retry of the Sync that filed it gets the same item.
                        let earlier =
                            state
                                .added
                                .get(client_id)
                                .filter(|_| retry)
                                .and_then(|stem| {
                                    let file = dir.join(format!("{stem}{extension}"));
                                    Some((stem.clone(), std::fs::read_to_string(file).ok()?))
                                });
                        // What the phone got from the first reply: a server edit
                        // made since then still goes out as a Change below.
                        let acknowledged = earlier
                            .as_ref()
                            .and_then(|(stem, _)| state.current.items.get(stem).cloned());
                        let stored = earlier.or_else(|| {
                            let uid = crate::pim::new_uid();
                            data.map(|d| {
                                if calendar {
                                    ics_from(d, &uid, phone_zone(d).as_ref())
                                } else {
                                    vcard_from(d, &uid)
                                }
                            })
                            .filter(|t| usage.admit(None, t.len()))
                            .filter(|t| {
                                let name = format!("{uid}{extension}");
                                crate::dav_server::write_atomic(&dir, &name, t.as_bytes()).is_ok()
                            })
                            .map(|t| (uid, t))
                        });
                        match stored {
                            Some((uid, text)) => {
                                if !client_id.is_empty() && client_id.len() <= 64 {
                                    added_now.insert(client_id.to_owned(), uid.clone());
                                }
                                let hash = acknowledged.unwrap_or_else(|| item_hash(&text));
                                held.insert(uid.clone(), hash);
                                added.push(Element::text(
                                    "AirSync:ServerId",
                                    server_pim_id(folder, &uid),
                                ));
                                added.push(Element::text("AirSync:Status", "1"));
                                // 16.x: the server makes the UID and returns it.
                                if calendar && self.version >= 160 {
                                    let event = props(&text, "VEVENT");
                                    if let Some((_, _, event_uid)) =
                                        event.iter().find(|(name, _, _)| name == "UID")
                                    {
                                        added.push(Element::new("AirSync:ApplicationData").with(
                                            Element::text("Calendar:UID", event_uid.as_str()),
                                        ));
                                    }
                                }
                            }
                            _ => added.push(Element::text("AirSync:Status", "6")),
                        }
                        responses.push(added);
                    }
                    "AirSync:Change" => {
                        let Some((stem, data)) = command
                            .child_text("AirSync:ServerId")
                            .and_then(stem_of)
                            .zip(data)
                        else {
                            continue;
                        };
                        let file = dir.join(format!("{stem}{extension}"));
                        let stored = match std::fs::read_to_string(&file) {
                            Ok(old) => Some(Some(old)),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
                            Err(_) => None,
                        };
                        // An edit keeps the stored event's zone (UTC stays UTC).
                        let fresh = if calendar {
                            let zone = match &stored {
                                Some(Some(old)) => stored_zone(old),
                                _ => phone_zone(data),
                            };
                            ics_from(data, &stem, zone.as_ref())
                        } else {
                            vcard_from(data, &stem)
                        };
                        // Edited on the server since the phone's copy: the server
                        // wins, and its version goes back with this Sync.
                        if let Some(Some(old)) = &stored
                            && held.get(&stem) != Some(&item_hash(old))
                        {
                            responses.push(
                                Element::new("AirSync:Change")
                                    .with(Element::text(
                                        "AirSync:ServerId",
                                        server_pim_id(folder, &stem),
                                    ))
                                    .with(Element::text("AirSync:Status", "7")),
                            );
                            continue;
                        }
                        // 16.x: one occurrence (InstanceId), and absent elements
                        // leave their properties alone (MS-ASCMD Change).
                        let v16 = calendar && self.version >= 160;
                        let instance = command.child_text("AirSyncBase:InstanceId").filter(|_| v16);
                        let only = v16.then(|| sent_properties(data));
                        let text = stored.and_then(|old| match (old, instance) {
                            (Some(old), Some(instance)) => edit_occurrence(&old, instance, data),
                            (Some(old), None) => {
                                let merged = merge_pim(&old, &fresh, calendar, only.as_deref());
                                // Exceptions the phone did not resend follow a moved start.
                                let kept =
                                    only.as_ref().is_some_and(|o| !o.contains(&"RECURRENCE-ID"));
                                Some(if kept {
                                    realign_exceptions(&old, &merged)
                                } else {
                                    merged
                                })
                            }
                            (None, _) => Some(fresh),
                        });
                        if let Some(text) = text
                            && usage.admit(old_len(&stem), text.len())
                            && crate::dav_server::write_atomic(
                                &dir,
                                &format!("{stem}{extension}"),
                                text.as_bytes(),
                            )
                            .is_ok()
                        {
                            held.insert(stem, item_hash(&text));
                        } else {
                            // The phone keeps its edit; a stale hash makes the
                            // next Sync send the server version back.
                            held.insert(stem.clone(), String::new());
                            responses.push(
                                Element::new("AirSync:Change")
                                    .with(Element::text(
                                        "AirSync:ServerId",
                                        server_pim_id(folder, &stem),
                                    ))
                                    .with(Element::text("AirSync:Status", "6")),
                            );
                        }
                    }
                    "AirSync:Delete" => {
                        let Some(stem) = command.child_text("AirSync:ServerId").and_then(stem_of)
                        else {
                            continue;
                        };
                        let name = format!("{stem}{extension}");
                        // 16.x deletes one occurrence of a series by InstanceId.
                        let instance = command
                            .child_text("AirSyncBase:InstanceId")
                            .filter(|_| calendar && self.version >= 160);
                        let Some(instance) = instance else {
                            let _ = std::fs::remove_file(dir.join(&name));
                            held.remove(&stem);
                            continue;
                        };
                        let cancelled = std::fs::read_to_string(dir.join(&name))
                            .ok()
                            .and_then(|old| cancel_occurrence(&old, instance));
                        match cancelled {
                            Some(text)
                                if usage.admit(old_len(&stem), text.len())
                                    && crate::dav_server::write_atomic(
                                        &dir,
                                        &name,
                                        text.as_bytes(),
                                    )
                                    .is_ok() =>
                            {
                                held.insert(stem, item_hash(&text));
                            }
                            // The series goes back to the phone with this Sync.
                            _ => {
                                held.insert(stem, String::new());
                            }
                        }
                    }
                    "AirSync:Fetch" => {
                        let id = command.child_text("AirSync:ServerId").unwrap_or("");
                        let mut fetched = Element::new("AirSync:Fetch")
                            .with(Element::text("AirSync:ServerId", id));
                        let item = stem_of(id).and_then(|stem| {
                            std::fs::read_to_string(dir.join(format!("{stem}{extension}"))).ok()
                        });
                        match item {
                            // Over the request's budget (see the mail Fetch).
                            Some(text) if !budget.take(text.len()) => {
                                fetched.push(Element::text("AirSync:Status", "5"));
                            }
                            Some(text) => {
                                fetched.push(Element::text("AirSync:Status", "1"));
                                fetched.push(pim_data(&text, calendar, self.version));
                            }
                            None => fetched.push(Element::text("AirSync:Status", "8")),
                        }
                        responses.push(fetched);
                    }
                    _ => {}
                }
            }
        }
        let Some(present) = self.pim_items(folder) else {
            return reply(key, "5");
        };
        let window = window.unwrap_or(100).clamp(1, MAX_WINDOW);
        let mut commands = Element::new("AirSync:Commands");
        let mut more = false;
        let mut sent = 0;
        let gone: Vec<String> = held
            .keys()
            .filter(|s| !present.contains_key(*s))
            .cloned()
            .collect();
        for stem in gone {
            if sent >= window {
                more = true;
                break;
            }
            commands.push(Element::new("AirSync:Delete").with(Element::text(
                "AirSync:ServerId",
                server_pim_id(folder, &stem),
            )));
            held.remove(&stem);
            sent += 1;
        }
        for (stem, (hash, text)) in &present {
            let change = match held.get(stem) {
                Some(old) if old == hash => continue,
                Some(_) => "AirSync:Change",
                None => "AirSync:Add",
            };
            if sent >= window || !budget.take(text.len()) {
                more = true;
                break;
            }
            commands.push(
                Element::new(change)
                    .with(Element::text(
                        "AirSync:ServerId",
                        server_pim_id(folder, stem),
                    ))
                    .with(pim_data(text, calendar, self.version)),
            );
            held.insert(stem.clone(), hash.clone());
            sent += 1;
        }
        let next = base.key + 1;
        state.previous = Some(base);
        state.current = PimSnapshot {
            key: next,
            items: held,
        };
        // Replaced every time: only a retry of this very Sync may reuse them.
        state.added = added_now;
        if write_json(&path, &state).is_err() {
            return reply(key, "5");
        }
        let mut element = reply(&next.to_string(), "1");
        if !commands.children.is_empty() {
            element.push(commands);
        }
        if !responses.children.is_empty() {
            element.push(responses);
        }
        if more {
            element.push(Element::new("AirSync:MoreAvailable"));
        }
        element
    }

    /// Cheap change token of a DAV folder for Ping: the directory's mtime and
    /// entry count (DAV, webmail and Sync write by renaming into it and
    /// delete by unlinking: both move the mtime) and the phone's state file's
    /// mtime. `None` (no shortcut) while the directory changed in the last
    /// two seconds: a write in the same mtime tick would go unseen.
    fn pim_token(&self, folder: &str) -> Option<Vec<std::time::SystemTime>> {
        let (dir, _) = self.pim_dir(folder)?;
        let modified = std::fs::metadata(&dir).and_then(|m| m.modified()).ok()?;
        if !modified
            .elapsed()
            .is_ok_and(|age| age >= Duration::from_secs(2))
        {
            return None;
        }
        let entries = std::fs::read_dir(&dir).ok()?.count() as u64;
        let state = std::fs::metadata(self.collection_path(folder))
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        Some(vec![
            modified,
            state,
            std::time::UNIX_EPOCH + Duration::from_secs(entries),
        ])
    }

    /// Items not yet on the phone, changed or gone (DAV folders).
    fn pim_pending(&self, folder: &str) -> usize {
        let state: PimCollection = read_json(&self.collection_path(folder)).unwrap_or_default();
        let Some(present) = self.pim_items(folder) else {
            return 0;
        };
        present
            .iter()
            .filter(|(stem, (hash, _))| state.current.items.get(*stem) != Some(hash))
            .count()
            + state
                .current
                .items
                .keys()
                .filter(|s| !present.contains_key(*s))
                .count()
    }
}

/// The VEVENT text of an invitation (`text/calendar` with METHOD:REQUEST).
fn invitation(parts: &[crate::mime::Part]) -> Option<String> {
    parts
        .iter()
        .filter(|p| p.media_type == "text/calendar" || p.media_type == "application/ics")
        .map(crate::mime::Part::text)
        .find(|text| {
            text.to_ascii_uppercase().contains("METHOD:REQUEST") && text.contains("BEGIN:VEVENT")
        })
}

/// GlobalObjId for an iCalendar UID (MS-OXOCAL 2.2.1.27).
fn global_obj_id(uid: &str) -> String {
    let mut data = b"vCal-Uid".to_vec();
    data.extend_from_slice(&[1, 0, 0, 0]);
    data.extend_from_slice(uid.as_bytes());
    data.push(0);
    let mut id = vec![
        0x04, 0x00, 0x00, 0x00, 0x82, 0x00, 0xE0, 0x00, 0x74, 0xC5, 0xB7, 0x10, 0x1A, 0x82, 0xE0,
        0x08,
    ];
    id.extend_from_slice(&[0u8; 20]); // instance date, creation time, reserved
    id.extend_from_slice(&(data.len() as u32).to_le_bytes());
    id.extend_from_slice(&data);
    base64::engine::general_purpose::STANDARD.encode(id)
}

/// `Email:MeetingRequest` for an invitation mail, or `None`.
fn meeting_request(parts: &[crate::mime::Part], version: u16) -> Option<Element> {
    let text = invitation(parts)?;
    let props = props(&text, "VEVENT");
    let get = |n: &str| props.iter().find(|(name, _, _)| name == n);
    let all_day = get("DTSTART")
        .is_some_and(|(_, p, v)| p.to_ascii_uppercase().contains("VALUE=DATE") || v.len() == 8);
    let mut request = Element::new("Email:MeetingRequest").with(Element::text(
        "Email:AllDayEvent",
        if all_day { "1" } else { "0" },
    ));
    if let Some((_, params, start)) = get("DTSTART") {
        request.push(Element::text(
            "Email:StartTime",
            utc_time(&text, params, start),
        ));
    }
    if let Some((_, _, stamp)) = get("DTSTAMP") {
        request.push(Element::text("Email:DTStamp", eas_time(stamp)));
    }
    if let Some(end) = event_end_time(&text, &props) {
        request.push(Element::text("Email:EndTime", end));
    }
    request.push(Element::text("Email:InstanceType", "0"));
    if let Some((_, _, place)) = get("LOCATION") {
        request.push(location(place, version, "Email:Location"));
    }
    if let Some((_, params, organizer)) = get("ORGANIZER") {
        let email = mailto(organizer);
        let shown = match param(params, "CN") {
            Some(name) => format!("\"{name}\" <{email}>"),
            None => email,
        };
        request.push(Element::text("Email:Organizer", shown));
    }
    request.push(Element::text("Email:ResponseRequested", "1"));
    request.push(Element::text("Email:Sensitivity", "0"));
    request.push(Element::text("Email:BusyStatus", "2"));
    request.push(Element::text(
        "Email:TimeZone",
        timezone_blob(&text, get("DTSTART")),
    ));
    // 16.x names the event by its UID instead of GlobalObjId (MS-ASWBXML).
    if let Some((_, _, uid)) = get("UID") {
        request.push(if version >= 160 {
            Element::text("Calendar:UID", uid.as_str())
        } else {
            Element::text("Email:GlobalObjId", global_obj_id(uid))
        });
    }
    Some(request)
}

impl Session {
    /// The meeting a SmartForward's Source names: a synced calendar event
    /// (with its file) or the invitation in a mail.
    fn forwarded_meeting(&self, folder: &str, item: &str) -> Option<(String, Option<PathBuf>)> {
        if folder == CALENDAR_ID {
            let (dir, extension) = self.pim_dir(CALENDAR_ID)?;
            let stem = item
                .strip_prefix(CALENDAR_ID)?
                .strip_prefix(':')
                .filter(|stem| safe_stem(stem))?;
            let path = dir.join(format!("{stem}{extension}"));
            let text = std::fs::read_to_string(&path).ok()?;
            return Some((text, Some(path)));
        }
        let uid = self.current_uid(folder, uid_of(item, folder)?);
        let message = load_message(&self.mailbox()?, folder, uid)?;
        invitation(&crate::mime::parts(&message.raw)).map(|ics| (ics, None))
    }

    /// Accept (1), tentatively accept (2) or decline (3) an invitation: the
    /// event goes into (or out of) the default calendar. The phone sends the
    /// reply mail to the organizer itself.
    fn meeting_response(&self, request: Option<&Element>) -> Response {
        let Some(mailbox) = self.mailbox() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let identities = [self.address.clone()];
        let mut root = Element::new("MeetingResponse:MeetingResponse");
        for item in request
            .iter()
            .flat_map(|r| r.children_named("MeetingResponse:Request"))
            .take(MAX_WINDOW)
        {
            let id = item.child_text("MeetingResponse:RequestId").unwrap_or("");
            let folder = item
                .child_text("MeetingResponse:CollectionId")
                .unwrap_or("");
            let answer = item
                .child_text("MeetingResponse:UserResponse")
                .unwrap_or("");
            let mut result = Element::new("MeetingResponse:Result")
                .with(Element::text("MeetingResponse:RequestId", id));
            let event = uid_of(id, folder)
                .and_then(|uid| load_message(&mailbox, folder, uid))
                .and_then(|message| invitation(&crate::mime::parts(&message.raw)));
            let partstat = match answer {
                "1" => Some("ACCEPTED"),
                "2" => Some("TENTATIVE"),
                "3" => Some("DECLINED"),
                _ => None,
            };
            // The webmail's checks: not organised by us, no other organiser's
            // event under that UID, not older than the copy. The phone mails
            // the reply itself, so an alias/list invitation is still filed.
            let filed = event
                .zip(self.state.dav_root.as_ref())
                .zip(partstat)
                .and_then(|((ics, dav_root), partstat)| {
                    let me = crate::itip::invited_as(&ics, &identities)
                        .unwrap_or_else(|| self.address.clone());
                    let path = crate::itip::invite_path(dav_root, &self.address, &ics, &identities)
                        .ok()?;
                    Some((crate::itip::file_invite(&path, &ics, &me, partstat), path))
                });
            match filed {
                Some((Ok(()), path)) => {
                    result.push(Element::text("MeetingResponse:Status", "1"));
                    // Only the default calendar is synced to the phone.
                    let synced = path.parent() == self.pim_dir(CALENDAR_ID).map(|d| d.0).as_deref();
                    if let (false, true, Some(stem)) = (
                        answer == "3",
                        synced,
                        path.file_stem()
                            .and_then(|s| s.to_str())
                            .filter(|s| safe_stem(s)),
                    ) {
                        result.push(Element::text(
                            "MeetingResponse:CalendarId",
                            server_pim_id(CALENDAR_ID, stem),
                        ));
                    }
                }
                Some((Err(_), _)) => result.push(Element::text("MeetingResponse:Status", "4")),
                _ => result.push(Element::text("MeetingResponse:Status", "2")),
            }
            root.push(result);
        }
        wbxml_reply(&root)
    }
}

fn server_pim_id(folder: &str, stem: &str) -> String {
    format!("{folder}:{stem}")
}

/// Properties of a vCard or the first VEVENT (skipping nested sub-components
/// such as `VALARM`), by name (value unescaped).
fn props(text: &str, component: &str) -> Vec<(String, String, String)> {
    let lines = crate::pim::lines(text);
    let mut depth = 0usize;
    let mut started = false;
    let mut out = Vec::new();
    for (name, params, value) in lines {
        if name == "BEGIN" {
            depth += 1;
            if !started && value.eq_ignore_ascii_case(component) {
                started = true;
            }
            continue;
        }
        if name == "END" {
            if started && value.eq_ignore_ascii_case(component) {
                break;
            }
            depth = depth.saturating_sub(1);
            continue;
        }
        let wanted_depth = if component == "VCARD" { 1 } else { 2 };
        if (component == "VCARD" && depth == wanted_depth) || (started && depth == wanted_depth) {
            let bare = name
                .rsplit_once('.')
                .map_or(name.as_str(), |(_, n)| n)
                .to_owned();
            out.push((bare, params, value));
        }
    }
    out
}

/// Event `EndTime` in compact UTC: uses `DTEND`, or computes from `DURATION`
/// / all-day default via `freebusy::event_length`, falling back to `DTSTART`.
fn event_end_time(text: &str, props: &[(String, String, String)]) -> Option<String> {
    let get = |n: &str| props.iter().find(|(name, _, _)| name == n);
    let start_params = get("DTSTART").map(|(_, p, _)| p.as_str()).unwrap_or("");
    if let Some((_, params, end)) = get("DTEND") {
        let effective_params =
            if crate::freebusy::tzid_param(params).is_none() && !end.trim().ends_with(['Z', 'z']) {
                start_params
            } else {
                params
            };
        return Some(utc_time(text, effective_params, end));
    }
    let (_, _, start_val) = get("DTSTART")?;
    let event = crate::pim::Vevent::from_props(props.to_vec());
    if let Some((start, utc)) = crate::pim::parse_ics(start_val)
        && let Some(length) = crate::freebusy::event_length(text, &event)
        && let Some(end_val) = length.end_value(text, &event, start, utc)
    {
        return Some(utc_time(text, start_params, &end_val));
    }
    Some(utc_time(text, start_params, start_val))
}

/// iCalendar time -> ActiveSync compact UTC (`20261113T100000Z`).
fn eas_time(value: &str) -> String {
    let digits: String = value.chars().filter(char::is_ascii_digit).collect();
    match digits.len() {
        8 => format!("{digits}T000000Z"),
        n if n >= 14 => format!("{}T{}Z", &digits[..8], &digits[8..14]),
        _ => String::new(),
    }
}

/// The zone of a local DATE-TIME with `;TZID=` in `params`: a tz database
/// name or the calendar's own VTIMEZONE. None for UTC, DATE and floating
/// values and for zones neither knows.
fn value_zone(text: &str, params: &str, value: &str) -> Option<jiff::tz::TimeZone> {
    let value = value.trim();
    if value.len() <= 8 || value.ends_with(['Z', 'z']) {
        return None;
    }
    crate::ical_tz::file_zone(text, &param(params, "TZID")?)
}

/// A calendar time as ActiveSync compact UTC: a TZID time converted from
/// its zone, a DATE as its midnight. Floating times and zones that cannot
/// be read keep their digits (shown as UTC).
fn utc_time(text: &str, params: &str, value: &str) -> String {
    value_zone(text, params, value)
        .and_then(|tz| crate::ical_tz::instant_in(value, &tz))
        .map_or_else(|| eas_time(value), crate::ical_tz::utc_value)
}

/// `Calendar:TimeZone` / `Email:TimeZone` for an event starting at
/// `start`: its TZID's rules, so the phone repeats a series at the same
/// local time across DST changes; all zero (UTC) for other values.
fn timezone_blob(text: &str, start: Option<&(String, String, String)>) -> String {
    let blob = start
        .and_then(|(_, params, value)| {
            let tz = value_zone(text, params, value)?;
            let at = crate::ical_tz::instant_in(value, &tz)?;
            Some(crate::ical_tz::eas_timezone(&tz, at))
        })
        .unwrap_or([0u8; 172]);
    base64::engine::general_purpose::STANDARD.encode(blob)
}

/// The zone a phone's appointment names in `Calendar:TimeZone`, as
/// `(IANA name, zone)`; None for UTC and zones that cannot be matched.
fn phone_zone(data: &Element) -> Option<(String, jiff::tz::TimeZone)> {
    let blob = base64::engine::general_purpose::STANDARD
        .decode(data.child("Calendar:TimeZone")?.value()?.trim())
        .ok()?;
    let start = data.child("Calendar:StartTime").and_then(Element::value)?;
    let at = crate::ical_tz::instant(&eas_time(&start), None)?;
    let name = crate::ical_tz::zone_of_eas(&blob, at)?;
    let tz = jiff::tz::TimeZone::get(&name).ok()?;
    Some((name, tz))
}

/// The zone of a stored event's series master DTSTART, as `(TZID, zone)`:
/// a phone's edit is written back in it.
fn stored_zone(text: &str) -> Option<(String, jiff::tz::TimeZone)> {
    let events = crate::pim::vevents(text);
    let master = events.iter().find(|e| e.get("RECURRENCE-ID").is_none())?;
    let (_, params, value) = master.get("DTSTART")?;
    let tz = value_zone(text, params, value)?;
    Some((param(params, "TZID")?, tz))
}

/// `ApplicationData` for a contact or event file.
fn pim_data(text: &str, calendar: bool, version: u16) -> Element {
    let mut data = Element::new("AirSync:ApplicationData");
    if calendar {
        let events: Vec<Vec<(String, String, String)>> = crate::pim::vevents(text)
            .into_iter()
            .map(|e| e.props)
            .collect();
        // The series master has no RECURRENCE-ID; edited occurrences do.
        let is_override =
            |e: &Vec<(String, String, String)>| e.iter().any(|(n, _, _)| n == "RECURRENCE-ID");
        let props = events
            .iter()
            .find(|e| !is_override(e))
            .cloned()
            .unwrap_or_default();
        let overrides: Vec<&Vec<(String, String, String)>> =
            events.iter().filter(|e| is_override(e)).take(256).collect();
        let get = |n: &str| props.iter().find(|(name, _, _)| name == n);
        let all_day = get("DTSTART")
            .is_some_and(|(_, p, v)| p.to_ascii_uppercase().contains("VALUE=DATE") || v.len() == 8);
        // Times are sent in UTC, with the event's zone for its rules.
        // 16.x: an all-day event has no TimeZone (MS-ASCAL AllDayEvent).
        if !(all_day && version >= 160) {
            data.push(Element::text(
                "Calendar:TimeZone",
                timezone_blob(text, get("DTSTART")),
            ));
        }
        data.push(Element::text(
            "Calendar:AllDayEvent",
            if all_day { "1" } else { "0" },
        ));
        if let Some((_, _, stamp)) = get("DTSTAMP") {
            data.push(Element::text("Calendar:DtStamp", eas_time(stamp)));
        }
        if let Some((_, params, start)) = get("DTSTART") {
            data.push(Element::text(
                "Calendar:StartTime",
                utc_time(text, params, start),
            ));
        }
        if let Some(end) = event_end_time(text, &props) {
            data.push(Element::text("Calendar:EndTime", end));
        }
        data.push(Element::text(
            "Calendar:Subject",
            get("SUMMARY").map_or("", |p| p.2.as_str()),
        ));
        if let Some((_, _, place)) = get("LOCATION") {
            data.push(location(place, version, "Calendar:Location"));
        }
        if let Some((_, _, uid)) = get("UID") {
            data.push(Element::text("Calendar:UID", uid.as_str()));
        }
        if let Some((_, params, organizer)) = get("ORGANIZER") {
            data.push(Element::text("Calendar:OrganizerEmail", mailto(organizer)));
            if let Some(name) = param(params, "CN") {
                data.push(Element::text("Calendar:OrganizerName", name));
            }
        }
        let attendees: Vec<&(String, String, String)> = props
            .iter()
            .filter(|(n, _, _)| n == "ATTENDEE")
            .take(100)
            .collect();
        if !attendees.is_empty() {
            let mut list = Element::new("Calendar:Attendees");
            for (_, params, value) in attendees {
                let mut attendee = Element::new("Calendar:Attendee")
                    .with(Element::text("Calendar:Email", mailto(value)));
                attendee.push(Element::text(
                    "Calendar:Name",
                    param(params, "CN").unwrap_or_else(|| mailto(value)),
                ));
                let optional = param(params, "ROLE")
                    .is_some_and(|r| r.eq_ignore_ascii_case("OPT-PARTICIPANT"));
                attendee.push(Element::text(
                    "Calendar:AttendeeType",
                    if optional { "2" } else { "1" },
                ));
                list.push(attendee);
            }
            data.push(list);
        }
        if let Some((_, _, rule)) = get("RRULE")
            && let Some(recurrence) = recurrence_from(
                rule,
                get("DTSTART").map(|(_, p, v)| (p.as_str(), v.as_str())),
            )
        {
            data.push(recurrence);
            // Deleted occurrences of the series.
            let removed: Vec<String> = props
                .iter()
                .filter(|(n, _, _)| n == "EXDATE")
                .flat_map(|(_, p, v)| {
                    v.split(',')
                        .map(|x| utc_time(text, p, x))
                        .collect::<Vec<_>>()
                })
                .filter(|t| !t.is_empty())
                .take(256)
                .collect();
            if !removed.is_empty() || !overrides.is_empty() {
                let mut exceptions = Element::new("Calendar:Exceptions");
                // 16.x names an occurrence by InstanceId, older versions by
                // ExceptionStartTime (both its original start, UTC).
                let instance = if version >= 160 {
                    "AirSyncBase:InstanceId"
                } else {
                    "Calendar:ExceptionStartTime"
                };
                for start in removed {
                    exceptions.push(
                        Element::new("Calendar:Exception")
                            .with(Element::text("Calendar:Deleted", "1"))
                            .with(Element::text(instance, start)),
                    );
                }
                // Edited or cancelled occurrences.
                for event in &overrides {
                    let prop = |n: &str| event.iter().find(|(name, _, _)| name == n);
                    let field = |n: &str| prop(n).map(|p| p.2.as_str());
                    let time = |n: &str| prop(n).map(|(_, p, v)| utc_time(text, p, v));
                    let Some(original) = time("RECURRENCE-ID").filter(|t| !t.is_empty()) else {
                        continue;
                    };
                    let cancelled =
                        field("STATUS").is_some_and(|s| s.trim().eq_ignore_ascii_case("CANCELLED"));
                    if cancelled {
                        exceptions.push(
                            Element::new("Calendar:Exception")
                                .with(Element::text("Calendar:Deleted", "1"))
                                .with(Element::text(instance, original)),
                        );
                        continue;
                    }
                    let mut exception = Element::new("Calendar:Exception")
                        .with(Element::text("Calendar:Deleted", "0"))
                        .with(Element::text(instance, original));
                    if let Some(subject) = field("SUMMARY") {
                        exception.push(Element::text("Calendar:Subject", subject));
                    }
                    if let Some(start) = time("DTSTART") {
                        exception.push(Element::text("Calendar:StartTime", start));
                    }
                    if let Some(end) = event_end_time(text, event) {
                        exception.push(Element::text("Calendar:EndTime", end));
                    }
                    if let Some(place) = field("LOCATION") {
                        exception.push(location(place, version, "Calendar:Location"));
                    }
                    exceptions.push(exception);
                }
                data.push(exceptions);
            }
        }
        data.push(Element::text("Calendar:Sensitivity", "0"));
        data.push(Element::text("Calendar:BusyStatus", "2"));
        data.push(Element::text(
            "Calendar:MeetingStatus",
            if get("ATTENDEE").is_some() { "1" } else { "0" },
        ));
        if let Some((_, _, notes)) = get("DESCRIPTION") {
            data.push(body_element(notes));
        }
        return data;
    }
    let props = props(text, "VCARD");
    let get = |n: &str| {
        props
            .iter()
            .find(|(name, _, _)| name == n)
            .map(|p| p.2.clone())
    };
    let fn_name = get("FN").unwrap_or_default();
    data.push(Element::text("Contacts:FileAs", fn_name.clone()));
    let raw_props = crate::pim::raw_lines(text);
    let get_raw = |n: &str| {
        raw_props
            .iter()
            .find(|(name, _, _)| {
                name.rsplit_once('.')
                    .map_or(name.as_str(), |(_, bare)| bare)
                    == n
            })
            .map(|p| p.2.as_str())
    };
    let (last, first) = match get_raw("N") {
        Some(n) => {
            let parts = crate::pim::components(n);
            (
                parts.first().cloned().unwrap_or_default(),
                parts.get(1).cloned().unwrap_or_default(),
            )
        }
        None => (fn_name.clone(), String::new()),
    };
    if !first.is_empty() {
        data.push(Element::text("Contacts:FirstName", first));
    }
    if !last.is_empty() {
        data.push(Element::text("Contacts:LastName", last));
    }
    let emails: Vec<&String> = props
        .iter()
        .filter(|(n, _, _)| n == "EMAIL")
        .map(|p| &p.2)
        .take(3)
        .collect();
    for (name, email) in [
        "Contacts:Email1Address",
        "Contacts:Email2Address",
        "Contacts:Email3Address",
    ]
    .iter()
    .zip(emails)
    {
        data.push(Element::text(name, email.as_str()));
    }
    for (_, params, number) in props.iter().filter(|(n, _, _)| n == "TEL") {
        let params = params.to_ascii_uppercase();
        if params.contains("FAX") {
            continue;
        }
        let name = if params.contains("CELL") {
            "Contacts:MobilePhoneNumber"
        } else if params.contains("WORK") {
            "Contacts:BusinessPhoneNumber"
        } else {
            "Contacts:HomePhoneNumber"
        };
        if !data.children.iter().any(|c| c.name == name) {
            data.push(Element::text(name, number.as_str()));
        }
    }
    if let Some(org) = get_raw("ORG") {
        let parts = crate::pim::components(org);
        data.push(Element::text(
            "Contacts:CompanyName",
            parts.first().cloned().unwrap_or_default(),
        ));
    }
    if let Some(title) = get("TITLE") {
        data.push(Element::text("Contacts:JobTitle", title));
    }
    if let Some(note) = get("NOTE") {
        data.push(body_element(&note));
    }
    data
}

fn body_element(text: &str) -> Element {
    Element::new("AirSyncBase:Body")
        .with(Element::text("AirSyncBase:Type", "1"))
        .with(Element::text(
            "AirSyncBase:EstimatedDataSize",
            text.len().to_string(),
        ))
        .with(Element::text("AirSyncBase:Data", text))
}

fn body_text(data: &Element) -> Option<String> {
    data.child("AirSyncBase:Body")
        .and_then(|b| b.child("AirSyncBase:Data"))
        .and_then(Element::value)
        .filter(|t| !t.trim().is_empty())
}

/// vCard 3.0 from a phone's contact.
fn vcard_from(data: &Element, uid: &str) -> String {
    let value = |n: &str| data.child(n).and_then(Element::value).unwrap_or_default();
    let (first, last) = (value("Contacts:FirstName"), value("Contacts:LastName"));
    let file_as = value("Contacts:FileAs");
    let full = if file_as.trim().is_empty() {
        format!("{first} {last}").trim().to_owned()
    } else {
        file_as
    };
    let e = |v: &str| crate::pim::escape(v);
    let mut card = format!(
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{}\r\nFN:{}\r\nN:{};{};;;\r\n",
        e(uid),
        e(&full),
        e(&last),
        e(&first)
    );
    for name in [
        "Contacts:Email1Address",
        "Contacts:Email2Address",
        "Contacts:Email3Address",
    ] {
        let email = value(name);
        if !email.trim().is_empty() {
            card.push_str(&format!("EMAIL;TYPE=INTERNET:{}\r\n", e(email.trim())));
        }
    }
    for (name, kind) in [
        ("Contacts:MobilePhoneNumber", "CELL"),
        ("Contacts:BusinessPhoneNumber", "WORK"),
        ("Contacts:HomePhoneNumber", "HOME"),
    ] {
        let number = value(name);
        if !number.trim().is_empty() {
            card.push_str(&format!("TEL;TYPE={kind}:{}\r\n", e(number.trim())));
        }
    }
    let company = value("Contacts:CompanyName");
    if !company.trim().is_empty() {
        card.push_str(&format!("ORG:{}\r\n", e(company.trim())));
    }
    let title = value("Contacts:JobTitle");
    if !title.trim().is_empty() {
        card.push_str(&format!("TITLE:{}\r\n", e(title.trim())));
    }
    if let Some(note) = body_text(data) {
        card.push_str(&format!("NOTE:{}\r\n", e(&note)));
    }
    card.push_str("END:VCARD\r\n");
    card
}

/// iCalendar event from a phone's appointment: times local in `zone`
/// (`(TZID, zone)`, with a VTIMEZONE for a tz database name), else UTC.
fn ics_from(data: &Element, uid: &str, zone: Option<&(String, jiff::tz::TimeZone)>) -> String {
    let value = |n: &str| data.child(n).and_then(Element::value).unwrap_or_default();
    let e = |v: &str| crate::pim::escape(v);
    let all_day = value("Calendar:AllDayEvent") == "1";
    let zone = zone.filter(|_| !all_day);
    let time = |v: String| {
        let digits: String = v.chars().filter(char::is_ascii_digit).collect();
        if all_day {
            return digits.get(..8).map(str::to_owned);
        }
        let utc = format!("{}T{}Z", digits.get(..8)?, digits.get(8..14)?);
        match zone {
            Some((_, tz)) => {
                crate::ical_tz::instant(&utc, None).map(|at| crate::ical_tz::local_in(at, tz))
            }
            None => Some(utc),
        }
    };
    let kind = match zone {
        _ if all_day => ";VALUE=DATE".to_owned(),
        Some((tzid, _)) if tzid.contains([':', ';', ',']) => format!(";TZID=\"{tzid}\""),
        Some((tzid, _)) => format!(";TZID={tzid}"),
        None => String::new(),
    };
    let event_uid = Some(value("Calendar:UID"))
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| uid.to_owned());
    let mut ics = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Rmail//ActiveSync//EN\r\nBEGIN:VEVENT\r\nUID:{}\r\nSUMMARY:{}\r\n",
        e(&event_uid),
        e(&value("Calendar:Subject"))
    );
    if let Some(start) = time(value("Calendar:StartTime")) {
        ics.push_str(&format!("DTSTART{kind}:{start}\r\n"));
    }
    if let Some(end) = time(value("Calendar:EndTime")) {
        ics.push_str(&format!("DTEND{kind}:{end}\r\n"));
    }
    let location = location_text(data).unwrap_or_default();
    if !location.trim().is_empty() {
        ics.push_str(&format!("LOCATION:{}\r\n", e(location.trim())));
    }
    if let Some(notes) = body_text(data) {
        ics.push_str(&format!("DESCRIPTION:{}\r\n", e(&notes)));
    }
    if let Some(rule) = data.child("Calendar:Recurrence").and_then(rrule_from) {
        ics.push_str(&format!("RRULE:{rule}\r\n"));
        for exception in data
            .child("Calendar:Exceptions")
            .into_iter()
            .flat_map(|e| e.children_named("Calendar:Exception"))
            .take(256)
        {
            if exception.child_text("Calendar:Deleted") != Some("1") {
                continue; // edited occurrences become their own VEVENT below
            }
            let start = exception_start(exception);
            if let Some(start) = time(start) {
                ics.push_str(&format!("EXDATE{kind}:{start}\r\n"));
            }
        }
    }
    let organizer = value("Calendar:OrganizerEmail");
    if valid_address(organizer.trim()) {
        ics.push_str(&format!("ORGANIZER:mailto:{}\r\n", organizer.trim()));
    }
    for attendee in data
        .child("Calendar:Attendees")
        .into_iter()
        .flat_map(|a| a.children_named("Calendar:Attendee"))
        .take(100)
    {
        let email = attendee
            .child("Calendar:Email")
            .and_then(Element::value)
            .unwrap_or_default();
        if !valid_address(email.trim()) {
            continue;
        }
        let name = attendee
            .child("Calendar:Name")
            .and_then(Element::value)
            .unwrap_or_default();
        let role = if attendee.child_text("Calendar:AttendeeType") == Some("2") {
            "OPT-PARTICIPANT"
        } else {
            "REQ-PARTICIPANT"
        };
        let cn: String = name
            .replace(['"', ';', ':', ','], " ")
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        ics.push_str(&format!(
            "ATTENDEE;ROLE={role};CN=\"{}\":mailto:{}\r\n",
            cn.trim(),
            email.trim()
        ));
    }
    ics.push_str("END:VEVENT\r\n");
    // Edited occurrences: one VEVENT each with RECURRENCE-ID.
    let series = data.child("Calendar:Recurrence").is_some();
    for exception in data
        .child("Calendar:Exceptions")
        .into_iter()
        .flat_map(|e| e.children_named("Calendar:Exception"))
        .filter(|_| series)
        .filter(|e| e.child_text("Calendar:Deleted") != Some("1"))
        .take(256)
    {
        let field = |n: &str| {
            exception
                .child(n)
                .and_then(Element::value)
                .unwrap_or_default()
        };
        let Some(original) = time(exception_start(exception)) else {
            continue;
        };
        let subject = Some(field("Calendar:Subject"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| value("Calendar:Subject"));
        ics.push_str(&format!(
            "BEGIN:VEVENT\r\nUID:{}\r\nRECURRENCE-ID{kind}:{original}\r\nSUMMARY:{}\r\n",
            e(&event_uid),
            e(&subject)
        ));
        let start = time(field("Calendar:StartTime")).unwrap_or_else(|| original.clone());
        ics.push_str(&format!("DTSTART{kind}:{start}\r\n"));
        if let Some(end) = time(field("Calendar:EndTime")) {
            ics.push_str(&format!("DTEND{kind}:{end}\r\n"));
        }
        let location = location_text(exception).unwrap_or_default();
        if !location.trim().is_empty() {
            ics.push_str(&format!("LOCATION:{}\r\n", e(location.trim())));
        }
        ics.push_str("END:VEVENT\r\n");
    }
    ics.push_str("END:VCALENDAR\r\n");
    crate::pim::add_missing_vtimezones(&ics)
}

/// The stored item with only what `pim_data` showed the phone replaced by
/// `fresh` (from `vcard_from`/`ics_from`): ADR, PHOTO, VALARM, VTIMEZONE,
/// ATTENDEE parameters and the like survive a phone edit.
/// `only` (16.x calendar changes) limits the replaced properties to those the
/// phone sent ([`sent_properties`]): the rule is replaced only with a
/// Recurrence, exclusions and edited occurrences only with a Recurrence and
/// its Exceptions (MS-ASCMD Change: absent Exceptions stay unchanged).
fn merge_pim(stored: &str, fresh: &str, calendar: bool, only: Option<&[&str]>) -> String {
    let (old, new) = (logical_lines(stored), logical_lines(fresh));
    let mut dropped = std::collections::BTreeSet::new();
    let mut inserts: Vec<(usize, Vec<&String>)> = Vec::new();
    if calendar {
        let ranges = vevent_ranges(&old);
        let is_override = |lines: &[String], range| {
            top_level(lines, range)
                .into_iter()
                .any(|i| prop_name(&lines[i]) == "RECURRENCE-ID")
        };
        let Some(&master) = ranges.iter().find(|&&r| !is_override(&old, r)) else {
            return fresh.to_owned(); // the phone saw no event to edit
        };
        // A rule the phone cannot show came back without it: keep it, its
        // EXDATEs and its edited occurrences.
        let series = only.is_none_or(|o| o.contains(&"RRULE"))
            && top_level(&old, master)
                .into_iter()
                .find(|&i| prop_name(&old[i]) == "RRULE")
                .is_none_or(|i| {
                    crate::pim::lines(&old[i])
                        .first()
                        .and_then(|(_, _, rule)| recurrence_from(rule, None))
                        .is_some()
                });
        let exceptions = series && only.is_none_or(|o| o.contains(&"RECURRENCE-ID"));
        let mut mapped = vec![
            "SUMMARY",
            "DTSTART",
            "DTEND",
            "DURATION",
            "LOCATION",
            "DESCRIPTION",
        ];
        if series {
            mapped.push("RRULE");
        }
        if exceptions {
            mapped.push("EXDATE");
        }
        mapped.retain(|name| only.is_none_or(|o| o.contains(name)));
        let mine = |l: &String| mapped.contains(&prop_name(l).as_str());
        dropped.extend(
            top_level(&old, master)
                .into_iter()
                .filter(|&i| mine(&old[i])),
        );
        let new_ranges = vevent_ranges(&new);
        let new_master = new_ranges
            .first()
            .map(|&r| top_level(&new, r))
            .unwrap_or_default();
        inserts.push((
            master.1,
            new_master
                .into_iter()
                .map(|i| &new[i])
                .filter(|l| mine(l))
                .collect(),
        ));
        if exceptions {
            for &(start, end) in ranges.iter().filter(|&&r| is_override(&old, r)) {
                dropped.extend(start..=end);
            }
            let overrides = new_ranges.iter().skip(1).flat_map(|&(s, e)| &new[s..=e]);
            inserts.push((master.1 + 1, overrides.collect()));
        }
    } else {
        let end = old
            .iter()
            .position(|l| l.eq_ignore_ascii_case("END:VCARD"))
            .unwrap_or(old.len());
        let mapped = ["FN", "N", "EMAIL", "TEL", "ORG", "TITLE", "NOTE"];
        // What pim_data sends: three EMAILs, one TEL per kind, else the first.
        let mut shown = BTreeMap::new();
        for (i, line) in old.iter().enumerate().take(end) {
            let name = prop_name(line);
            if !mapped.contains(&name.as_str()) {
                continue;
            }
            let head = line.split(':').next().unwrap_or("").to_ascii_uppercase();
            let kind = match name.as_str() {
                "TEL" if head.contains("FAX") => continue,
                "TEL" if head.contains("CELL") => "TEL CELL".to_owned(),
                "TEL" if head.contains("WORK") => "TEL WORK".to_owned(),
                _ => name.clone(),
            };
            let count = shown.entry(kind).or_insert(0);
            if *count < if name == "EMAIL" { 3 } else { 1 } {
                *count += 1;
                dropped.insert(i);
            }
        }
        let lines = new
            .iter()
            .filter(|l| mapped.contains(&prop_name(l).as_str()));
        // At the first replaced line, so the phone's values stay the ones it sees.
        let at = dropped.first().copied().unwrap_or(end);
        inserts.push((at, lines.collect()));
    }
    let mut out = String::new();
    for i in 0..=old.len() {
        for line in inserts
            .iter()
            .filter(|(at, _)| *at == i)
            .flat_map(|(_, l)| l)
        {
            out.push_str(line);
            out.push_str("\r\n");
        }
        if let Some(line) = old.get(i).filter(|_| !dropped.contains(&i)) {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out
}

/// The original start of an exception: `ExceptionStartTime` (up to 14.1)
/// or `AirSyncBase:InstanceId` (16.x).
fn exception_start(exception: &Element) -> String {
    exception
        .child("Calendar:ExceptionStartTime")
        .or_else(|| exception.child("AirSyncBase:InstanceId"))
        .and_then(Element::value)
        .unwrap_or_default()
}

/// The iCalendar properties a 16.x calendar Change sets: what it leaves
/// out stays as stored.
fn sent_properties(data: &Element) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (element, properties) in [
        ("Calendar:Subject", &["SUMMARY"][..]),
        ("Calendar:StartTime", &["DTSTART"]),
        ("Calendar:EndTime", &["DTEND", "DURATION"]),
        ("Calendar:Location", &["LOCATION"]),
        ("AirSyncBase:Location", &["LOCATION"]),
        ("AirSyncBase:Body", &["DESCRIPTION"]),
        ("Calendar:Recurrence", &["RRULE"]),
        // Marks that the edited occurrences (and EXDATEs) came along too.
        ("Calendar:Exceptions", &["EXDATE", "RECURRENCE-ID"]),
    ] {
        if data.child(element).is_some() {
            out.extend(properties);
        }
    }
    out
}

/// Compact or iCalendar time digits as seconds (zone ignored: both sides
/// of a difference use the same one).
fn compact_secs(value: &str) -> Option<i64> {
    let digits: String = value.chars().filter(char::is_ascii_digit).collect();
    let num = |range: std::ops::Range<usize>| digits.get(range)?.parse::<i64>().ok();
    let days = crate::util::days_from_civil(num(0..4)?, num(4..6)?, num(6..8)?);
    let time = if digits.len() >= 14 {
        num(8..10)? * 3600 + num(10..12)? * 60 + num(12..14)?
    } else {
        0
    };
    Some(days * 86_400 + time)
}

fn compact_from_secs(secs: i64) -> String {
    let (y, m, d) = crate::util::civil_from_days(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        t / 3600,
        t / 60 % 60,
        t % 60
    )
}

/// A calendar file split into its series master and edited occurrences.
struct Series {
    lines: Vec<String>,
    master: (usize, usize),
    all_day: bool,
    /// The master DTSTART's parameters (`;TZID=…`, `;VALUE=DATE`) and
    /// whether its value is UTC: RECURRENCE-ID and EXDATE are written alike.
    form: String,
    utc: bool,
    /// The zone of a TZID series (None: UTC, all-day, floating or unknown).
    zone: Option<jiff::tz::TimeZone>,
}

impl Series {
    fn parse(text: &str) -> Option<Self> {
        let lines = logical_lines(text);
        let ranges = vevent_ranges(&lines);
        let master = *ranges.iter().find(|&&r| {
            !top_level(&lines, r)
                .into_iter()
                .any(|i| prop_name(&lines[i]) == "RECURRENCE-ID")
        })?;
        let mut series = Self {
            lines,
            master,
            all_day: false,
            form: String::new(),
            utc: true,
            zone: None,
        };
        let start = series.line(master, "DTSTART")?.clone();
        let (head, value) = start.split_once(':')?;
        series.form = head
            .split_once(';')
            .map_or(String::new(), |(_, p)| format!(";{p}"));
        series.all_day =
            series.form.to_ascii_uppercase().contains("VALUE=DATE") || value.trim().len() == 8;
        series.utc = value.trim().ends_with(['Z', 'z']);
        series.zone = value_zone(text, &series.form, value);
        series.line(master, "RRULE").is_some().then_some(series)
    }

    fn line(&self, range: (usize, usize), name: &str) -> Option<&String> {
        top_level(&self.lines, range)
            .into_iter()
            .map(|i| &self.lines[i])
            .find(|l| prop_name(l) == name)
    }

    /// A phone time as compact UTC (`…Z`), or the date of an all-day series.
    fn instance(&self, instance: &str) -> Option<String> {
        let compact = eas_time(instance);
        match (compact.len(), self.all_day) {
            (0, _) => None,
            (_, true) => Some(compact[..8].to_owned()),
            _ => Some(compact),
        }
    }

    /// `name` with time `compact` in the master DTSTART's form: local in a
    /// TZID series' zone. A floating series (or an unknown zone) takes the
    /// digits as they are: the phone was shown them as UTC (see `pim_data`).
    fn prop(&self, name: &str, compact: &str) -> String {
        let local = self
            .zone
            .as_ref()
            .filter(|_| !self.utc && !self.all_day)
            .and_then(|tz| crate::ical_tz::instant(compact, None).map(|at| (at, tz)))
            .map(|(at, tz)| crate::ical_tz::local_in(at, tz));
        let value = match &local {
            Some(local) => local.as_str(),
            None if self.utc || self.all_day => compact,
            None => compact.trim_end_matches('Z'),
        };
        format!("{name}{}:{value}", self.form)
    }

    /// A RECURRENCE-ID or EXDATE value of this series as compact UTC.
    fn utc(&self, value: &str) -> String {
        let value = value.trim();
        match &self.zone {
            Some(tz) if value.len() > 8 && !value.ends_with(['Z', 'z']) => {
                crate::ical_tz::instant_in(value, tz)
                    .map_or_else(|| eas_time(value), crate::ical_tz::utc_value)
            }
            _ => eas_time(value),
        }
    }

    /// The edited copy of occurrence `when`, if there is one.
    fn edited(&self, when: &str) -> Option<(usize, usize)> {
        vevent_ranges(&self.lines).into_iter().find(|&r| {
            self.line(r, "RECURRENCE-ID")
                .is_some_and(|l| self.names(l.rsplit(':').next().unwrap_or(""), when))
        })
    }

    /// Whether occurrence `when` was cancelled (an EXDATE of the master or a
    /// `STATUS:CANCELLED` override).
    fn cancelled(&self, when: &str) -> bool {
        top_level(&self.lines, self.master)
            .into_iter()
            .map(|i| &self.lines[i])
            .filter(|l| prop_name(l) == "EXDATE")
            .flat_map(|l| l.rsplit(':').next().unwrap_or("").split(','))
            .any(|value| self.names(value, when))
            || vevent_ranges(&self.lines).into_iter().any(|r| {
                self.line(r, "RECURRENCE-ID")
                    .is_some_and(|l| self.names(l.rsplit(':').next().unwrap_or(""), when))
                    && self.line(r, "STATUS").is_some_and(|l| {
                        l.rsplit(':')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .eq_ignore_ascii_case("CANCELLED")
                    })
            })
    }

    /// Whether `when` (compact UTC, a date for all-day) is an occurrence of
    /// the master: not before its start or after UNTIL, and fitting its rule.
    /// shortcut: INTERVAL and COUNT are not checked (as `itip::fits_rule`).
    fn occurs(&self, when: &str) -> bool {
        let start = self.line(self.master, "DTSTART");
        let rule = self
            .line(self.master, "RRULE")
            .and_then(|l| l.split_once(':'));
        let (Some(start), Some((_, rule))) = (start, rule) else {
            return false;
        };
        let start = start.rsplit(':').next().unwrap_or("").trim();
        // Compared as dates when either side is one.
        let not_after = |a: &str, b: &str, date: bool| match date || self.all_day {
            true => a.get(..8) <= b.get(..8),
            false => a <= b,
        };
        let in_range = not_after(&self.utc(start), when, false)
            && rule.split(';').all(|p| match p.split_once('=') {
                Some((k, v)) if k.trim().eq_ignore_ascii_case("UNTIL") => {
                    not_after(when, &self.utc(v), v.trim().len() == 8)
                }
                _ => true,
            });
        let local = self.prop("X", when);
        in_range && crate::itip::fits_rule(rule, start, local.rsplit(':').next().unwrap_or(""))
    }

    /// Whether RECURRENCE-ID or EXDATE `value` names occurrence `when`.
    fn names(&self, value: &str, when: &str) -> bool {
        let id = self.utc(value);
        if self.all_day {
            id.get(..8) == Some(when)
        } else {
            id == when
        }
    }

    /// The file with `drop` removed and `insert` placed after the master.
    fn rebuild(&self, drop: Option<(usize, usize)>, extra: &[String], insert: &[String]) -> String {
        let mut out = String::new();
        for (i, line) in self.lines.iter().enumerate() {
            if i == self.master.1 {
                for line in extra {
                    out.push_str(line);
                    out.push_str("\r\n");
                }
            }
            if drop.is_none_or(|(start, end)| !(start..=end).contains(&i)) {
                out.push_str(line);
                out.push_str("\r\n");
            }
            if i == self.master.1 {
                for line in insert {
                    out.push_str(line);
                    out.push_str("\r\n");
                }
            }
        }
        out
    }
}

/// The series with occurrence `instance` (16.x InstanceId) cancelled: an
/// EXDATE on the master and no edited copy. `None` without a series.
fn cancel_occurrence(stored: &str, instance: &str) -> Option<String> {
    let series = Series::parse(stored)?;
    let when = series.instance(instance)?;
    Some(series.rebuild(series.edited(&when), &[series.prop("EXDATE", &when)], &[]))
}

/// The series with occurrence `instance` (16.x Change with InstanceId)
/// edited: its RECURRENCE-ID copy starts from an earlier edit of it (or the
/// master's properties: attendees, alarms, status and the like) and takes
/// the fields the phone sent. `None` without a series.
fn edit_occurrence(stored: &str, instance: &str, data: &Element) -> Option<String> {
    let series = Series::parse(stored)?;
    let when = series.instance(instance)?;
    let previous = series.edited(&when);
    let base = previous.unwrap_or(series.master);
    let e = |v: &str| crate::pim::escape(v);
    let time = |element: &str| series.instance(&data.child(element).and_then(Element::value)?);
    let subject = data.child("Calendar:Subject").and_then(Element::value);
    let place = location_text(data);
    let notes = data.child("AirSyncBase:Body").map(|_| body_text(data));
    let start = time("Calendar:StartTime");
    let sent_end = time("Calendar:EndTime");
    let explicit = sent_end.is_some();
    let end = sent_end.or_else(|| {
        // Not sent: the master's length from the (new) start.
        let length = compact_secs(series.line(series.master, "DTEND")?.rsplit(':').next()?)?
            - compact_secs(series.line(series.master, "DTSTART")?.rsplit(':').next()?)?;
        let from = compact_secs(start.as_deref().unwrap_or(&when))?;
        let end = compact_from_secs(from + length);
        Some(if series.all_day {
            end[..8].to_owned()
        } else {
            end
        })
    });
    let new_end = end.filter(|_| explicit || start.is_some() || previous.is_none());
    let mut event = vec!["BEGIN:VEVENT".to_owned()];
    event.extend(series.line(series.master, "UID").cloned());
    event.push(series.prop("RECURRENCE-ID", &when));
    event.push(format!(
        "DTSTAMP:{}",
        compact_from_secs(crate::util::unix_now() as i64)
    ));
    match &start {
        Some(start) => event.push(series.prop("DTSTART", start)),
        None => event.push(
            previous
                .and_then(|r| series.line(r, "DTSTART").cloned())
                .unwrap_or_else(|| series.prop("DTSTART", &when)),
        ),
    }
    if let Some(end) = &new_end {
        event.push(series.prop("DTEND", end));
    }
    if let Some(subject) = &subject {
        event.push(format!("SUMMARY:{}", e(subject)));
    }
    if let Some(place) = place.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        event.push(format!("LOCATION:{}", e(place)));
    }
    if let Some(Some(notes)) = &notes {
        event.push(format!("DESCRIPTION:{}", e(notes)));
    }
    // Everything else of the base, nested alarms included.
    let own = top_level(&series.lines, base);
    for (i, line) in series
        .lines
        .iter()
        .enumerate()
        .take(base.1)
        .skip(base.0 + 1)
    {
        let name = prop_name(line);
        let replaced = match name.as_str() {
            "UID" | "RECURRENCE-ID" | "DTSTAMP" | "DTSTART" | "RRULE" | "RDATE" | "EXDATE"
            | "EXRULE" => true,
            "DTEND" | "DURATION" => new_end.is_some(),
            "SUMMARY" => subject.is_some(),
            "LOCATION" => place.is_some(),
            "DESCRIPTION" => notes.is_some(),
            _ => false,
        };
        if !(replaced && own.contains(&i)) {
            event.push(line.clone());
        }
    }
    event.push("END:VEVENT".to_owned());
    Some(series.rebuild(previous, &[], &event))
}

/// `merged` (a series after a change that kept its exceptions) with its
/// exclusions and edited occurrences realigned when the change moved the
/// series start (`old`: before the change): they move by the change of
/// the start's time of day, and those that are then no occurrence of the
/// new start and rule are dropped (an exception belongs to an occurrence).
/// shortcut: INTERVAL and COUNT are not checked (as `itip::fits_rule`).
fn realign_exceptions(old: &str, merged: &str) -> String {
    let (Some(before), Some(after)) = (Series::parse(old), Series::parse(merged)) else {
        return merged.to_owned();
    };
    let value_of = |s: &Series, name: &str| {
        s.line(s.master, name)
            .and_then(|l| l.rsplit(':').next())
            .map(|v| v.trim().to_owned())
    };
    let (Some(old_start), Some(new_start)) =
        (value_of(&before, "DTSTART"), value_of(&after, "DTSTART"))
    else {
        return merged.to_owned();
    };
    let to = after.utc(&new_start);
    if before.utc(&old_start) == to {
        return merged.to_owned();
    }
    let rule = after
        .line(after.master, "RRULE")
        .and_then(|l| l.split_once(':'))
        .map_or(String::new(), |(_, rule)| rule.to_owned());
    // (a DATE?, as compact UTC)
    let until = rule.split(';').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("UNTIL")
            .then(|| (v.trim().len() == 8, after.utc(v)))
    });
    let time_of_day = |v: &str| compact_secs(v).map(|s| s.rem_euclid(86_400));
    let delta = match (
        before.all_day || after.all_day,
        time_of_day(&old_start),
        time_of_day(&new_start),
    ) {
        (false, Some(from), Some(to)) => to - from,
        _ => 0,
    };
    // An exception's value in the new form, or None when it is dropped.
    let moved = |value: &str| {
        let value = value.trim();
        let shifted = if delta == 0 || value.len() <= 8 {
            value.to_owned()
        } else {
            let utc = value.ends_with(['Z', 'z']);
            let local = crate::ical_tz::shift_local(value.trim_end_matches(['Z', 'z']), delta)?;
            if utc { local + "Z" } else { local }
        };
        let utc = before.utc(&shifted);
        let compact = if after.all_day { utc.get(..8)? } else { &utc };
        let line = after.prop("X", compact);
        let new = line.rsplit(':').next()?.to_owned();
        let in_range = utc >= to
            && until.as_ref().is_none_or(|(date, u)| match date {
                true => utc.get(..8) <= u.get(..8),
                false => utc <= *u,
            });
        (in_range && crate::itip::fits_rule(&rule, &new_start, &new)).then_some(new)
    };
    let mut dropped = HashSet::new();
    let mut replaced = HashMap::new();
    for i in top_level(&after.lines, after.master) {
        if prop_name(&after.lines[i]) != "EXDATE" {
            continue;
        }
        let values = after.lines[i].rsplit(':').next().unwrap_or_default();
        let kept: Vec<String> = values.split(',').filter_map(&moved).collect();
        if kept.is_empty() {
            dropped.insert(i);
        } else {
            replaced.insert(i, format!("EXDATE{}:{}", after.form, kept.join(",")));
        }
    }
    let value = |line: &str| {
        line.rsplit(':')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    for range in vevent_ranges(&after.lines) {
        let own = top_level(&after.lines, range);
        let find = |name: &str| {
            own.iter()
                .copied()
                .find(|&i| prop_name(&after.lines[i]) == name)
        };
        let Some(at) = find("RECURRENCE-ID") else {
            continue;
        };
        let old_id = value(&after.lines[at]);
        let Some(new) = moved(&old_id) else {
            dropped.extend(range.0..=range.1);
            continue;
        };
        replaced.insert(at, format!("RECURRENCE-ID{}:{new}", after.form));
        // An occurrence edited without a new time moves with the series.
        let Some(start) = find("DTSTART").filter(|&i| value(&after.lines[i]) == old_id) else {
            continue;
        };
        replaced.insert(start, format!("DTSTART{}:{new}", after.form));
        let shift = compact_secs(&new)
            .zip(compact_secs(&old_id))
            .map(|(a, b)| a - b);
        if let (Some(end), Some(shift)) = (find("DTEND"), shift) {
            let (head, end_value) = after.lines[end].rsplit_once(':').unwrap_or_default();
            let end_value = end_value.trim();
            let moved_end = if end_value.len() <= 8 {
                crate::ical_tz::shift_date(end_value, shift.div_euclid(86_400))
            } else {
                let utc = end_value.ends_with(['Z', 'z']);
                crate::ical_tz::shift_local(end_value.trim_end_matches(['Z', 'z']), shift)
                    .map(|v| if utc { v + "Z" } else { v })
            };
            if let Some(moved_end) = moved_end {
                replaced.insert(end, format!("{head}:{moved_end}"));
            }
        }
    }
    let mut out = String::new();
    for (i, line) in after.lines.iter().enumerate() {
        if dropped.contains(&i) {
            continue;
        }
        out.push_str(replaced.get(&i).unwrap_or(line));
        out.push_str("\r\n");
    }
    out
}

/// Content lines, each with its folded continuation lines (CRLF-joined).
fn logical_lines(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines().map(|l| l.trim_end_matches('\r')) {
        match out.last_mut() {
            Some(last) if line.starts_with([' ', '\t']) => {
                last.push_str("\r\n");
                last.push_str(line);
            }
            _ if line.is_empty() => {}
            _ => out.push(line.to_owned()),
        }
    }
    out
}

/// Upper-case property name, as `crate::pim::lines` reads it.
fn prop_name(line: &str) -> String {
    let head = line.split(':').next().unwrap_or("");
    let raw = head.split(';').next().unwrap_or("");
    // Strip optional vCard property group prefix (e.g. `item1.TEL`).
    raw.rsplit('.').next().unwrap_or(raw).to_ascii_uppercase()
}

/// `(BEGIN, END)` line indices of each VEVENT.
fn vevent_ranges(lines: &[String]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, line) in lines.iter().enumerate() {
        if line.eq_ignore_ascii_case("BEGIN:VEVENT") {
            start = Some(i);
        } else if line.eq_ignore_ascii_case("END:VEVENT")
            && let Some(begin) = start.take()
        {
            out.push((begin, i));
        }
    }
    out
}

/// Indices of a VEVENT's own properties (not those of a nested VALARM).
fn top_level(lines: &[String], (start, end): (usize, usize)) -> Vec<usize> {
    let mut depth = 0usize;
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate().take(end).skip(start + 1) {
        match prop_name(line).as_str() {
            "BEGIN" => depth += 1,
            "END" => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(i),
            _ => {}
        }
    }
    out
}

fn mailto(value: &str) -> String {
    let v = value.trim();
    v.strip_prefix("mailto:")
        .or_else(|| v.strip_prefix("MAILTO:"))
        .unwrap_or(v)
        .to_owned()
}

/// A property parameter value (`CN="Ann Example"` -> `Ann Example`).
fn param(params: &str, name: &str) -> Option<String> {
    params.split(';').find_map(|p| {
        let (key, value) = p.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().trim_matches('"').to_owned())
    })
}

const WEEKDAYS: [(&str, u8); 7] = [
    ("SU", 1),
    ("MO", 2),
    ("TU", 4),
    ("WE", 8),
    ("TH", 16),
    ("FR", 32),
    ("SA", 64),
];

/// RRULE -> ActiveSync `Calendar:Recurrence` (daily, weekly, monthly,
/// monthly-nth, yearly, yearly-nth).
fn recurrence_from(rule: &str, dtstart: Option<(&str, &str)>) -> Option<Element> {
    let parts: BTreeMap<String, String> = rule
        .split(';')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_ascii_uppercase(), v.to_owned()))
        .collect();
    let has_byday = parts.contains_key("BYDAY");
    let kind = match parts.get("FREQ")?.to_ascii_uppercase().as_str() {
        "DAILY" => "0",
        "WEEKLY" => "1",
        "MONTHLY" if has_byday => "3",
        "MONTHLY" => "2",
        "YEARLY" if has_byday => "6",
        "YEARLY" => "5",
        _ => return None,
    };
    let start_date = dtstart
        .and_then(|(_, val)| crate::pim::parse_ics(val))
        .map(|((d, _), _)| d);
    let mut recurrence =
        Element::new("Calendar:Recurrence").with(Element::text("Calendar:Type", kind));
    if let Some(interval) = parts
        .get("INTERVAL")
        .filter(|i| i.parse::<u32>().is_ok_and(|n| n >= 1))
    {
        recurrence.push(Element::text("Calendar:Interval", interval.as_str()));
    }
    if let Some(until) = parts.get("UNTIL") {
        recurrence.push(Element::text("Calendar:Until", eas_time(until)));
    }
    if let Some(count) = parts
        .get("COUNT")
        .filter(|c| c.parse::<u32>().is_ok_and(|n| n >= 1))
    {
        recurrence.push(Element::text("Calendar:Occurrences", count.as_str()));
    }
    if kind == "2" || kind == "5" {
        if let Some(month_day) = parts
            .get("BYMONTHDAY")
            .and_then(|v| v.split(',').next())
            .filter(|d| d.parse::<u32>().is_ok_and(|n| (1..=31).contains(&n)))
        {
            recurrence.push(Element::text("Calendar:DayOfMonth", month_day));
        } else if let Some(d) = start_date {
            recurrence.push(Element::text("Calendar:DayOfMonth", d.day().to_string()));
        }
    }
    if kind == "5" || kind == "6" {
        if let Some(month) = parts
            .get("BYMONTH")
            .and_then(|v| v.split(',').next())
            .filter(|m| m.parse::<u32>().is_ok_and(|n| (1..=12).contains(&n)))
        {
            recurrence.push(Element::text("Calendar:MonthOfYear", month));
        } else if let Some(d) = start_date {
            recurrence.push(Element::text(
                "Calendar:MonthOfYear",
                u8::from(d.month()).to_string(),
            ));
        }
    }
    if let Some(days) = parts.get("BYDAY") {
        let first = days.split(',').next().unwrap_or("").trim();
        let pos: String = first
            .chars()
            .take_while(|c| *c == '-' || *c == '+' || c.is_ascii_digit())
            .collect();
        let week = match pos.as_str() {
            "1" | "+1" => Some("1"),
            "2" | "+2" => Some("2"),
            "3" | "+3" => Some("3"),
            "4" | "+4" => Some("4"),
            "5" | "+5" | "-1" => Some("5"),
            _ => None,
        };
        if let Some(week) = week {
            recurrence.push(Element::text("Calendar:WeekOfMonth", week));
        }
        let mask: u8 = days
            .split(',')
            .filter_map(|d| {
                let code = d
                    .trim()
                    .trim_start_matches(|c: char| c == '-' || c == '+' || c.is_ascii_digit());
                WEEKDAYS
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(code))
                    .map(|(_, bit)| bit)
            })
            .fold(0, |mask, bit| mask | bit);
        if mask != 0 {
            recurrence.push(Element::text("Calendar:DayOfWeek", mask.to_string()));
        }
    } else if kind == "1"
        && let Some(d) = start_date
    {
        let bit = match d.weekday() {
            time::Weekday::Sunday => 1,
            time::Weekday::Monday => 2,
            time::Weekday::Tuesday => 4,
            time::Weekday::Wednesday => 8,
            time::Weekday::Thursday => 16,
            time::Weekday::Friday => 32,
            time::Weekday::Saturday => 64,
        };
        recurrence.push(Element::text("Calendar:DayOfWeek", bit.to_string()));
    }
    Some(recurrence)
}

/// ActiveSync `Calendar:Recurrence` -> RRULE.
fn rrule_from(recurrence: &Element) -> Option<String> {
    let text = |n: &str| {
        recurrence
            .child(n)
            .and_then(Element::value)
            .unwrap_or_default()
    };
    let freq = match text("Calendar:Type").trim() {
        "0" => "DAILY",
        "1" => "WEEKLY",
        "2" | "3" => "MONTHLY",
        "5" | "6" => "YEARLY",
        _ => return None,
    };
    let mut rule = format!("FREQ={freq}");
    if let Ok(interval) = text("Calendar:Interval").trim().parse::<u32>()
        && interval >= 1
    {
        rule.push_str(&format!(";INTERVAL={interval}"));
    }
    if let Ok(count) = text("Calendar:Occurrences").trim().parse::<u32>()
        && count >= 1
    {
        rule.push_str(&format!(";COUNT={count}"));
    } else {
        let digits: String = text("Calendar:Until")
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        if digits.len() >= 14 {
            rule.push_str(&format!(";UNTIL={}T{}Z", &digits[..8], &digits[8..14]));
        }
    }
    if let Ok(day) = text("Calendar:DayOfMonth").trim().parse::<u32>()
        && (1..=31).contains(&day)
    {
        rule.push_str(&format!(";BYMONTHDAY={day}"));
    }
    if let Ok(month) = text("Calendar:MonthOfYear").trim().parse::<u32>()
        && (1..=12).contains(&month)
    {
        rule.push_str(&format!(";BYMONTH={month}"));
    }
    if let Ok(mask) = text("Calendar:DayOfWeek").trim().parse::<u8>() {
        let prefix = match text("Calendar:WeekOfMonth").trim().parse::<u8>().ok() {
            Some(5) => "-1".to_owned(),
            Some(w @ 1..=4) => w.to_string(),
            _ => String::new(),
        };
        let codes: Vec<&str> = WEEKDAYS
            .iter()
            .filter(|(_, bit)| mask & bit != 0)
            .map(|(name, _)| *name)
            .collect();
        if codes.len() > 1 && !prefix.is_empty() {
            rule.push_str(&format!(";BYDAY={};BYSETPOS={prefix}", codes.join(",")));
        } else if !codes.is_empty() {
            let days: Vec<String> = codes
                .into_iter()
                .map(|name| format!("{prefix}{name}"))
                .collect();
            rule.push_str(&format!(";BYDAY={}", days.join(",")));
        }
    }
    Some(rule)
}

// ---- admin: mobile devices --------------------------------------------

type AdminState = (Arc<ActiveSync>, Arc<dyn AdminAuthorizer + Send + Sync>);

fn admin_reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn list_devices(
    State((sync, authorizer)): State<AdminState>,
    headers: HeaderMap,
) -> Response {
    if !authorizer.authorize(&headers) {
        return admin_reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let root = sync.state_root.clone();
    let devices = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for user in std::fs::read_dir(&root).into_iter().flatten().flatten() {
            let address = user.file_name().to_string_lossy().into_owned();
            for device in std::fs::read_dir(user.path())
                .into_iter()
                .flatten()
                .flatten()
            {
                let record: DeviceRecord =
                    read_json(&device.path().join("device.json")).unwrap_or_default();
                out.push(json!({
                    "address": address,
                    "device": device.file_name().to_string_lossy(),
                    "device_type": record.device_type,
                    "user_agent": record.user_agent,
                    "first_seen": iso_time(record.first_seen),
                    "last_seen": iso_time(record.last_seen),
                    "blocked": device.path().join("blocked").exists(),
                    "wipe_pending": device.path().join("wipe").exists(),
                }));
                if out.len() >= 10_000 {
                    return out;
                }
            }
        }
        out
    })
    .await
    .unwrap_or_default();
    Json(json!({ "devices": devices })).into_response()
}

#[derive(Deserialize)]
struct DeviceKey {
    address: String,
    device: String,
    #[serde(default)]
    blocked: bool,
}

async fn block_device(
    State((sync, authorizer)): State<AdminState>,
    headers: HeaderMap,
    Json(request): Json<DeviceKey>,
) -> Response {
    if !authorizer.authorize(&headers) {
        return admin_reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(dir) = sync.device_dir(&request.address.to_ascii_lowercase(), &request.device) else {
        return admin_reply(StatusCode::BAD_REQUEST, "invalid device");
    };
    let result = tokio::task::spawn_blocking(move || {
        let marker = dir.join("blocked");
        if request.blocked {
            std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&marker, b""))
        } else {
            match std::fs::remove_file(&marker) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                other => other,
            }
        }
    })
    .await;
    match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        _ => admin_reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not change the device",
        ),
    }
}

async fn wipe_device(
    State((sync, authorizer)): State<AdminState>,
    headers: HeaderMap,
    Json(request): Json<DeviceKey>,
) -> Response {
    if !authorizer.authorize(&headers) {
        return admin_reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(dir) = sync.device_dir(&request.address.to_ascii_lowercase(), &request.device) else {
        return admin_reply(StatusCode::BAD_REQUEST, "invalid device");
    };
    let result = tokio::task::spawn_blocking(move || {
        if !dir.is_dir() {
            return Err(StatusCode::NOT_FOUND);
        }
        std::fs::write(dir.join("wipe"), b"").map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await;
    match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(StatusCode::NOT_FOUND)) => admin_reply(StatusCode::NOT_FOUND, "no such device"),
        _ => admin_reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not request the wipe",
        ),
    }
}

async fn show_policy(State((sync, authorizer)): State<AdminState>, headers: HeaderMap) -> Response {
    if !authorizer.authorize(&headers) {
        return admin_reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let root = sync.state_root.clone();
    match tokio::task::spawn_blocking(move || load_policy(&root)).await {
        Ok(policy) => Json(policy).into_response(),
        Err(_) => admin_reply(StatusCode::SERVICE_UNAVAILABLE, "could not read the policy"),
    }
}

async fn update_policy(
    State((sync, authorizer)): State<AdminState>,
    headers: HeaderMap,
    Json(policy): Json<DevicePolicy>,
) -> Response {
    if !authorizer.authorize(&headers) {
        return admin_reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if policy.min_password_length > 16 {
        return admin_reply(StatusCode::BAD_REQUEST, "the minimum length is at most 16");
    }
    let path = sync.state_root.join("policy.json");
    let saved = policy;
    match tokio::task::spawn_blocking(move || write_json(&path, &saved)).await {
        Ok(Ok(())) => Json(policy).into_response(),
        _ => admin_reply(StatusCode::SERVICE_UNAVAILABLE, "could not save the policy"),
    }
}

async fn remove_device(
    State((sync, authorizer)): State<AdminState>,
    headers: HeaderMap,
    Query(request): Query<DeviceKey>,
) -> Response {
    if !authorizer.authorize(&headers) {
        return admin_reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(dir) = sync.device_dir(&request.address.to_ascii_lowercase(), &request.device) else {
        return admin_reply(StatusCode::BAD_REQUEST, "invalid device");
    };
    match tokio::task::spawn_blocking(move || std::fs::remove_dir_all(&dir)).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            admin_reply(StatusCode::NOT_FOUND, "no such device")
        }
        _ => admin_reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not remove the device",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_from_web_pages_are_refused() {
        let mut headers = HeaderMap::new();
        assert!(!from_browser_page(&headers), "native client");
        headers.insert("sec-fetch-site", HeaderValue::from_static("none"));
        assert!(!from_browser_page(&headers));
        headers.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(from_browser_page(&headers));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.test"),
        );
        assert!(from_browser_page(&headers));
    }

    fn message(uid: u32, raw: &str, seen: bool) -> Message {
        Message {
            uid,
            flags: if seen {
                vec!["\\Seen".into()]
            } else {
                Vec::new()
            },
            internal_date: "07-Feb-2024 12:00:00 +0100".into(),
            raw: raw.as_bytes().to_vec(),
            size: raw.len() as u64,
            source: None,
            modseq: 0,
        }
    }

    #[tokio::test]
    async fn anonymous_request_is_refused_before_the_body_is_read() {
        use tower::ServiceExt;
        let root = tempfile::tempdir().unwrap();
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let router = Arc::new(ActiveSync::new(
            root.path().join("mail"),
            root.path().join("activesync"),
            SmtpAuthenticator::new("postgres://u:p@127.0.0.1:1/x", Default::default()).unwrap(),
            crate::submit::default_throttle(),
            stop,
        ))
        .router();
        // A body that never arrives: reading it would hang the request.
        let body = axum::body::Body::from_stream(futures_util::stream::pending::<
            Result<Bytes, std::io::Error>,
        >());
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(format!("{PATH}?Cmd=Sync&User=a&DeviceId=d&DeviceType=t"))
            .body(body)
            .unwrap();
        let response = tokio::time::timeout(Duration::from_secs(5), router.oneshot(request))
            .await
            .expect("refused without reading the body")
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn body_read_errors_map_to_413_or_400() {
        use axum::body::Body;
        const LONG: Duration = Duration::from_secs(5);
        let none = HeaderMap::new();
        assert_eq!(
            read_body(&none, Body::from("abc"), 3, LONG).await.unwrap(),
            Bytes::from("abc")
        );
        let too_big = read_body(&none, Body::from("abcd"), 3, LONG).await;
        assert_eq!(too_big.unwrap_err(), StatusCode::PAYLOAD_TOO_LARGE);
        let mut declared = HeaderMap::new();
        declared.insert(header::CONTENT_LENGTH, HeaderValue::from_static("4"));
        // Refused from the header alone: the body is never polled.
        let pending =
            Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
        assert_eq!(
            read_body(&declared, pending, 3, LONG).await.unwrap_err(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let broken = Body::from_stream(futures_util::stream::iter([Err::<Bytes, _>(
            std::io::Error::other("aborted"),
        )]));
        assert_eq!(
            read_body(&none, broken, 3, LONG).await.unwrap_err(),
            StatusCode::BAD_REQUEST
        );
        // A trickled body is cut off at the deadline.
        let pending =
            Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
        assert_eq!(
            read_body(&none, pending, 3, Duration::from_millis(20))
                .await
                .unwrap_err(),
            StatusCode::REQUEST_TIMEOUT
        );
    }

    #[test]
    fn lone_line_ends_are_normalised_for_submission() {
        assert_eq!(
            crlf_lines(b"\nSubject: a\nTo: b\r\n\r\nx\ry\r\r\nz\n"),
            b"\r\nSubject: a\r\nTo: b\r\n\r\nxy\r\nz\r\n"
        );
    }

    #[test]
    fn stale_devices_are_pruned_at_the_cap() {
        let root = tempfile::tempdir().unwrap();
        let user = root.path().join("ann@example.test");
        let old = DeviceRecord {
            last_seen: crate::util::unix_now() - STALE_DEVICE_SECS - 10,
            ..Default::default()
        };
        for n in 0..MAX_DEVICES {
            let dir = user.join(format!("dev{n}"));
            std::fs::create_dir_all(&dir).unwrap();
            if n < 2 {
                write_json(&dir.join("device.json"), &old).unwrap();
            }
        }
        // dev0 is stale but blocked: it stays.
        std::fs::write(user.join("dev0/blocked"), b"").unwrap();
        assert!(device_admitted(&user.join("new")));
        assert!(user.join("dev0").is_dir(), "blocked device kept");
        assert!(!user.join("dev1").exists(), "stale device pruned");
        assert!(user.join("dev2").is_dir(), "no record: kept");
    }

    async fn decoded(response: Response) -> Element {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        wbxml::decode(&bytes).unwrap()
    }

    fn collection(doc: &Element) -> &Element {
        doc.child("AirSync:Collections")
            .unwrap()
            .child("AirSync:Collection")
            .unwrap()
    }

    fn sync_request(key: &str, commands: Option<Element>) -> Element {
        let mut collection = Element::new("AirSync:Collection")
            .with(Element::text("AirSync:SyncKey", key))
            .with(Element::text("AirSync:CollectionId", "INBOX"));
        if let Some(commands) = commands {
            collection.push(commands);
        }
        Element::new("AirSync:Sync").with(Element::new("AirSync:Collections").with(collection))
    }

    #[tokio::test]
    async fn folder_sync_and_mail_sync_with_flags_retry_and_bad_keys() {
        let root = tempfile::tempdir().unwrap();
        let mail_root = root.path().join("mail");
        let inbox = mail_root.join("example.test/ann/Maildir");
        let maildir = crate::maildir::Maildir::create(&inbox).unwrap();
        let limits = crate::maildir::MaildirLimits::default();
        for subject in ["one", "two"] {
            maildir
                .deliver(
                    format!("Subject: {subject}\r\nFrom: b@example.org\r\n\r\nbody {subject}\r\n")
                        .as_bytes(),
                    limits,
                )
                .unwrap();
        }
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let state = Arc::new(ActiveSync::new(
            mail_root,
            root.path().join("activesync"),
            SmtpAuthenticator::new("postgres://u:p@127.0.0.1:1/x", Default::default()).unwrap(),
            crate::submit::default_throttle(),
            stop,
        ));
        let session = Session {
            state,
            address: "ann@example.test".into(),
            device_dir: root.path().join("activesync/ann@example.test/dev1"),
            version: 141,
            grant: None,
        };

        let folders = decoded(
            session.folder_sync(Some(
                &Element::new("FolderHierarchy:FolderSync")
                    .with(Element::text("FolderHierarchy:SyncKey", "0")),
            )),
        )
        .await;
        assert_eq!(folders.child_text("FolderHierarchy:SyncKey"), Some("1"));
        let adds: Vec<_> = folders
            .child("FolderHierarchy:Changes")
            .unwrap()
            .children_named("FolderHierarchy:Add")
            .collect();
        assert!(adds.iter().any(
            |a| a.child_text("FolderHierarchy:ServerId") == Some("INBOX")
                && a.child_text("FolderHierarchy:Type") == Some("2")
        ));
        let stale = decoded(
            session.folder_sync(Some(
                &Element::new("FolderHierarchy:FolderSync")
                    .with(Element::text("FolderHierarchy:SyncKey", "7")),
            )),
        )
        .await;
        assert_eq!(stale.child_text("FolderHierarchy:Status"), Some("9"));

        let first = decoded(session.sync(Some(&sync_request("0", None)))).await;
        assert_eq!(collection(&first).child_text("AirSync:SyncKey"), Some("1"));
        let full = decoded(session.sync(Some(&sync_request("1", None)))).await;
        let c = collection(&full);
        assert_eq!(c.child_text("AirSync:SyncKey"), Some("2"));
        let added: Vec<String> = c
            .child("AirSync:Commands")
            .unwrap()
            .children_named("AirSync:Add")
            .map(|a| a.child_text("AirSync:ServerId").unwrap().to_owned())
            .collect();
        assert_eq!(added.len(), 2);

        // The phone marks one read; the server records it and does not echo it.
        let change = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", added[0].as_str()))
                .with(
                    Element::new("AirSync:ApplicationData").with(Element::text("Email:Read", "1")),
                ),
        );
        let changed = decoded(session.sync(Some(&sync_request("2", Some(change))))).await;
        assert!(collection(&changed).child("AirSync:Commands").is_none());
        let uid = uid_of(&added[0], "INBOX").unwrap();
        let snapshot = session
            .mailbox()
            .unwrap()
            .snapshot("INBOX")
            .unwrap()
            .unwrap();
        assert!(
            snapshot
                .messages
                .iter()
                .any(|m| m.uid == uid && m.flags.iter().any(|f| f == "\\Seen"))
        );

        // New mail arrives; a retried key 2 still works, a random key resets.
        maildir
            .deliver(b"Subject: three\r\n\r\nx\r\n", limits)
            .unwrap();
        let next = decoded(session.sync(Some(&sync_request("3", None)))).await;
        assert_eq!(
            collection(&next)
                .child("AirSync:Commands")
                .unwrap()
                .children
                .len(),
            1
        );
        let retry = decoded(session.sync(Some(&sync_request("3", None)))).await;
        assert_eq!(collection(&retry).child_text("AirSync:Status"), Some("1"));
        let bad = decoded(session.sync(Some(&sync_request("99", None)))).await;
        assert_eq!(collection(&bad).child_text("AirSync:Status"), Some("3"));
        let inbox_only = ["INBOX".to_owned()];
        let mut tokens = HashMap::new();
        assert!(session.changed_folders(&inbox_only, &mut tokens).is_empty());

        // Ping skips a folder whose change token stayed equal since its last
        // check without a change, and lists it again once the token moves.
        let old = std::time::SystemTime::now() - Duration::from_secs(3600);
        for path in ["new", "cur", "dovecot-uidlist", "rmail-modseq"] {
            std::fs::File::open(inbox.join(path))
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        assert!(session.changed_folders(&inbox_only, &mut tokens).is_empty());
        assert!(tokens.contains_key("INBOX"));
        // The phone's state now differs, but the folder did not change.
        write_json(
            &session.collection_path("INBOX"),
            &CollectionState::default(),
        )
        .unwrap();
        assert!(session.changed_folders(&inbox_only, &mut tokens).is_empty());
        assert_eq!(
            session.changed_folders(&inbox_only, &mut HashMap::new()),
            inbox_only
        );
        maildir
            .deliver(b"Subject: four\r\n\r\nx\r\n", limits)
            .unwrap();
        assert_eq!(
            session.changed_folders(&inbox_only, &mut tokens),
            inbox_only
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn moving_into_junk_trains_rspamd() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.ends_with(b"cheap pills\r\n") {
                let read = stream.read(&mut chunk).await.unwrap();
                assert!(read > 0);
                request.extend_from_slice(&chunk[..read]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n{\"success\":true}")
                .await
                .unwrap();
            String::from_utf8(request).unwrap()
        });
        let (learner, worker) = crate::spam_learn::from_lookup(|key| match key {
            "RSPAMD_HOST" => Some("127.0.0.1".into()),
            "RSPAMD_CONTROLLER_PORT" => Some(port.clone()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        tokio::spawn(worker.run(stop.clone()));

        let root = tempfile::tempdir().unwrap();
        let mail_root = root.path().join("mail");
        crate::maildir::Maildir::create(mail_root.join("example.test/ann/Maildir"))
            .unwrap()
            .deliver(
                b"Subject: offer\r\n\r\ncheap pills\r\n",
                crate::maildir::MaildirLimits::default(),
            )
            .unwrap();
        let state = Arc::new(
            ActiveSync::new(
                mail_root,
                root.path().join("activesync"),
                SmtpAuthenticator::new("postgres://u:p@127.0.0.1:1/x", Default::default()).unwrap(),
                crate::submit::default_throttle(),
                stop,
            )
            .with_learner(Some(learner)),
        );
        let session = Session {
            state,
            address: "ann@example.test".into(),
            device_dir: root.path().join("activesync/ann@example.test/dev1"),
            version: 141,
            grant: None,
        };
        let mut mailbox = session.mailbox().unwrap();
        mailbox.create_mailbox("Junk").unwrap();
        let uid = mailbox.snapshot("INBOX").unwrap().unwrap().messages[0].uid;
        let request = Element::new("Move:MoveItems").with(
            Element::new("Move:Move")
                .with(Element::text("Move:SrcMsgId", server_id("INBOX", uid)))
                .with(Element::text("Move:SrcFldId", "INBOX"))
                .with(Element::text("Move:DstFldId", "Junk")),
        );
        let moved = tokio::task::spawn_blocking(move || session.move_items(Some(&request)))
            .await
            .unwrap();
        let moved = decoded(moved).await;
        assert_eq!(
            moved
                .child("Move:Response")
                .unwrap()
                .child_text("Move:Status"),
            Some("3")
        );
        let request = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("learned")
            .unwrap();
        assert!(request.starts_with("POST /learnspam "), "{request}");
    }

    #[tokio::test]
    async fn move_items_reports_the_uid_the_message_really_got() {
        let root = tempfile::tempdir().unwrap();
        crate::maildir::Maildir::create(root.path().join("mail/example.test/ann/Maildir"))
            .unwrap()
            .deliver(
                b"Subject: moved\r\n\r\nm\r\n",
                crate::maildir::MaildirLimits::default(),
            )
            .unwrap();
        let session = test_session(root.path(), None);
        let mut mailbox = session.mailbox().unwrap();
        mailbox.create_mailbox("Archive").unwrap();
        let uid = mailbox.snapshot("INBOX").unwrap().unwrap().messages[0].uid;
        // Read before something else lands in the destination: UIDNEXT is stale.
        let guess = mailbox.snapshot("Archive").unwrap().unwrap().uid_next;
        let other = mailbox
            .append("Archive", b"Subject: delivered\r\n\r\nd\r\n", &[])
            .unwrap();
        assert_eq!(other, guess);
        let (moved, pairs) = mailbox
            .copy_mapped("INBOX", &[uid], "Archive", true)
            .unwrap();
        assert_eq!(moved, vec![uid]);
        let target = pairs[0].1;
        assert_eq!(pairs, vec![(uid, target)]);
        assert_ne!(target, guess);
        let message = load_message(&mailbox, "Archive", target).unwrap();
        assert!(String::from_utf8_lossy(&message.raw).contains("Subject: moved"));

        // Through MoveItems too: the DstMsgId names the moved message.
        mailbox
            .append("Archive", b"Subject: second\r\n\r\ns\r\n", &[])
            .unwrap();
        let request = Element::new("Move:MoveItems").with(
            Element::new("Move:Move")
                .with(Element::text("Move:SrcMsgId", server_id("Archive", target)))
                .with(Element::text("Move:SrcFldId", "Archive"))
                .with(Element::text("Move:DstFldId", "INBOX")),
        );
        let reply = decoded(session.move_items(Some(&request))).await;
        let response = reply.child("Move:Response").unwrap();
        assert_eq!(response.child_text("Move:Status"), Some("3"));
        let (folder, back) = split_id(response.child_text("Move:DstMsgId").unwrap()).unwrap();
        assert_eq!(folder, "INBOX");
        let message = load_message(&mailbox, "INBOX", back).unwrap();
        assert!(String::from_utf8_lossy(&message.raw).contains("Subject: moved"));
    }

    fn test_session(root: &Path, sieve: Option<Arc<crate::sieve_store::SieveLibrary>>) -> Session {
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let state = ActiveSync::new(
            root.join("mail"),
            root.join("activesync"),
            SmtpAuthenticator::new("postgres://u:p@127.0.0.1:1/x", Default::default()).unwrap(),
            crate::submit::default_throttle(),
            stop,
        )
        .with_sieve(sieve);
        Session {
            state: Arc::new(state),
            address: "ann@example.test".into(),
            device_dir: root.join("activesync/ann@example.test/dev1"),
            version: 141,
            grant: None,
        }
    }

    fn oof_set(state: &str, message: &str) -> Element {
        Element::new("Settings:Settings").with(
            Element::new("Settings:Oof").with(
                Element::new("Settings:Set")
                    .with(Element::text("Settings:OofState", state))
                    .with(
                        Element::new("Settings:OofMessage")
                            .with(Element::new("Settings:AppliesToInternal"))
                            .with(Element::text("Settings:Enabled", "1"))
                            .with(Element::text("Settings:ReplyMessage", message))
                            .with(Element::text("Settings:BodyType", "HTML")),
                    ),
            ),
        )
    }

    async fn oof_status(session: &Session, request: &Element) -> (String, Element) {
        let doc = decoded(session.settings(Some(request))).await;
        let oof = doc.child("Settings:Oof").unwrap().clone();
        (oof.child_text("Settings:Status").unwrap().to_owned(), oof)
    }

    #[tokio::test]
    async fn out_of_office_reads_and_writes_the_webmail_vacation_script() {
        let root = tempfile::tempdir().unwrap();
        let sieve = crate::sieve_store::SieveLibrary::shared(&root.path().join("sieve")).unwrap();
        let session = test_session(root.path(), Some(sieve.clone()));
        let get =
            Element::new("Settings:Settings").with(Element::new("Settings:Oof").with(
                Element::new("Settings:Get").with(Element::text("Settings:BodyType", "Text")),
            ));
        let (status, oof) = oof_status(&session, &get).await;
        assert_eq!(status, "1");
        let got = oof.child("Settings:Get").unwrap();
        assert_eq!(got.child_text("Settings:OofState"), Some("0"));
        assert_eq!(got.children_named("Settings:OofMessage").count(), 3);

        // Enabling without a message is refused like the webmail form.
        assert_eq!(oof_status(&session, &oof_set("1", " ")).await.0, "5");
        assert_eq!(oof_status(&session, &oof_set("2", "x")).await.0, "2");
        assert_eq!(oof_status(&session, &oof_set("3", "x")).await.0, "5");
        assert_eq!(
            oof_status(&session, &oof_set("1", "<p>Away</p>")).await.0,
            "1"
        );
        let script = sieve.read("ann@example.test").unwrap().unwrap();
        assert!(script.contains("vacation :days 7"), "{script}");
        assert!(script.contains("\"Away\""), "{script}");
        // Spam filing (the no-script default) survives the change.
        assert!(script.contains("fileinto \"Junk\""), "{script}");
        let settings = crate::webmail::stored_settings(Some(&script)).unwrap();
        assert!(settings.vacation.enabled);
        let (_, oof) = oof_status(&session, &get).await;
        let got = oof.child("Settings:Get").unwrap();
        assert_eq!(got.child_text("Settings:OofState"), Some("1"));
        assert_eq!(
            got.child("Settings:OofMessage")
                .unwrap()
                .child_text("Settings:ReplyMessage"),
            Some("Away")
        );
        // Turning it off keeps the message for next time.
        assert_eq!(oof_status(&session, &oof_set("0", "")).await.0, "1");
        let settings =
            crate::webmail::stored_settings(sieve.read("ann@example.test").unwrap().as_deref())
                .unwrap();
        assert!(!settings.vacation.enabled);
        assert_eq!(settings.vacation.message, "Away");

        // A hand-written script is never replaced.
        sieve.write("ann@example.test", "keep;\n").unwrap();
        assert_eq!(oof_status(&session, &oof_set("1", "x")).await.0, "3");
        assert_eq!(
            sieve.read("ann@example.test").unwrap().as_deref(),
            Some("keep;\n")
        );
        // Without a Sieve store there is nothing to read or write.
        let bare = test_session(root.path(), None);
        assert_eq!(oof_status(&bare, &get).await.0, "4");
    }

    #[test]
    fn gal_results_are_ranged_and_stay_in_the_own_domain() {
        assert_eq!(gal_range(None), Some((0, 99)));
        assert_eq!(gal_range(Some("5-1000")), Some((5, 104)));
        assert_eq!(gal_range(Some("3-1")), None);
        assert_eq!(gal_range(Some("x")), None);
        assert_eq!(gal_range(Some("5000-5001")), None);
        let rows = vec![
            ("amy@example.test".to_owned(), Some("Amy A".to_owned())),
            ("eve@evil.test".to_owned(), Some("Eve".to_owned())),
            ("bob@example.test".to_owned(), None),
            ("cat@example.test".to_owned(), Some(" ".to_owned())),
        ];
        let store = gal_store(&rows, "example.test", (1, 5));
        assert_eq!(store.child_text("Search:Total"), Some("3"));
        assert_eq!(store.child_text("Search:Range"), Some("1-2"));
        let results: Vec<_> = store
            .children_named("Search:Result")
            .map(|r| r.child("Search:Properties").unwrap())
            .collect();
        assert_eq!(results.len(), 2);
        assert_eq!(
            results[0].child_text("GAL:EmailAddress"),
            Some("bob@example.test")
        );
        assert_eq!(
            results[0].child_text("GAL:DisplayName"),
            Some("bob@example.test")
        );
        assert_eq!(results[0].child_text("GAL:Alias"), Some("bob"));
        let all = gal_store(&rows, "example.test", (0, 99));
        assert!(
            !wbxml::encode(&all).windows(4).any(|w| w == b"evil"),
            "never another domain"
        );
        let empty = gal_store(&rows, "example.test", (10, 20));
        assert_eq!(empty.child_text("Search:Total"), Some("3"));
        assert!(empty.child("Search:Range").is_none());
    }

    #[tokio::test]
    async fn search_refuses_other_stores_and_bad_requests() {
        let root = tempfile::tempdir().unwrap();
        let store_status = |doc: &Element| {
            doc.child("Search:Response")
                .and_then(|r| r.child("Search:Store"))
                .and_then(|s| s.child_text("Search:Status"))
                .map(str::to_owned)
        };
        let search = |name: &str, query: &str| {
            Element::new("Search:Search").with(
                Element::new("Search:Store")
                    .with(Element::text("Search:Name", name))
                    .with(Element::text("Search:Query", query)),
            )
        };
        let session = || test_session(root.path(), None);
        let doc = decoded(session().search(Some(search("Mailbox", "x"))).await).await;
        assert_eq!(store_status(&doc).as_deref(), Some("2"));
        let doc = decoded(session().search(Some(search("GAL", " "))).await).await;
        assert_eq!(store_status(&doc).as_deref(), Some("2"));
        let doc = decoded(
            session()
                .search(Some(search("GAL", &"a".repeat(300))))
                .await,
        )
        .await;
        assert_eq!(store_status(&doc).as_deref(), Some("2"));
        // No directory configured: server error, not an empty address book.
        let doc = decoded(session().search(Some(search("GAL", "amy"))).await).await;
        assert_eq!(store_status(&doc).as_deref(), Some("3"));
        let doc = decoded(session().search(None).await).await;
        assert_eq!(doc.child_text("Search:Status"), Some("2"));
    }

    #[tokio::test]
    async fn drafts_written_on_the_phone_are_filed_and_edited() {
        let root = tempfile::tempdir().unwrap();
        let maildir = root.path().join("mail/example.test/ann/Maildir");
        crate::maildir::Maildir::create(&maildir).unwrap();
        crate::maildir::Maildir::create(maildir.join(".Drafts")).unwrap();
        let session = test_session(root.path(), None);
        let drafts = |key: &str, commands: Element| {
            Element::new("AirSync:Sync").with(
                Element::new("AirSync:Collections").with(
                    Element::new("AirSync:Collection")
                        .with(Element::text("AirSync:SyncKey", key))
                        .with(Element::text("AirSync:CollectionId", "Drafts"))
                        .with(commands),
                ),
            )
        };
        let add = |client: &str, data: Element| {
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", client))
                .with(data)
        };
        let body = |text: &str| {
            Element::new("AirSyncBase:Body")
                .with(Element::text("AirSyncBase:Type", "1"))
                .with(Element::text("AirSyncBase:Data", text))
        };
        let first =
            decoded(session.sync(Some(&drafts("0", Element::new("AirSync:Commands"))))).await;
        assert_eq!(collection(&first).child_text("AirSync:Status"), Some("1"));
        let commands = Element::new("AirSync:Commands")
            .with(add(
                "c1",
                Element::new("AirSync:ApplicationData")
                    .with(Element::text("Email:To", "\"Bob\" <bob@example.org>"))
                    .with(Element::text("Email2:Bcc", "carol@example.net"))
                    .with(Element::text("Email:Subject", "Plan\r\nBcc: x@evil.test"))
                    .with(body("first draft")),
            ))
            // Send sits beside ApplicationData (MS-ASEMAIL).
            .with(
                add(
                    "c2",
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Email:Subject", "now")),
                )
                .with(Element::new("Email2:Send")),
            )
            .with(add(
                "c3",
                Element::new("AirSync:ApplicationData").with(
                    Element::new("AirSyncBase:Body")
                        .with(Element::text("AirSyncBase:Type", "3"))
                        .with(Element::text("AirSyncBase:Data", "{\\rtf1 x}")),
                ),
            ));
        let doc = decoded(session.sync(Some(&drafts("1", commands.clone())))).await;
        let reply = collection(&doc);
        assert!(
            reply.child("AirSync:Commands").is_none(),
            "no echo of the new draft"
        );
        let statuses = |doc: &Element| -> Vec<(String, Option<String>)> {
            collection(doc)
                .child("AirSync:Responses")
                .unwrap_or_else(|| panic!("{doc:?}"))
                .children_named("AirSync:Add")
                .map(|a| {
                    (
                        a.child_text("AirSync:Status").unwrap().to_owned(),
                        a.child_text("AirSync:ServerId").map(str::to_owned),
                    )
                })
                .collect()
        };
        let added = statuses(&doc);
        assert_eq!(added[0].0, "1");
        assert_eq!(added[1].0, "6", "Send is refused");
        assert_eq!(added[2].0, "6", "RTF bodies are refused");
        let id = added[0].1.clone().unwrap();
        // A retry with the same key answers with the draft already filed.
        let doc = decoded(session.sync(Some(&drafts("1", commands)))).await;
        assert_eq!(statuses(&doc)[0], ("1".to_owned(), Some(id.clone())));
        let files = || -> Vec<String> {
            ["cur", "new"]
                .iter()
                .flat_map(|d| std::fs::read_dir(maildir.join(".Drafts").join(d)).unwrap())
                .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
                .collect()
        };
        let saved = files();
        assert_eq!(saved.len(), 1, "no copy from the retry");
        assert!(saved[0].contains("To: bob@example.org\r\n"), "{}", saved[0]);
        assert!(
            saved[0].starts_with("Bcc: carol@example.net\r\n"),
            "{}",
            saved[0]
        );
        assert!(
            !saved[0].contains("\nBcc: x@evil.test"),
            "no header injection"
        );

        // An edited subject replaces the draft and keeps the other fields.
        let change = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", id.as_str()))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Email:Subject", "Plan B")),
                ),
        );
        let key = collection(&doc)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        // The phone keeps its item: a Change of it, no Delete + Add.
        let only_change = |doc: &Element| {
            let commands = collection(doc).child("AirSync:Commands").unwrap();
            let names: Vec<&str> = commands.children.iter().map(|c| c.name).collect();
            assert_eq!(names, ["AirSync:Change"], "{doc:?}");
            assert_eq!(
                commands.children[0].child_text("AirSync:ServerId"),
                Some(id.as_str())
            );
            assert!(
                collection(doc).child("AirSync:Responses").is_none(),
                "{doc:?}"
            );
        };
        let doc = decoded(session.sync(Some(&drafts(&key, change.clone())))).await;
        only_change(&doc);
        // A retry with the old key edits the same draft, still without Delete.
        let retry = decoded(session.sync(Some(&drafts(&key, change)))).await;
        only_change(&retry);
        let saved = files();
        assert_eq!(saved.len(), 1, "the old copy is gone");
        assert!(saved[0].contains("Subject: Plan B\r\n"), "{}", saved[0]);
        assert!(
            saved[0].starts_with("Bcc: carol@example.net\r\n"),
            "{}",
            saved[0]
        );
        assert!(saved[0].contains("To: bob@example.org\r\n"), "{}", saved[0]);

        // A draft with an attachment is not rebuilt (it would lose the file).
        crate::maildir::Maildir::open(maildir.join(".Drafts"))
            .unwrap()
            .deliver(
                b"Subject: att\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\
Content-Type: text/plain\r\n\r\nhi\r\n--b\r\nContent-Type: application/pdf\r\n\
Content-Disposition: attachment; filename=a.pdf\r\n\r\nPDF\r\n--b--\r\n",
                crate::maildir::MaildirLimits::default(),
            )
            .unwrap();
        let key = collection(&doc)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let doc =
            decoded(session.sync(Some(&drafts(&key, Element::new("AirSync:Commands"))))).await;
        let id = collection(&doc)
            .child("AirSync:Commands")
            .unwrap()
            .children_named("AirSync:Add")
            .filter_map(|a| a.child_text("AirSync:ServerId"))
            .max_by_key(|id| split_id(id).map(|(_, uid)| uid))
            .unwrap()
            .to_owned();
        let change = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", id.as_str()))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Email:Subject", "x")),
                ),
        );
        let key = collection(&doc)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let doc = decoded(session.sync(Some(&drafts(&key, change)))).await;
        let refused = collection(&doc)
            .child("AirSync:Responses")
            .and_then(|r| r.child("AirSync:Change"))
            .unwrap();
        assert_eq!(refused.child_text("AirSync:Status"), Some("6"));
        assert_eq!(files().len(), 2, "both drafts kept");
    }

    #[test]
    fn new_devices_beyond_the_cap_are_refused() {
        let root = tempfile::tempdir().unwrap();
        let user = root.path().join("ann@example.test");
        for n in 0..MAX_DEVICES {
            std::fs::create_dir_all(user.join(format!("dev{n}"))).unwrap();
        }
        assert!(device_admitted(&user.join("dev0")), "known device");
        assert!(!device_admitted(&user.join("new")), "over the cap");
        std::fs::remove_dir(user.join("dev1")).unwrap();
        assert!(device_admitted(&user.join("new")));
        assert!(device_admitted(&root.path().join("bob@example.test/first")));
    }

    #[tokio::test]
    async fn phone_edits_merge_into_the_stored_item_and_lose_to_newer_server_edits() {
        let root = tempfile::tempdir().unwrap();
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let session = Session {
            state: Arc::new(
                ActiveSync::new(
                    root.path().join("mail"),
                    root.path().join("activesync"),
                    SmtpAuthenticator::new("postgres://u:p@127.0.0.1:1/x", Default::default())
                        .unwrap(),
                    crate::submit::default_throttle(),
                    stop,
                )
                .with_dav_root(root.path().join("dav")),
            ),
            address: "ann@example.test".into(),
            device_dir: root.path().join("activesync/ann@example.test/dev1"),
            version: 141,
            grant: None,
        };
        let book = root
            .path()
            .join("dav/ann@example.test/addressbooks/default");
        std::fs::create_dir_all(&book).unwrap();
        std::fs::write(
            book.join("bob.vcf"),
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:bob\r\nFN:Bob Builder\r\nN:Builder;Bob;;;\r\nTEL;TYPE=CELL:+43 1\r\nTEL;TYPE=CELL:+43 9\r\nADR;TYPE=HOME:;;Main St 1\r\n ;Vienna;;;\r\nBDAY:1980-01-02\r\nEND:VCARD\r\n",
        )
        .unwrap();
        let request = |key: &str, commands: Option<Element>| {
            let mut c = Element::new("AirSync:Collection")
                .with(Element::text("AirSync:SyncKey", key))
                .with(Element::text("AirSync:CollectionId", CONTACTS_ID));
            if let Some(commands) = commands {
                c.push(commands);
            }
            c
        };
        let change = |mobile: &str| {
            Element::new("AirSync:Commands").with(
                Element::new("AirSync:Change")
                    .with(Element::text("AirSync:ServerId", "@contacts:bob"))
                    .with(
                        Element::new("AirSync:ApplicationData")
                            .with(Element::text("Contacts:FileAs", "Bob Builder"))
                            .with(Element::text("Contacts:FirstName", "Bob"))
                            .with(Element::text("Contacts:LastName", "Builder"))
                            .with(Element::text("Contacts:MobilePhoneNumber", mobile)),
                    ),
            )
        };
        session.sync_pim(&request("0", None), None);
        session.sync_pim(&request("1", None), None); // the phone gets bob
        session.sync_pim(&request("2", Some(change("+43 2"))), None);
        let card = std::fs::read_to_string(book.join("bob.vcf")).unwrap();
        assert!(card.contains("TEL;TYPE=CELL:+43 2") && !card.contains("+43 1"));
        assert!(card.contains("ADR;TYPE=HOME:;;Main St 1\r\n ;Vienna;;;\r\n"));
        assert!(card.contains("BDAY:1980-01-02") && card.ends_with("END:VCARD\r\n"));
        // The second mobile number, never shown to the phone, stays behind it.
        assert!(card.contains("TEL;TYPE=CELL:+43 9"));
        assert_eq!(
            pim_data(&card, false, 141).child_text("Contacts:MobilePhoneNumber"),
            Some("+43 2")
        );

        // Events keep alarms and attendee answers; only shown fields change.
        let stored = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:e1\r\nSUMMARY:Old\r\nDTSTART:20261120T090000Z\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@example.org\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Reminder\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let fresh = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:e1\r\nSUMMARY:New\r\nDTSTART:20261121T090000Z\r\nATTENDEE;ROLE=REQ-PARTICIPANT:mailto:bob@example.org\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let merged = merge_pim(stored, fresh, true, None);
        assert!(merged.contains("ATTENDEE;PARTSTAT=ACCEPTED") && !merged.contains("ROLE="));
        assert!(merged.contains("BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Reminder\r\n"));
        assert_eq!(merged.matches("SUMMARY:").count(), 1);
        assert!(
            merged.contains("SUMMARY:New\r\nDTSTART:20261121T090000Z\r\nEND:VEVENT"),
            "{merged}"
        );

        // A server edit the phone has not seen wins over a phone edit.
        let server = card.replace("BDAY:1980-01-02", "BDAY:1981-01-02");
        std::fs::write(book.join("bob.vcf"), &server).unwrap();
        let reply = session.sync_pim(&request("3", Some(change("+43 3"))), None);
        assert_eq!(
            std::fs::read_to_string(book.join("bob.vcf")).unwrap(),
            server
        );
        let status = reply.child("AirSync:Responses").unwrap().children[0]
            .child_text("AirSync:Status")
            .map(str::to_owned);
        assert_eq!(status.as_deref(), Some("7"));
        assert!(
            reply
                .child("AirSync:Commands")
                .unwrap()
                .child("AirSync:Change")
                .is_some()
        );
    }

    fn pim_session(root: &Path) -> Session {
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let state = ActiveSync::new(
            root.join("mail"),
            root.join("activesync"),
            SmtpAuthenticator::new("postgres://u:p@127.0.0.1:1/x", Default::default()).unwrap(),
            crate::submit::default_throttle(),
            stop,
        )
        .with_dav_root(root.join("dav"));
        Session {
            state: Arc::new(state),
            address: "ann@example.test".into(),
            device_dir: root.join("activesync/ann@example.test/dev1"),
            version: 141,
            grant: None,
        }
    }

    fn pim_request(key: &str, commands: Option<Element>) -> Element {
        let mut c = Element::new("AirSync:Collection")
            .with(Element::text("AirSync:SyncKey", key))
            .with(Element::text("AirSync:CollectionId", CONTACTS_ID));
        if let Some(commands) = commands {
            c.push(commands);
        }
        c
    }

    #[tokio::test]
    async fn a_retried_pim_add_files_the_contact_once() {
        let root = tempfile::tempdir().unwrap();
        let session = pim_session(root.path());
        let book = root
            .path()
            .join("dav/ann@example.test/addressbooks/default");
        session.sync_pim(&pim_request("0", None), None);
        let add = |first: &str| {
            Element::new("AirSync:Commands").with(
                Element::new("AirSync:Add")
                    .with(Element::text("AirSync:ClientId", "1"))
                    .with(
                        Element::new("AirSync:ApplicationData")
                            .with(Element::text("Contacts:FirstName", first)),
                    ),
            )
        };
        let id_of = |reply: &Element| {
            let response = reply.child("AirSync:Responses").unwrap();
            let added = response.child("AirSync:Add").unwrap();
            assert_eq!(added.child_text("AirSync:Status"), Some("1"));
            added.child_text("AirSync:ServerId").unwrap().to_owned()
        };
        let first = session.sync_pim(&pim_request("1", Some(add("Cid"))), None);
        // The answer was lost: the phone sends the same request again.
        let retried = session.sync_pim(&pim_request("1", Some(add("Cid"))), None);
        assert_eq!(id_of(&first), id_of(&retried));
        assert!(retried.child("AirSync:Commands").is_none(), "no echo");
        assert_eq!(crate::pim::files(&book, ".vcf").unwrap().len(), 1);
        assert_eq!(session.pim_pending(CONTACTS_ID), 0);
        // The next Sync may count its ClientIds from 1 again: a new contact.
        let next = session.sync_pim(&pim_request("2", Some(add("Dee"))), None);
        assert_ne!(id_of(&next), id_of(&first));
        assert_eq!(crate::pim::files(&book, ".vcf").unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_server_edit_before_a_retried_pim_add_still_reaches_the_phone() {
        let root = tempfile::tempdir().unwrap();
        let session = pim_session(root.path());
        let book = root
            .path()
            .join("dav/ann@example.test/addressbooks/default");
        session.sync_pim(&pim_request("0", None), None);
        let add = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "1"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Contacts:FirstName", "Cid")),
                ),
        );
        session.sync_pim(&pim_request("1", Some(add.clone())), None);
        // The answer is lost, and the contact is edited on the server meanwhile.
        let file = std::fs::read_dir(&book)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("vcf"))
            .unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, text.replace("Cid", "Cyd")).unwrap();
        let retried = session.sync_pim(&pim_request("1", Some(add)), None);
        let change = retried
            .child("AirSync:Commands")
            .and_then(|commands| commands.child("AirSync:Change"));
        assert!(change.is_some(), "the edit is sent as a Change");
        assert_eq!(crate::pim::files(&book, ".vcf").unwrap().len(), 1);
    }

    #[tokio::test]
    async fn ping_reads_pim_items_only_when_the_folder_changed() {
        let root = tempfile::tempdir().unwrap();
        crate::maildir::Maildir::create(root.path().join("mail/example.test/ann/Maildir")).unwrap();
        let session = pim_session(root.path());
        let book = root
            .path()
            .join("dav/ann@example.test/addressbooks/default");
        std::fs::create_dir_all(&book).unwrap();
        let card = |name: &str| {
            format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:bob\r\nFN:{name}\r\nEND:VCARD\r\n")
        };
        std::fs::write(book.join("bob.vcf"), card("Bob")).unwrap();
        session.sync_pim(&pim_request("0", None), None);
        session.sync_pim(&pim_request("1", None), None);
        let age = |path: &Path| {
            std::fs::File::open(path)
                .unwrap()
                .set_modified(std::time::SystemTime::now() - Duration::from_secs(60))
                .unwrap();
        };
        age(&book);
        let folders = [CONTACTS_ID.to_owned()];
        let mut tokens = HashMap::new();
        assert!(session.changed_folders(&folders, &mut tokens).is_empty());
        assert!(tokens.contains_key(CONTACTS_ID), "token kept");
        // An in-place edit leaves the directory alone: the token still
        // matches, so the items are not read again.
        std::fs::write(book.join("bob.vcf"), card("Robert")).unwrap();
        assert_eq!(session.pim_pending(CONTACTS_ID), 1);
        assert!(session.changed_folders(&folders, &mut tokens).is_empty());
        // DAV and webmail write by renaming into the folder: seen at once.
        crate::dav_server::write_atomic(&book, "bob.vcf", card("Rob").as_bytes()).unwrap();
        assert_eq!(
            session.changed_folders(&folders, &mut tokens),
            vec![CONTACTS_ID.to_owned()]
        );
        // A delete too, also with an old mtime (the entry count moved).
        session.sync_pim(&pim_request("2", None), None);
        age(&book);
        let mut tokens = HashMap::new();
        assert!(session.changed_folders(&folders, &mut tokens).is_empty());
        std::fs::remove_file(book.join("bob.vcf")).unwrap();
        age(&book);
        assert_eq!(
            session.changed_folders(&folders, &mut tokens),
            vec![CONTACTS_ID.to_owned()]
        );
    }

    #[tokio::test]
    async fn contacts_and_calendar_sync_both_ways() {
        let root = tempfile::tempdir().unwrap();
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let state = Arc::new(
            ActiveSync::new(
                root.path().join("mail"),
                root.path().join("activesync"),
                SmtpAuthenticator::new("postgres://u:p@127.0.0.1:1/x", Default::default()).unwrap(),
                crate::submit::default_throttle(),
                stop,
            )
            .with_dav_root(root.path().join("dav")),
        );
        let session = Session {
            state,
            address: "ann@example.test".into(),
            device_dir: root.path().join("activesync/ann@example.test/dev1"),
            version: 141,
            grant: None,
        };
        let book = root
            .path()
            .join("dav/ann@example.test/addressbooks/default");
        std::fs::create_dir_all(&book).unwrap();
        std::fs::write(
            book.join("bob.vcf"),
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:bob\r\nFN:Bob Builder\r\nN:Builder;Bob;;;\r\nEMAIL:bob@example.org\r\nTEL;TYPE=CELL:+43 1\r\nEND:VCARD\r\n",
        )
        .unwrap();
        let request = |folder: &str, key: &str, commands: Option<Element>| {
            let mut c = Element::new("AirSync:Collection")
                .with(Element::text("AirSync:SyncKey", key))
                .with(Element::text("AirSync:CollectionId", folder));
            if let Some(commands) = commands {
                c.push(commands);
            }
            c
        };
        assert_eq!(
            session
                .sync_pim(&request(CONTACTS_ID, "0", None), None)
                .child_text("AirSync:SyncKey"),
            Some("1")
        );
        let first = session.sync_pim(&request(CONTACTS_ID, "1", None), None);
        let add = first
            .child("AirSync:Commands")
            .unwrap()
            .child("AirSync:Add")
            .unwrap();
        assert_eq!(add.child_text("AirSync:ServerId"), Some("@contacts:bob"));
        let data = add.child("AirSync:ApplicationData").unwrap();
        assert_eq!(data.child_text("Contacts:FirstName"), Some("Bob"));
        assert_eq!(
            data.child_text("Contacts:Email1Address"),
            Some("bob@example.org")
        );
        assert_eq!(data.child_text("Contacts:MobilePhoneNumber"), Some("+43 1"));

        // The phone adds a contact; it becomes a vCard and is not echoed back.
        let phone_add = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "c1"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Contacts:FirstName", "Cid"))
                        .with(Element::text("Contacts:LastName", "Ng"))
                        .with(Element::text("Contacts:Email1Address", "cid@example.org")),
                ),
        );
        let second = session.sync_pim(&request(CONTACTS_ID, "2", Some(phone_add)), None);
        assert!(second.child("AirSync:Commands").is_none());
        let response = second
            .child("AirSync:Responses")
            .unwrap()
            .child("AirSync:Add")
            .unwrap();
        assert_eq!(response.child_text("AirSync:Status"), Some("1"));
        let cards = crate::pim::files(&book, ".vcf").unwrap();
        assert_eq!(cards.len(), 2);
        assert!(cards.iter().any(
            |(_, text)| text.contains("EMAIL;TYPE=INTERNET:cid@example.org")
                && text.contains("FN:Cid Ng")
        ));
        assert_eq!(session.pim_pending(CONTACTS_ID), 0);

        // An address book over the read limits (e.g. an item written before
        // the caps) fails the Sync with a server error: no partial list, so no
        // Delete commands, and the phone's Add is not applied either.
        let big = book.join("big.vcf");
        std::fs::File::create(&big)
            .unwrap()
            .set_len(crate::dav_server::MAX_COLLECTION_BYTES)
            .unwrap();
        let refused = session.sync_pim(
            &request(
                CONTACTS_ID,
                "3",
                Some(
                    Element::new("AirSync:Commands").with(
                        Element::new("AirSync:Add")
                            .with(Element::text("AirSync:ClientId", "c2"))
                            .with(
                                Element::new("AirSync:ApplicationData")
                                    .with(Element::text("Contacts:FirstName", "Dee")),
                            ),
                    ),
                ),
            ),
            None,
        );
        assert_eq!(refused.child_text("AirSync:Status"), Some("5"));
        assert!(refused.child("AirSync:Commands").is_none());
        assert_eq!(
            crate::pim::files(&book, ".vcf"),
            None,
            "never a partial list"
        );
        assert_eq!(session.pim_pending(CONTACTS_ID), 0);
        assert_eq!(
            std::fs::read_dir(&book)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("vcf"))
                .count(),
            3,
            "Add not applied"
        );
        std::fs::remove_file(big).unwrap();

        // Calendar: a phone event becomes an .ics in the default calendar.
        assert_eq!(
            session
                .sync_pim(&request(CALENDAR_ID, "0", None), None)
                .child_text("AirSync:Status"),
            Some("1")
        );
        let event = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "e1"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Calendar:Subject", "Dentist"))
                        .with(Element::text("Calendar:StartTime", "20261120T090000Z"))
                        .with(Element::text("Calendar:EndTime", "20261120T093000Z"))
                        .with(Element::text("Calendar:AllDayEvent", "0")),
                ),
        );
        session.sync_pim(&request(CALENDAR_ID, "1", Some(event)), None);
        let events = crate::pim::files(
            &root.path().join("dav/ann@example.test/calendars/default"),
            ".ics",
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert!(
            events[0].1.contains("DTSTART:20261120T090000Z")
                && events[0].1.contains("SUMMARY:Dentist")
        );
        let data = pim_data(&events[0].1, true, 141);
        assert_eq!(
            data.child_text("Calendar:StartTime"),
            Some("20261120T090000Z")
        );
        assert!(wbxml::decode(&wbxml::encode(&data)).is_ok());
        assert_eq!(folder_type(CALENDAR_ID, &[]), 8);

        // Recurrence and attendees map both ways.
        let ics = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:r1\r\nSUMMARY:Standup\r\nDTSTART:20261116T080000Z\r\nRRULE:FREQ=WEEKLY;INTERVAL=1;BYDAY=MO,WE,FR;COUNT=10\r\nORGANIZER;CN=Ann:mailto:ann@example.test\r\nATTENDEE;CN=\"Bob B\";ROLE=OPT-PARTICIPANT:mailto:bob@example.org\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let data = pim_data(ics, true, 141);
        let recurrence = data.child("Calendar:Recurrence").unwrap();
        assert_eq!(recurrence.child_text("Calendar:Type"), Some("1"));
        assert_eq!(recurrence.child_text("Calendar:DayOfWeek"), Some("42"));
        assert_eq!(recurrence.child_text("Calendar:Occurrences"), Some("10"));
        assert_eq!(
            data.child_text("Calendar:OrganizerEmail"),
            Some("ann@example.test")
        );
        let attendee = data.child("Calendar:Attendees").unwrap().children[0].clone();
        assert_eq!(attendee.child_text("Calendar:Name"), Some("Bob B"));
        assert_eq!(attendee.child_text("Calendar:AttendeeType"), Some("2"));
        let back = ics_from(&data, "r1", None);
        assert!(
            back.contains("RRULE:FREQ=WEEKLY;INTERVAL=1;COUNT=10;BYDAY=MO,WE,FR"),
            "{back}"
        );
        assert!(
            back.contains("ATTENDEE;ROLE=OPT-PARTICIPANT;CN=\"Bob B\":mailto:bob@example.org"),
            "{back}"
        );
        assert!(back.contains("ORGANIZER:mailto:ann@example.test"));
        // A deleted occurrence survives the round trip.
        let with_gap = ics.replace("RRULE:", "EXDATE:20261118T080000Z\r\nRRULE:");
        let data = pim_data(&with_gap, true, 141);
        let exception = data.child("Calendar:Exceptions").unwrap().children[0].clone();
        assert_eq!(
            exception.child_text("Calendar:ExceptionStartTime"),
            Some("20261118T080000Z")
        );
        assert!(ics_from(&data, "r1", None).contains("EXDATE:20261118T080000Z"));
        // An edited occurrence (moved Friday stand-up) maps both ways.
        let moved = ics.replace(
            "END:VEVENT\r\nEND:VCALENDAR",
            "END:VEVENT\r\nBEGIN:VEVENT\r\nUID:r1\r\nRECURRENCE-ID:20261120T080000Z\r\nSUMMARY:Standup (moved)\r\nDTSTART:20261120T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR",
        );
        let data = pim_data(&moved, true, 141);
        assert_eq!(
            data.child_text("Calendar:Subject"),
            Some("Standup"),
            "master wins"
        );
        let edited = data
            .child("Calendar:Exceptions")
            .unwrap()
            .children_named("Calendar:Exception")
            .find(|e| e.child_text("Calendar:Deleted") == Some("0"))
            .unwrap()
            .clone();
        assert_eq!(
            edited.child_text("Calendar:ExceptionStartTime"),
            Some("20261120T080000Z")
        );
        assert_eq!(
            edited.child_text("Calendar:StartTime"),
            Some("20261120T100000Z")
        );
        let back = ics_from(&data, "r1", None);
        assert!(back.contains("RECURRENCE-ID:20261120T080000Z\r\nSUMMARY:Standup (moved)\r\nDTSTART:20261120T100000Z"), "{back}");
        assert_eq!(crate::pim::vevents(&back).len(), 2);
        assert!(wbxml::decode(&wbxml::encode(&data)).is_ok());
        assert!(wbxml::decode(&wbxml::encode(&data)).is_ok());
    }

    #[tokio::test]
    async fn policy_acceptance_and_remote_wipe_go_through_provisioning() {
        let root = tempfile::tempdir().unwrap();
        let device = root.path().join("dev");
        std::fs::create_dir_all(&device).unwrap();
        write_json(
            &root.path().join("policy.json"),
            &DevicePolicy {
                require_password: true,
                min_password_length: 6,
            },
        )
        .unwrap();
        let ask = Element::new("Provision:Provision").with(
            Element::new("Provision:Policies").with(Element::new("Provision:Policy").with(
                Element::text("Provision:PolicyType", "MS-EAS-Provisioning-WBXML"),
            )),
        );
        let offered = decoded(provision(Some(&ask), root.path(), &device)).await;
        let policy = offered
            .child("Provision:Policies")
            .unwrap()
            .child("Provision:Policy")
            .unwrap();
        let key = policy.child_text("Provision:PolicyKey").unwrap().to_owned();
        let doc = policy
            .child("Provision:Data")
            .unwrap()
            .child("Provision:EASProvisionDoc")
            .unwrap();
        assert_eq!(doc.child_text("Provision:DevicePasswordEnabled"), Some("1"));
        assert_eq!(
            doc.child_text("Provision:MinDevicePasswordLength"),
            Some("6")
        );
        let ack = Element::new("Provision:Provision").with(
            Element::new("Provision:Policies").with(
                Element::new("Provision:Policy")
                    .with(Element::text(
                        "Provision:PolicyType",
                        "MS-EAS-Provisioning-WBXML",
                    ))
                    .with(Element::text("Provision:PolicyKey", key.as_str()))
                    .with(Element::text("Provision:Status", "1")),
            ),
        );
        provision(Some(&ack), root.path(), &device);
        assert_eq!(
            std::fs::read_to_string(device.join("policy_key")).unwrap(),
            key
        );

        std::fs::write(device.join("wipe"), b"").unwrap();
        let wiping = decoded(provision(Some(&ask), root.path(), &device)).await;
        assert!(wiping.child("Provision:RemoteWipe").is_some());
        let done = Element::new("Provision:Provision").with(
            Element::new("Provision:RemoteWipe").with(Element::text("Provision:Status", "1")),
        );
        provision(Some(&done), root.path(), &device);
        assert!(device.join("blocked").exists() && !device.join("wipe").exists());
    }

    #[tokio::test]
    async fn invitations_show_as_meeting_requests_and_can_be_accepted() {
        let root = tempfile::tempdir().unwrap();
        let mail_root = root.path().join("mail");
        let maildir =
            crate::maildir::Maildir::create(mail_root.join("example.test/ann/Maildir")).unwrap();
        let invite = "From: Bob <bob@example.org>\r\nTo: ann@example.test\r\nSubject: Planning\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nJoin us\r\n--b\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\nBEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:plan-42@example.org\r\nSUMMARY:Planning\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nORGANIZER;CN=Bob:mailto:bob@example.org\r\nATTENDEE:mailto:ann@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n--b--\r\n";
        maildir
            .deliver(invite.as_bytes(), crate::maildir::MaildirLimits::default())
            .unwrap();
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let session = Session {
            state: Arc::new(
                ActiveSync::new(
                    mail_root,
                    root.path().join("activesync"),
                    SmtpAuthenticator::new("postgres://u:p@127.0.0.1:1/x", Default::default())
                        .unwrap(),
                    crate::submit::default_throttle(),
                    stop,
                )
                .with_dav_root(root.path().join("dav")),
            ),
            address: "ann@example.test".into(),
            device_dir: root.path().join("activesync/ann@example.test/dev1"),
            version: 141,
            grant: None,
        };
        let mailbox = session.mailbox().unwrap();
        let mut message = mailbox
            .snapshot("INBOX")
            .unwrap()
            .unwrap()
            .messages
            .remove(0);
        mailbox.load_body("INBOX", &mut message).unwrap();
        let data = application_data(
            &message,
            &CollectionState {
                body_type: 1,
                ..CollectionState::default()
            },
            "INBOX",
            141,
        );
        assert_eq!(
            data.child_text("Email:MessageClass"),
            Some("IPM.Schedule.Meeting.Request")
        );
        let request = data.child("Email:MeetingRequest").unwrap();
        assert_eq!(
            request.child_text("Email:StartTime"),
            Some("20261201T090000Z")
        );
        assert_eq!(
            request.child_text("Email:Organizer"),
            Some("\"Bob\" <bob@example.org>")
        );
        assert!(request.child_text("Email:GlobalObjId").is_some());
        assert!(wbxml::decode(&wbxml::encode(&data)).is_ok());

        let respond = |answer: &str| {
            Element::new("MeetingResponse:MeetingResponse").with(
                Element::new("MeetingResponse:Request")
                    .with(Element::text("MeetingResponse:UserResponse", answer))
                    .with(Element::text("MeetingResponse:CollectionId", "INBOX"))
                    .with(Element::text(
                        "MeetingResponse:RequestId",
                        format!("INBOX:{}", message.uid),
                    )),
            )
        };
        let accepted = decoded(session.meeting_response(Some(&respond("1")))).await;
        let result = accepted.child("MeetingResponse:Result").unwrap();
        assert_eq!(result.child_text("MeetingResponse:Status"), Some("1"));
        assert_eq!(
            result.child_text("MeetingResponse:CalendarId"),
            Some("@calendar:plan-42@example.org")
        );
        let event = std::fs::read_to_string(
            root.path()
                .join("dav/ann@example.test/calendars/default/plan-42@example.org.ics"),
        )
        .unwrap();
        assert!(event.contains("SUMMARY:Planning") && !event.contains("METHOD:"));
        assert!(event.contains("PARTSTAT=ACCEPTED"), "{event}");

        // A forged REQUEST for the same UID from another organiser can neither
        // overwrite nor (declined) delete Bob's event.
        let forged = invite
            .replace("bob@example.org", "eve@evil.test")
            .replace("SUMMARY:Planning", "SUMMARY:Forged");
        maildir
            .deliver(forged.as_bytes(), crate::maildir::MaildirLimits::default())
            .unwrap();
        let eve = mailbox
            .snapshot("INBOX")
            .unwrap()
            .unwrap()
            .messages
            .into_iter()
            .map(|m| m.uid)
            .max()
            .unwrap();
        for answer in ["1", "3"] {
            let request = Element::new("MeetingResponse:MeetingResponse").with(
                Element::new("MeetingResponse:Request")
                    .with(Element::text("MeetingResponse:UserResponse", answer))
                    .with(Element::text("MeetingResponse:CollectionId", "INBOX"))
                    .with(Element::text(
                        "MeetingResponse:RequestId",
                        format!("INBOX:{eve}"),
                    )),
            );
            let refused = decoded(session.meeting_response(Some(&request))).await;
            assert_eq!(
                refused
                    .child("MeetingResponse:Result")
                    .unwrap()
                    .child_text("MeetingResponse:Status"),
                Some("2")
            );
            assert_eq!(
                std::fs::read_to_string(
                    root.path()
                        .join("dav/ann@example.test/calendars/default/plan-42@example.org.ics"),
                )
                .unwrap(),
                event
            );
        }
        let declined = decoded(session.meeting_response(Some(&respond("3")))).await;
        assert_eq!(
            declined
                .child("MeetingResponse:Result")
                .unwrap()
                .child_text("MeetingResponse:Status"),
            Some("1")
        );
        assert!(
            !root
                .path()
                .join("dav/ann@example.test/calendars/default/plan-42@example.org.ics")
                .exists()
        );
    }

    #[test]
    fn base64_request_lines_decode() {
        // Version 141, Sync (0), locale 0x0409, device "Dev1", no policy
        // key, type "WP8", Options parameter with SaveInSent.
        let mut raw = vec![141u8, 0, 0x09, 0x04, 4];
        raw.extend_from_slice(b"Dev1");
        raw.push(0);
        raw.push(3);
        raw.extend_from_slice(b"WP8");
        raw.extend_from_slice(&[7, 1, 0x01]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
        let query = base64_query(&encoded.replace('+', "%2B")).unwrap();
        assert_eq!(
            (
                query.cmd.as_str(),
                query.device_id.as_str(),
                query.device_type.as_str()
            ),
            ("Sync", "Dev1", "WP8")
        );
        assert_eq!(query.save_in_sent, "T");
        raw[1] = 18;
        let ping = base64_query(&base64::engine::general_purpose::STANDARD.encode(&raw)).unwrap();
        assert_eq!(ping.cmd, "Ping");
        assert!(base64_query("not base64!").is_none());
        assert!(
            base64_query(&base64::engine::general_purpose::STANDARD.encode([141u8, 99])).is_none()
        );
    }

    #[test]
    fn dates_addresses_and_bcc() {
        assert_eq!(
            internal_date_secs("07-Feb-2024 12:00:00 +0100"),
            1_707_303_600
        );
        assert_eq!(iso_time(1_707_303_600), "2024-02-07T11:00:00.000Z");
        assert_eq!(
            addresses("\"Doe, Jane\" <Jane@Example.com>, bob@example.org; x"),
            vec!["jane@example.com", "bob@example.org"]
        );
        let (message, recipients) = strip_bcc(
            b"From: a@example.com\r\nTo: b@example.com\r\nBcc: hidden@example.com,\r\n other@example.com\r\nSubject: s\r\n\r\nbody",
        );
        assert_eq!(
            recipients,
            vec!["b@example.com", "hidden@example.com", "other@example.com"]
        );
        let text = String::from_utf8(message).unwrap();
        assert!(!text.to_ascii_lowercase().contains("hidden"));
        assert!(text.contains("Subject: s\r\n\r\nbody"));

        // Odd spacing, Resent-Bcc and a non-ASCII header must not leak or panic.
        let (message, recipients) = strip_bcc(
            "X-N\u{e4}me\u{20ac}: v\r\nTo: b@example.com\r\nBcc : hidden@example.com\r\nResent-Bcc: r@example.com\r\n\r\nbody"
                .as_bytes(),
        );
        assert!(recipients.contains(&"hidden@example.com".to_owned()));
        let text = String::from_utf8(message).unwrap().to_ascii_lowercase();
        assert!(
            !text.contains("hidden") && !text.contains("r@example.com"),
            "{text}"
        );
        assert!(text.contains("to: b@example.com"));
    }

    #[test]
    fn application_data_carries_headers_body_and_attachments() {
        let raw = "From: Ann <ann@example.com>\r\nTo: bob@example.com\r\nSubject: Hi\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nHello Bob\r\n--b\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\nPDF\r\n--b--\r\n";
        let state = CollectionState {
            body_type: 1,
            truncation: Some(5),
            ..CollectionState::default()
        };
        let data = application_data(&message(7, raw, true), &state, "INBOX", 141);
        assert_eq!(data.child_text("Email:Subject"), Some("Hi"));
        assert_eq!(data.child_text("Email:Read"), Some("1"));
        let body = data.child("AirSyncBase:Body").unwrap();
        assert_eq!(body.child_text("AirSyncBase:Data"), Some("Hello"));
        assert_eq!(body.child_text("AirSyncBase:Truncated"), Some("1"));
        let attachment = data.child("AirSyncBase:Attachments").unwrap().children[0].clone();
        assert_eq!(
            attachment.child_text("AirSyncBase:DisplayName"),
            Some("a.pdf")
        );
        assert_eq!(
            attachment.child_text("AirSyncBase:FileReference"),
            Some("INBOX:7:1")
        );
        // The tree encodes with the code page tables.
        assert!(wbxml::decode(&wbxml::encode(&data)).is_ok());
    }

    #[test]
    fn options_pick_the_richest_requested_body() {
        let mut state = CollectionState::default();
        let options = Element::new("AirSync:Options")
            .with(Element::text("AirSync:FilterType", "3"))
            .with(Element::text("AirSync:MIMESupport", "2"))
            .with(
                Element::new("AirSyncBase:BodyPreference")
                    .with(Element::text("AirSyncBase:Type", "2"))
                    .with(Element::text("AirSyncBase:TruncationSize", "5000")),
            )
            .with(
                Element::new("AirSyncBase:BodyPreference")
                    .with(Element::text("AirSyncBase:Type", "4")),
            );
        apply_options(&mut state, Some(&options));
        assert_eq!((state.body_type, state.filter_days), (4, Some(7)));
        assert_eq!(folder_type("INBOX", &["INBOX".to_owned()]), 2);
        assert_eq!(uid_of("INBOX:12", "INBOX"), Some(12));
        assert_eq!(split_id("Work:Projects:9"), Some(("Work:Projects", 9)));
        assert!(!valid_device("../x") && valid_device("ApplF4KX1234"));
        assert!(!valid_address("../x@y") && valid_address("ann@example.com"));
    }

    #[test]
    fn plain_text_from_html_drops_scripts_and_styles() {
        let message = Element::new("Settings:OofMessage")
            .with(Element::text(
                "Settings:ReplyMessage",
                "<style>p{color:red}</style><p>Away &amp; back</p><script>alert(1)</script>",
            ))
            .with(Element::text("Settings:BodyType", "HTML"));
        assert_eq!(oof_text(&message).as_deref(), Some("Away & back"));
    }

    fn session_with(
        root: &Path,
        version: u16,
        sieve: Option<Arc<crate::sieve_store::SieveLibrary>>,
    ) -> Session {
        let mut session = test_session(root, sieve);
        let mut state = ActiveSync::new(
            root.join("mail"),
            root.join("activesync"),
            SmtpAuthenticator::new("postgres://u:p@127.0.0.1:1/x", Default::default()).unwrap(),
            crate::submit::default_throttle(),
            tokio::sync::watch::channel(false).1,
        )
        .with_sieve(session.state.sieve.clone())
        .with_dav_root(root.join("dav"));
        state.outbox = Some(std::sync::Mutex::new(Vec::new()));
        session.state = Arc::new(state);
        session.version = version;
        session
    }

    #[test]
    fn protocol_version_comes_from_the_header_or_the_encoded_line() {
        assert_eq!(protocol_version(Some("16.1"), None), 161);
        assert_eq!(protocol_version(Some("16.0"), Some(141)), 160);
        assert_eq!(protocol_version(None, Some(160)), 160);
        assert_eq!(protocol_version(Some("12.1"), None), 121);
        // Unknown or missing: the 14.1 behaviour older clients always had.
        assert_eq!(protocol_version(None, None), 141);
        assert_eq!(protocol_version(Some("15.0"), None), 141);
        assert_eq!(protocol_version(Some("x"), Some(99)), 141);
        // Version byte 161, Sync, locale, device "d1", no policy key, type "t".
        let line = base64::engine::general_purpose::STANDARD
            .encode([161, 0, 9, 4, 2, b'd', b'1', 0, 1, b't']);
        let query = base64_query(&line).unwrap();
        assert_eq!((query.cmd.as_str(), query.version), ("Sync", Some(161)));
        let response = with_eas_headers(StatusCode::OK.into_response());
        let versions = response.headers()["MS-ASProtocolVersions"]
            .to_str()
            .unwrap();
        assert!(versions.ends_with("14.1,16.0,16.1"), "{versions}");
    }

    fn drafts_request(key: &str, commands: Element) -> Element {
        Element::new("AirSync:Sync").with(
            Element::new("AirSync:Collections").with(
                Element::new("AirSync:Collection")
                    .with(Element::text("AirSync:SyncKey", key))
                    .with(Element::text("AirSync:CollectionId", "Drafts"))
                    .with(commands),
            ),
        )
    }

    fn folder_files(dir: &Path) -> Vec<String> {
        ["cur", "new"]
            .iter()
            .filter_map(|d| std::fs::read_dir(dir.join(d)).ok())
            .flatten()
            .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn drafts_sent_with_send_go_through_submission_once() {
        let root = tempfile::tempdir().unwrap();
        let maildir = root.path().join("mail/example.test/ann/Maildir");
        crate::maildir::Maildir::create(&maildir).unwrap();
        crate::maildir::Maildir::create(maildir.join(".Drafts")).unwrap();
        let session = session_with(root.path(), 161, None);
        let outbox = || {
            session
                .state
                .outbox
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .clone()
        };
        let first =
            decoded(session.sync(Some(&drafts_request("0", Element::new("AirSync:Commands")))))
                .await;
        assert_eq!(collection(&first).child_text("AirSync:Status"), Some("1"));
        let send = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "s1"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Email:To", "bob@example.org"))
                        .with(Element::text("Email2:Bcc", "carol@example.net"))
                        .with(Element::text("Email:Subject", "Go"))
                        .with(
                            Element::new("AirSyncBase:Body")
                                .with(Element::text("AirSyncBase:Type", "1"))
                                .with(Element::text("AirSyncBase:Data", "now")),
                        )
                        .with(
                            Element::new("AirSyncBase:Attachments").with(
                                Element::new("AirSyncBase:Add")
                                    .with(Element::text("AirSyncBase:ClientId", "f1"))
                                    .with(Element::text("AirSyncBase:DisplayName", "n.txt"))
                                    .with(Element::text("AirSyncBase:Method", "1"))
                                    .with(Element::opaque(
                                        "AirSyncBase:Content",
                                        b"notes".to_vec(),
                                    )),
                            ),
                        ),
                )
                .with(Element::new("Email2:Send")),
        );
        let doc = decoded(session.sync(Some(&drafts_request("1", send.clone())))).await;
        let added = collection(&doc)
            .child("AirSync:Responses")
            .unwrap_or_else(|| panic!("{doc:?}"))
            .child("AirSync:Add")
            .unwrap()
            .clone();
        assert_eq!(added.child_text("AirSync:Status"), Some("1"));
        let id = added.child_text("AirSync:ServerId").unwrap().to_owned();
        let reference = added
            .child("AirSync:ApplicationData")
            .and_then(|d| d.child("AirSyncBase:Attachments"))
            .and_then(|a| a.child("AirSyncBase:Attachment"))
            .unwrap();
        assert_eq!(reference.child_text("AirSyncBase:ClientId"), Some("f1"));
        // Not deleted in the response that gives the phone its ServerId.
        assert!(collection(&doc).child("AirSync:Commands").is_none());
        let sent = outbox();
        assert_eq!(sent.len(), 1);
        let (recipients, message) = &sent[0];
        assert_eq!(recipients, &["bob@example.org", "carol@example.net"]);
        let text = String::from_utf8_lossy(message);
        assert!(
            !text.contains("Bcc:") && text.contains("Subject: Go\r\n"),
            "{text}"
        );
        assert!(text.contains("filename=\"n.txt\""), "{text}");
        assert!(
            folder_files(&maildir.join(".Drafts")).is_empty(),
            "draft removed"
        );
        let sent_copies = folder_files(&maildir.join(".Sent"));
        assert_eq!(sent_copies.len(), 1, "Sent copy");
        assert!(
            sent_copies[0].contains("Bcc: carol@example.net"),
            "{}",
            sent_copies[0]
        );
        // A retried request answers the same and sends nothing more.
        let again = decoded(session.sync(Some(&drafts_request("1", send)))).await;
        let retried = collection(&again)
            .child("AirSync:Responses")
            .unwrap_or_else(|| panic!("{again:?}"));
        assert_eq!(
            retried
                .child("AirSync:Add")
                .unwrap()
                .child_text("AirSync:ServerId"),
            Some(id.as_str())
        );
        assert_eq!(outbox().len(), 1, "sent once");
        // The next Sync removes the sent draft from the phone.
        let key = collection(&again)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let next = decoded(session.sync(Some(&drafts_request(
            &key,
            Element::new("AirSync:Commands"),
        ))))
        .await;
        let deleted = collection(&next)
            .child("AirSync:Commands")
            .and_then(|c| c.child("AirSync:Delete"))
            .and_then(|d| d.child_text("AirSync:ServerId"));
        assert_eq!(deleted, Some(id.as_str()));

        // A saved draft sent later with Change + Send, as stored.
        let key = collection(&next)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let save = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "d2"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Email:To", "dan@example.org"))
                        .with(Element::text("Email:Subject", "Later")),
                ),
        );
        let doc = decoded(session.sync(Some(&drafts_request(&key, save)))).await;
        let draft = collection(&doc)
            .child("AirSync:Responses")
            .and_then(|r| r.child("AirSync:Add"))
            .and_then(|a| a.child_text("AirSync:ServerId"))
            .unwrap()
            .to_owned();
        assert_eq!(outbox().len(), 1, "a plain save sends nothing");
        let key = collection(&doc)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let stored = folder_files(&maildir.join(".Drafts")).remove(0);
        let stored_id = stored
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("message-id:"))
            .unwrap()
            .to_owned();
        let send = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", draft.as_str()))
                .with(Element::new("Email2:Send")),
        );
        let doc = decoded(session.sync(Some(&drafts_request(&key, send)))).await;
        assert!(
            collection(&doc).child("AirSync:Responses").is_none(),
            "success is silent"
        );
        assert_eq!(outbox().len(), 2);
        assert_eq!(outbox()[1].0, ["dan@example.org"]);
        let wire = String::from_utf8_lossy(&outbox()[1].1).into_owned();
        assert!(!wire.contains(&stored_id), "fresh Message-ID: {wire}");
        assert_eq!(wire.matches("Message-ID:").count(), 1, "{wire}");
        assert_eq!(wire.matches("Date:").count(), 1, "{wire}");
        assert!(folder_files(&maildir.join(".Drafts")).is_empty());
        assert_eq!(folder_files(&maildir.join(".Sent")).len(), 2);

        // A ClientId used again under a new SyncKey is a new message.
        let key = collection(&doc)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let reused = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "s1"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Email:To", "fay@example.org")),
                )
                .with(Element::new("Email2:Send")),
        );
        let doc = decoded(session.sync(Some(&drafts_request(&key, reused)))).await;
        assert_eq!(outbox().len(), 3, "sent, not taken for a retry");
        assert_eq!(outbox()[2].0, ["fay@example.org"]);

        // Without submission the draft stays and the phone gets the status.
        let bare = test_session(root.path(), None);
        let bare = Session {
            version: 161,
            ..bare
        };
        let key = collection(&doc)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let failing = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "f3"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Email:To", "eve@example.org")),
                )
                .with(Element::new("Email2:Send")),
        );
        let doc = decoded(bare.sync(Some(&drafts_request(&key, failing.clone())))).await;
        let status = collection(&doc)
            .child("AirSync:Responses")
            .and_then(|r| r.child("AirSync:Add"))
            .and_then(|a| a.child_text("AirSync:Status"))
            .map(str::to_owned);
        assert_eq!(status.as_deref(), Some("5"));
        assert_eq!(
            folder_files(&maildir.join(".Drafts")).len(),
            1,
            "draft kept"
        );
        // The phone's retry sends that draft: no second copy.
        let sends = outbox().len();
        let doc = decoded(session.sync(Some(&drafts_request(&key, failing)))).await;
        assert_eq!(
            collection(&doc)
                .child("AirSync:Responses")
                .and_then(|r| r.child("AirSync:Add"))
                .and_then(|a| a.child_text("AirSync:Status")),
            Some("1")
        );
        assert_eq!(outbox().len(), sends + 1);
        assert!(
            folder_files(&maildir.join(".Drafts")).is_empty(),
            "sent, not copied"
        );
        // Starting over (SyncKey 0) forgets the old ClientIds.
        decoded(session.sync(Some(&drafts_request("0", Element::new("AirSync:Commands"))))).await;
        let state: CollectionState = read_json(&session.collection_path("Drafts")).unwrap();
        assert!(state.sent.is_empty() && state.added.is_empty());
    }

    #[tokio::test]
    async fn draft_attachments_are_added_and_deleted_by_reference() {
        let root = tempfile::tempdir().unwrap();
        let maildir = root.path().join("mail/example.test/ann/Maildir");
        crate::maildir::Maildir::create(&maildir).unwrap();
        crate::maildir::Maildir::create(maildir.join(".Drafts")).unwrap();
        let session = session_with(root.path(), 160, None);
        decoded(session.sync(Some(&drafts_request("0", Element::new("AirSync:Commands"))))).await;
        let file = |client: &str, name: &str, content: &[u8]| {
            Element::new("AirSyncBase:Add")
                .with(Element::text("AirSyncBase:ClientId", client))
                .with(Element::text("AirSyncBase:DisplayName", name))
                .with(Element::text("AirSyncBase:Method", "1"))
                .with(Element::text("AirSyncBase:ContentType", "text/plain"))
                .with(Element::opaque("AirSyncBase:Content", content.to_vec()))
        };
        let add = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "c1"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Email:Subject", "files"))
                        .with(
                            Element::new("AirSyncBase:Attachments")
                                .with(file("a", "a.txt", b"first"))
                                .with(file("b", "b.txt", b"second")),
                        ),
                ),
        );
        let doc = decoded(session.sync(Some(&drafts_request("1", add)))).await;
        let added = collection(&doc)
            .child("AirSync:Responses")
            .unwrap_or_else(|| panic!("{doc:?}"))
            .child("AirSync:Add")
            .unwrap();
        let id = added.child_text("AirSync:ServerId").unwrap().to_owned();
        let references: Vec<(String, String)> = added
            .child("AirSync:ApplicationData")
            .unwrap()
            .child("AirSyncBase:Attachments")
            .unwrap()
            .children_named("AirSyncBase:Attachment")
            .map(|a| {
                (
                    a.child_text("AirSyncBase:ClientId").unwrap().to_owned(),
                    a.child_text("AirSyncBase:FileReference")
                        .unwrap()
                        .to_owned(),
                )
            })
            .collect();
        assert_eq!(references.len(), 2);
        assert!(
            references[0].1.starts_with(&format!("{id}:")),
            "{references:?}"
        );
        // The stored part behind the reference is the file.
        let (rest, index) = references[0].1.rsplit_once(':').unwrap();
        let (_, uid) = split_id(rest).unwrap();
        let stored = load_message(&session.mailbox().unwrap(), "Drafts", uid).unwrap();
        assert_eq!(
            crate::mime::parts(&stored.raw)[index.parse::<usize>().unwrap()].body,
            b"first"
        );
        // Deleting "a" by its reference keeps "b".
        let key = collection(&doc)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let change = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", id.as_str()))
                .with(Element::new("AirSync:ApplicationData").with(
                    Element::new("AirSyncBase:Attachments").with(
                        Element::new("AirSyncBase:Delete").with(Element::text(
                            "AirSyncBase:FileReference",
                            references[0].1.as_str(),
                        )),
                    ),
                )),
        );
        let doc = decoded(session.sync(Some(&drafts_request(&key, change)))).await;
        let saved = folder_files(&maildir.join(".Drafts"));
        assert_eq!(saved.len(), 1);
        assert!(
            !saved[0].contains("a.txt") && saved[0].contains("b.txt"),
            "{doc:?} {references:?} {}",
            saved[0]
        );
        assert!(saved[0].contains("Subject: files"), "{}", saved[0]);
        // The edited draft keeps its ServerId: the phone gets a Change with
        // the new file references, fetches by them and deletes by them.
        let changed = collection(&doc)
            .child("AirSync:Commands")
            .and_then(|c| c.child("AirSync:Change"))
            .unwrap_or_else(|| panic!("{doc:?}"));
        assert_eq!(changed.child_text("AirSync:ServerId"), Some(id.as_str()));
        let fresh: Vec<String> = changed
            .child("AirSync:ApplicationData")
            .and_then(|d| d.child("AirSyncBase:Attachments"))
            .unwrap()
            .children_named("AirSyncBase:Attachment")
            .filter_map(|a| a.child_text("AirSyncBase:FileReference"))
            .map(str::to_owned)
            .collect();
        assert_eq!(fresh.len(), 1, "{fresh:?}");
        assert!(fresh[0].starts_with(&format!("{id}:")), "{fresh:?}");
        let mailbox = session.mailbox().unwrap();
        let fetched = session.fetch_item(
            &mailbox,
            &Element::new("ItemOperations:Fetch")
                .with(Element::text("AirSync:CollectionId", "Drafts"))
                .with(Element::text("AirSync:ServerId", id.as_str())),
            &mut FetchBudget::default(),
        );
        assert_eq!(fetched.child_text("ItemOperations:Status"), Some("1"));
        let fetched_ref = session.fetch_item(
            &mailbox,
            &Element::new("ItemOperations:Fetch").with(Element::text(
                "AirSyncBase:FileReference",
                fresh[0].as_str(),
            )),
            &mut FetchBudget::default(),
        );
        assert_eq!(fetched_ref.child_text("ItemOperations:Status"), Some("1"));
        assert!(
            fetched_ref
                .child("ItemOperations:Properties")
                .and_then(|p| p.child_text("ItemOperations:Data"))
                .is_some_and(|d| d == base64::engine::general_purpose::STANDARD.encode(b"second"))
        );
        let key = collection(&doc)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let change = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", id.as_str()))
                .with(Element::new("AirSync:ApplicationData").with(
                    Element::new("AirSyncBase:Attachments").with(
                        Element::new("AirSyncBase:Delete").with(Element::text(
                            "AirSyncBase:FileReference",
                            fresh[0].as_str(),
                        )),
                    ),
                )),
        );
        let doc = decoded(session.sync(Some(&drafts_request(&key, change)))).await;
        let commands = collection(&doc).child("AirSync:Commands").unwrap();
        assert!(commands.child("AirSync:Delete").is_none(), "{doc:?}");
        let saved = folder_files(&maildir.join(".Drafts"));
        assert_eq!(saved.len(), 1);
        assert!(!saved[0].contains("b.txt"), "{}", saved[0]);
        // 14.1 never adds attachments.
        let old = test_session(root.path(), None);
        let item = Element::new("AirSync:Add").with(
            Element::new("AirSync:ApplicationData")
                .with(Element::new("AirSyncBase:Attachments").with(file("x", "x.txt", b"x"))),
        );
        let mut mailbox = old.mailbox().unwrap();
        assert_eq!(
            old.save_draft(&mut mailbox, "Drafts", &item, None)
                .unwrap_err(),
            "6"
        );
    }

    #[tokio::test]
    async fn forwarded_meetings_reach_their_forwardees() {
        let root = tempfile::tempdir().unwrap();
        crate::maildir::Maildir::create(root.path().join("mail/example.test/ann/Maildir")).unwrap();
        let calendar = root.path().join("dav/ann@example.test/calendars/default");
        std::fs::create_dir_all(&calendar).unwrap();
        let event = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:meet\r\n\
SUMMARY:Planning\r\nDTSTART:20261202T090000Z\r\nORGANIZER:mailto:ann@example.test\r\n\
ATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@example.org\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        std::fs::write(calendar.join("meet.ics"), event).unwrap();
        let forwardee = |name: &str, email: &str| {
            Element::new("ComposeMail:Forwardee")
                .with(Element::text("ComposeMail:Name", name))
                .with(Element::text("ComposeMail:Email", email))
        };
        let request = Element::new("ComposeMail:SmartForward")
            .with(Element::text("ComposeMail:ClientId", "f1"))
            .with(
                Element::new("ComposeMail:Source")
                    .with(Element::text("ComposeMail:FolderId", CALENDAR_ID))
                    .with(Element::text("ComposeMail:ItemId", "@calendar:meet")),
            )
            .with(Element::text(
                "ComposeMail:Mime",
                "To: dan@example.org\r\nSubject: Fwd: Planning\r\nContent-Type: text/plain\r\n\r\nSee below\r\n",
            ))
            .with(
                Element::new("ComposeMail:Forwardees")
                    .with(forwardee("Dan", "Dan@example.org"))
                    .with(forwardee("Eve", "eve@example.org"))
                    .with(forwardee("Bob", "bob@example.org"))
                    .with(forwardee("Me", "ann@example.test"))
                    .with(forwardee("", "not an address")),
            );
        let session = session_with(root.path(), 161, None);
        let state = session.state.clone();
        let response = session
            .send("SmartForward", Some(request), None, false)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let sent = state.outbox.as_ref().unwrap().lock().unwrap().clone();
        assert_eq!(sent.len(), 2, "{sent:?}");
        // The phone's mail, with the invitation added.
        assert_eq!(sent[0].0, ["dan@example.org"]);
        let parts = crate::mime::parts(&sent[0].1);
        assert!(parts.iter().any(|p| p.text().contains("See below")));
        let invite = parts
            .iter()
            .find(|p| p.media_type == "text/calendar")
            .unwrap()
            .text();
        assert!(invite.contains("METHOD:REQUEST\r\n"), "{invite}");
        for attendee in ["mailto:dan@example.org", "mailto:eve@example.org"] {
            assert!(invite.contains(attendee), "{attendee}: {invite}");
        }
        assert_eq!(
            invite.matches("mailto:bob@example.org").count(),
            1,
            "{invite}"
        );
        assert!(
            invite.contains("ORGANIZER:mailto:ann@example.test"),
            "{invite}"
        );
        // Forwardees the mail does not reach get the invitation alone.
        let mut alone = sent[1].0.clone();
        alone.sort();
        assert_eq!(alone, ["bob@example.org", "eve@example.org"]);
        // The organiser's event lists the new attendees.
        let stored = std::fs::read_to_string(calendar.join("meet.ics")).unwrap();
        assert!(stored.contains("CN=\"Eve\";ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:eve@example.org"), "{stored}");
        assert!(!stored.contains("METHOD"), "{stored}");
        // Someone else's meeting is forwarded but not changed.
        assert!(!organised_by(
            &stored.replace("ann@", "zed@"),
            "ann@example.test"
        ));
    }

    #[tokio::test]
    async fn forwarded_occurrences_go_alone_and_notify_the_organiser() {
        let root = tempfile::tempdir().unwrap();
        crate::maildir::Maildir::create(root.path().join("mail/example.test/ann/Maildir")).unwrap();
        let calendar = root.path().join("dav/ann@example.test/calendars/default");
        std::fs::create_dir_all(&calendar).unwrap();
        let series = |organiser: &str| {
            format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:daily\r\nSUMMARY:Planning\r\n\
DTSTART:20261202T090000Z\r\nDTEND:20261202T100000Z\r\nRRULE:FREQ=DAILY;COUNT=5\r\n\
EXDATE:20261204T090000Z\r\nORGANIZER:mailto:{organiser}\r\n\
ATTENDEE:mailto:ann@example.test\r\nATTENDEE:mailto:bob@example.org\r\n\
END:VEVENT\r\nBEGIN:VEVENT\r\nUID:daily\r\n\
RECURRENCE-ID:20261203T090000Z\r\nSUMMARY:Moved\r\nDTSTART:20261203T110000Z\r\n\
DTEND:20261203T120000Z\r\nORGANIZER:mailto:{organiser}\r\nATTENDEE:mailto:ann@example.test\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n"
            )
        };
        let forward = |instance: &str, to: &str| {
            Element::new("ComposeMail:SmartForward")
                .with(Element::text("ComposeMail:ClientId", "f"))
                .with(
                    Element::new("ComposeMail:Source")
                        .with(Element::text("ComposeMail:FolderId", CALENDAR_ID))
                        .with(Element::text("ComposeMail:ItemId", "@calendar:daily"))
                        .with(Element::text("ComposeMail:InstanceId", instance)),
                )
                .with(Element::text(
                    "ComposeMail:Mime",
                    format!("To: {to}\r\nSubject: Fwd\r\n\r\nSee below\r\n"),
                ))
                .with(
                    Element::new("ComposeMail:Forwardees").with(
                        Element::new("ComposeMail:Forwardee")
                            .with(Element::text("ComposeMail:Name", "Dan"))
                            .with(Element::text("ComposeMail:Email", to)),
                    ),
                )
        };
        let invite = |message: &[u8]| {
            crate::mime::parts(message)
                .iter()
                .find(|p| p.media_type == "text/calendar")
                .unwrap()
                .text()
        };
        let run = async |request: Element| {
            let session = session_with(root.path(), 161, None);
            let state = session.state.clone();
            let response = session
                .send("SmartForward", Some(request), None, false)
                .await;
            let sent = state.outbox.as_ref().unwrap().lock().unwrap().clone();
            (response, sent)
        };

        // Someone else's meeting: the edited occurrence goes alone, and the
        // organiser is told who got it.
        std::fs::write(calendar.join("daily.ics"), series("zed@example.org")).unwrap();
        let (response, sent) = run(forward("2026-12-03T09:00:00.000Z", "dan@example.org")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(sent.len(), 2, "{sent:?}");
        let ics = invite(&sent[0].1);
        assert_eq!(ics.matches("BEGIN:VEVENT").count(), 1, "{ics}");
        for line in [
            "METHOD:REQUEST\r\n",
            "RECURRENCE-ID:20261203T090000Z\r\n",
            "SUMMARY:Moved\r\n",
            "DTSTART:20261203T110000Z\r\n",
            "mailto:dan@example.org",
        ] {
            assert!(ics.contains(line), "{line}: {ics}");
        }
        assert!(!ics.contains("RRULE"), "{ics}");
        assert_eq!(sent[1].0, ["zed@example.org"]);
        let notice = String::from_utf8_lossy(&sent[1].1).into_owned();
        assert!(
            notice.starts_with("Auto-Submitted: auto-generated\r\n"),
            "{notice}"
        );
        assert!(
            notice.contains("Subject: Meeting Forward Notification: Moved"),
            "{notice}"
        );
        let body = |mail: &[u8]| -> String {
            crate::mime::parts(mail)
                .iter()
                .find(|p| p.media_type == "text/plain")
                .map(|p| p.text())
                .unwrap_or_default()
        };
        let text = body(&sent[1].1);
        assert!(text.contains("  Dan <dan@example.org>"), "{text}");
        assert!(
            text.contains("2026-12-03 11:00 UTC, one occurrence"),
            "{text}"
        );
        assert!(
            !crate::mime::parts(&sent[1].1)
                .iter()
                .any(|p| p.media_type == "text/calendar")
        );
        assert_eq!(
            std::fs::read_to_string(calendar.join("daily.ics")).unwrap(),
            series("zed@example.org"),
            "not ours: unchanged"
        );

        // A cancelled occurrence is not found.
        let (response, sent) = run(forward("2026-12-04T09:00:00.000Z", "dan@example.org")).await;
        let doc = decoded(response).await;
        assert_eq!(doc.child_text("ComposeMail:Status"), Some("150"), "{doc:?}");
        assert!(sent.is_empty(), "nothing sent");

        // Our own series: an unedited occurrence goes with the master's
        // fields at its time, the forwardee is added to that occurrence
        // only, and nobody is notified.
        std::fs::write(calendar.join("daily.ics"), series("ann@example.test")).unwrap();
        let (response, sent) = run(forward("2026-12-05T09:00:00.000Z", "eve@example.org")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(sent.len(), 1, "no notice to ourselves");
        let ics = invite(&sent[0].1);
        assert_eq!(ics.matches("BEGIN:VEVENT").count(), 1, "{ics}");
        for line in [
            "RECURRENCE-ID:20261205T090000Z\r\n",
            "DTSTART:20261205T090000Z\r\n",
            "DTEND:20261205T100000Z\r\n",
            "SUMMARY:Planning\r\n",
            "mailto:eve@example.org",
        ] {
            assert!(ics.contains(line), "{line}: {ics}");
        }
        assert!(!ics.contains("RRULE") && !ics.contains("EXDATE"), "{ics}");
        let stored = std::fs::read_to_string(calendar.join("daily.ics")).unwrap();
        let parsed = Series::parse(&stored).unwrap();
        let master = &parsed.lines[parsed.master.0..=parsed.master.1];
        assert!(!master.iter().any(|l| l.contains("eve@")), "{stored}");
        let edited = parsed.edited("20261205T090000Z").unwrap();
        assert!(
            parsed.lines[edited.0..=edited.1]
                .iter()
                .any(|l| l.ends_with("mailto:eve@example.org")),
            "{stored}"
        );
        assert!(
            stored.contains("SUMMARY:Moved"),
            "other edits stay: {stored}"
        );
        // Someone invited already: the file is not touched.
        let (response, sent) = run(forward("2026-12-06T09:00:00.000Z", "bob@example.org")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            std::fs::read_to_string(calendar.join("daily.ics")).unwrap(),
            stored
        );
        // Times that are no occurrence are not found.
        for instance in ["2026-12-06T10:00:00.000Z", "2026-12-01T09:00:00.000Z", "x"] {
            let (response, sent) = run(forward(instance, "dan@example.org")).await;
            let doc = decoded(response).await;
            assert_eq!(
                doc.child_text("ComposeMail:Status"),
                Some("150"),
                "{instance}"
            );
            assert!(sent.is_empty());
        }

        // A series in a zone: the occurrence keeps its zone and VTIMEZONE.
        let zoned = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Vienna\r\n\
BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n\
RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\nEND:STANDARD\r\nBEGIN:DAYLIGHT\r\n\
DTSTART:19700329T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\n\
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\n\
BEGIN:VEVENT\r\nUID:z\r\nSUMMARY:Standup\r\nDTSTART;TZID=Europe/Vienna:20261202T100000\r\n\
DTEND;TZID=Europe/Vienna:20261202T101500\r\nRRULE:FREQ=DAILY\r\n\
EXDATE;TZID=Europe/Vienna:20261204T100000\r\nORGANIZER:mailto:zed@example.org\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n";
        let fwd = [("".to_owned(), "dan@example.org".to_owned())];
        let one = forward_meeting(zoned, Some("2026-12-05T09:00:00.000Z"), &fwd).unwrap();
        for line in [
            "BEGIN:VTIMEZONE\r\n",
            "RECURRENCE-ID;TZID=Europe/Vienna:20261205T100000\r\n",
            "DTSTART;TZID=Europe/Vienna:20261205T100000\r\n",
            "DTEND;TZID=Europe/Vienna:20261205T101500\r\n",
        ] {
            assert!(one.request.contains(line), "{line}: {}", one.request);
        }
        assert_eq!(one.request.matches("BEGIN:VEVENT").count(), 1);
        assert!(forward_meeting(zoned, Some("2026-12-04T09:00:00.000Z"), &fwd).is_none());

        // An invitation for one occurrence (no master) goes as it is.
        let single = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\n\
RECURRENCE-ID:20261203T090000Z\r\nDTSTART:20261203T110000Z\r\n\
ORGANIZER:mailto:zed@example.org\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let forwarded = forward_meeting(single, Some("2026-12-03T09:00:00.000Z"), &fwd).unwrap();
        assert_eq!(forwarded.base, single);
        assert!(
            forwarded
                .request
                .contains("RECURRENCE-ID:20261203T090000Z\r\n")
        );
        let notice = forward_notification("ann@example.test", &forwarded).unwrap();
        assert!(
            body(&notice).contains("  dan@example.org"),
            "{}",
            body(&notice)
        );
        // Nothing new for the organiser: no notice.
        let known =
            forward_meeting(single, None, &[("".into(), "zed@example.org".into())]).unwrap();
        assert!(
            known.added.is_empty() && forward_notification("ann@example.test", &known).is_none()
        );
    }

    #[tokio::test]
    async fn mime_drafts_are_parsed_and_filed() {
        let root = tempfile::tempdir().unwrap();
        let maildir = root.path().join("mail/example.test/ann/Maildir");
        crate::maildir::Maildir::create(&maildir).unwrap();
        crate::maildir::Maildir::create(maildir.join(".Drafts")).unwrap();
        let session = session_with(root.path(), 161, None);
        decoded(session.sync(Some(&drafts_request("0", Element::new("AirSync:Commands"))))).await;
        let data = |mime: &str| {
            Element::new("AirSync:ApplicationData").with(
                Element::new("AirSyncBase:Body")
                    .with(Element::text("AirSyncBase:Type", "4"))
                    .with(Element::opaque(
                        "AirSyncBase:Data",
                        mime.as_bytes().to_vec(),
                    )),
            )
        };
        let mime = "From: someone@else.test\nTo: Bob <bob@example.org>\nCc: carol@example.net\n\
Subject: Plan\nIn-Reply-To: <orig@example.org>\nMIME-Version: 1.0\n\
Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain; charset=utf-8\n\n\
Hello Bob\n--b\nContent-Type: application/pdf\nContent-Disposition: attachment; filename=a.pdf\n\n\
PDF\n--b--\n";
        let add = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "m1"))
                .with(data(mime)),
        );
        let doc = decoded(session.sync(Some(&drafts_request("1", add)))).await;
        let added = collection(&doc)
            .child("AirSync:Responses")
            .and_then(|r| r.child("AirSync:Add"))
            .unwrap_or_else(|| panic!("{doc:?}"));
        assert_eq!(added.child_text("AirSync:Status"), Some("1"));
        let id = added.child_text("AirSync:ServerId").unwrap().to_owned();
        // Filed as sent, every header kept; only the line ends become CRLF.
        let saved = folder_files(&maildir.join(".Drafts"));
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0], mime.replace('\n', "\r\n"));

        // A MIME edit replaces the draft under the same ServerId.
        let key = collection(&doc)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let change = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", id.as_str()))
                .with(data(
                    "To: bob@example.org\r\nSubject: Second\r\n\r\nChanged\r\n",
                )),
        );
        let doc = decoded(session.sync(Some(&drafts_request(&key, change)))).await;
        let commands = collection(&doc).child("AirSync:Commands").unwrap();
        assert!(commands.child("AirSync:Delete").is_none(), "{doc:?}");
        assert_eq!(
            commands
                .child("AirSync:Change")
                .and_then(|c| c.child_text("AirSync:ServerId")),
            Some(id.as_str())
        );
        let saved = folder_files(&maildir.join(".Drafts"));
        assert_eq!(saved.len(), 1);
        assert!(saved[0].contains("Subject: Second\r\n"), "{}", saved[0]);
        assert!(!saved[0].contains("a.pdf"), "{}", saved[0]);

        // A signed draft is filed byte for byte and sent unchanged, as the
        // user: a foreign From becomes the user's, a foreign Sender goes.
        let mut mailbox = session.mailbox().unwrap();
        let signed = "From: Someone <someone@else.test>\r\nSender: boss@else.test\r\n\
To: bob@example.org\r\nX-Custom: kept\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=s\r\n\r\n\
--s\r\nContent-Type: text/plain\r\n\r\nSigned text\r\n--s\r\n\
Content-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\n\
MIIB\r\n--s--\r\n";
        let add = Element::new("AirSync:Add").with(data(signed));
        let (uid, _) = session
            .save_draft(&mut mailbox, "Drafts", &add, None)
            .unwrap();
        let stored = load_message(&mailbox, "Drafts", uid).unwrap();
        assert_eq!(stored.raw, signed.as_bytes());
        let encrypted = "To: bob@example.org\r\nMIME-Version: 1.0\r\n\
Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\r\n\
Content-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHA6CAMIACAQAx\r\n";
        let (sealed_uid, _) = session
            .save_draft(
                &mut mailbox,
                "Drafts",
                &Element::new("AirSync:Add").with(data(encrypted)),
                None,
            )
            .unwrap();
        assert_eq!(
            load_message(&mailbox, "Drafts", sealed_uid).unwrap().raw,
            encrypted.as_bytes()
        );
        // An encrypted draft cannot be read, so a field edit is refused;
        // attachment changes beside a signed MIME body would break it.
        let edit = Element::new("AirSync:Change").with(
            Element::new("AirSync:ApplicationData").with(Element::text("Email:Subject", "New")),
        );
        assert_eq!(
            session
                .save_draft(
                    &mut mailbox,
                    "Drafts",
                    &edit,
                    Some((sealed_uid, sealed_uid))
                )
                .unwrap_err(),
            "6"
        );
        let with_files = Element::new("AirSync:Add").with(
            data(signed).with(
                Element::new("AirSyncBase:Attachments").with(
                    Element::new("AirSyncBase:Add")
                        .with(Element::text("AirSyncBase:ClientId", "f"))
                        .with(Element::text("AirSyncBase:DisplayName", "x.txt"))
                        .with(Element::text("AirSyncBase:Content", "x")),
                ),
            ),
        );
        assert_eq!(
            session
                .save_draft(&mut mailbox, "Drafts", &with_files, None)
                .unwrap_err(),
            "6"
        );
        session.send_draft(&mut mailbox, "Drafts", uid).unwrap();
        let sent = session
            .state
            .outbox
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, ["bob@example.org"]);
        let out = String::from_utf8(sent[0].1.clone()).unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            body,
            signed.split_once("\r\n\r\n").unwrap().1,
            "body unchanged"
        );
        assert!(head.contains("From: ann@example.test\r\n"), "{head}");
        assert!(!head.contains("else.test"), "{head}");
        assert!(head.contains("X-Custom: kept\r\n"), "{head}");
        assert!(
            load_message(&mailbox, "Drafts", uid).is_none(),
            "sent drafts go"
        );
        // The user's own From (with its name) and Sender stay.
        let own = "From: Ann <ann@example.test>\r\nSender: ann@example.test\r\nX: y\r\n\r\nz\r\n";
        let (restamped, sender) = restamp(own.as_bytes(), "ann@example.test", &[]).unwrap();
        let restamped = String::from_utf8(restamped).unwrap();
        assert!(
            restamped.contains("From: Ann <ann@example.test>\r\nSender: ann@example.test\r\n")
                && restamped.matches("From:").count() == 1,
            "{restamped}"
        );
        assert_eq!(sender, "ann@example.test");
        // A send-as identity in From stays and is the sender; any other
        // address is replaced by the user's.
        let alias = "From: Team <team@example.test>\r\nSender: ann@example.test\r\n\r\nz\r\n";
        let identities = [
            "ann@example.test".to_owned(),
            "team@example.test".to_owned(),
        ];
        let (restamped, sender) =
            restamp(alias.as_bytes(), "ann@example.test", &identities).unwrap();
        let restamped = String::from_utf8(restamped).unwrap();
        assert!(
            restamped.contains("From: Team <team@example.test>\r\nSender: ann@example.test\r\n"),
            "{restamped}"
        );
        assert_eq!(sender, "team@example.test");
        let (restamped, sender) = restamp(alias.as_bytes(), "ann@example.test", &[]).unwrap();
        let restamped = String::from_utf8(restamped).unwrap();
        assert!(
            restamped.contains("From: ann@example.test\r\n") && !restamped.contains("team@"),
            "{restamped}"
        );
        assert_eq!(sender, "ann@example.test");
    }

    #[tokio::test]
    async fn signed_drafts_are_unwrapped_on_edit_and_mime_drafts_take_attachment_changes() {
        let root = tempfile::tempdir().unwrap();
        let maildir = root.path().join("mail/example.test/ann/Maildir");
        crate::maildir::Maildir::create(&maildir).unwrap();
        crate::maildir::Maildir::create(maildir.join(".Drafts")).unwrap();
        let mut session = session_with(root.path(), 161, None);
        Arc::get_mut(&mut session.state).unwrap().send_as =
            vec!["ann@example.test".into(), "team@example.test".into()];
        let mut mailbox = session.mailbox().unwrap();
        let mime = |text: &str| {
            Element::new("AirSyncBase:Body")
                .with(Element::text("AirSyncBase:Type", "4"))
                .with(Element::opaque(
                    "AirSyncBase:Data",
                    text.as_bytes().to_vec(),
                ))
        };
        let file = |mailbox: &UserMailbox, uid: u32| {
            load_message(mailbox, "Drafts", uid)
                .map(|m| String::from_utf8(m.raw).unwrap())
                .unwrap()
        };
        // The decoded text of every part.
        let text = |message: &str| -> String {
            crate::mime::parts(message.as_bytes())
                .iter()
                .map(crate::mime::Part::text)
                .collect()
        };
        let subject_edit = Element::new("AirSync:Change").with(
            Element::new("AirSync:ApplicationData").with(Element::text("Email:Subject", "Edited")),
        );

        // multipart/signed: the signed part stays, the signature goes, and
        // the send-as From is kept.
        let signed = "From: Team <team@example.test>\r\nTo: bob@example.org\r\nSubject: Old\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=s\r\n\r\n\
--s\r\nContent-Type: multipart/mixed; boundary=m\r\n\r\n--m\r\nContent-Type: text/plain\r\n\r\n\
Signed text\r\n--m\r\nContent-Type: text/plain; name=n.txt\r\n\
Content-Disposition: attachment; filename=n.txt\r\n\r\nnotes\r\n--m--\r\n--s\r\n\
Content-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\n\
MIIB\r\n--s--\r\n";
        let add = Element::new("AirSync:Add")
            .with(Element::new("AirSync:ApplicationData").with(mime(signed)));
        let (uid, _) = session
            .save_draft(&mut mailbox, "Drafts", &add, None)
            .unwrap();
        let (new, _) = session
            .save_draft(&mut mailbox, "Drafts", &subject_edit, Some((uid, uid)))
            .unwrap();
        let edited = file(&mailbox, new);
        assert!(edited.contains("Subject: Edited\r\n"), "{edited}");
        assert!(edited.contains("From: team@example.test\r\n"), "{edited}");
        assert!(edited.contains("To: bob@example.org\r\n"), "{edited}");
        assert!(
            text(&edited).contains("Signed text") && edited.contains("n.txt"),
            "{edited}"
        );
        assert!(
            !edited.contains("pkcs7") && !edited.contains("smime.p7s"),
            "{edited}"
        );
        // Sent from the send-as identity, not rewritten.
        session.send_draft(&mut mailbox, "Drafts", new).unwrap();
        let sent = session
            .state
            .outbox
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .clone();
        let out = String::from_utf8(sent[0].1.clone()).unwrap();
        assert!(out.contains("From: team@example.test\r\n"), "{out}");
        assert!(!out.contains("From: ann@"), "{out}");

        // Signed around encrypted content: still unreadable, refused.
        let wrapped = "To: bob@example.org\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=s\r\n\r\n\
--s\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n\
Content-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHA6CAMIACAQAx\r\n--s\r\n\
Content-Type: application/pkcs7-signature\r\n\r\nMIIB\r\n--s--\r\n";
        let add = Element::new("AirSync:Add")
            .with(Element::new("AirSync:ApplicationData").with(mime(wrapped)));
        let (uid, _) = session
            .save_draft(&mut mailbox, "Drafts", &add, None)
            .unwrap();
        assert_eq!(
            session
                .save_draft(&mut mailbox, "Drafts", &subject_edit, Some((uid, uid)))
                .unwrap_err(),
            "6"
        );

        // Opaque signed-data: its content is taken out of the CMS.
        let tlv = |tag: u8, content: &[u8]| [&[tag, content.len() as u8][..], content].concat();
        let content = b"Content-Type: text/plain\r\n\r\nOpaque text\r\n";
        let data_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
        let signed_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
        let encapsulated = tlv(
            0x30,
            &[tlv(0x06, &data_oid), tlv(0xa0, &tlv(0x04, content))].concat(),
        );
        let signed_data = tlv(
            0x30,
            &[
                tlv(0x02, &[1]),
                tlv(0x31, &[]),
                encapsulated,
                tlv(0x31, &[]),
            ]
            .concat(),
        );
        let cms = tlv(
            0x30,
            &[tlv(0x06, &signed_oid), tlv(0xa0, &signed_data)].concat(),
        );
        let opaque = format!(
            "To: bob@example.org\r\nSubject: Old\r\nMIME-Version: 1.0\r\n\
Content-Type: application/pkcs7-mime; smime-type=signed-data; name=smime.p7m\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            base64::engine::general_purpose::STANDARD.encode(&cms)
        );
        let add = Element::new("AirSync:Add")
            .with(Element::new("AirSync:ApplicationData").with(mime(&opaque)));
        let (uid, _) = session
            .save_draft(&mut mailbox, "Drafts", &add, None)
            .unwrap();
        let (new, _) = session
            .save_draft(&mut mailbox, "Drafts", &subject_edit, Some((uid, uid)))
            .unwrap();
        let edited = file(&mailbox, new);
        assert!(edited.contains("Subject: Edited\r\n"), "{edited}");
        assert!(
            text(&edited).contains("Opaque text") && !edited.contains("pkcs7"),
            "{edited}"
        );

        // A MIME body with attachment changes: the Delete (naming the stored
        // draft's part) and the Add apply to the phone's MIME.
        let first = "From: team@example.test\r\nTo: bob@example.org\r\nSubject: Files\r\n\
Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nHi\r\n\
--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\nPDF\r\n--b--\r\n";
        let add = Element::new("AirSync:Add")
            .with(Element::new("AirSync:ApplicationData").with(mime(first)));
        let (uid, _) = session
            .save_draft(&mut mailbox, "Drafts", &add, None)
            .unwrap();
        let second = "From: team@example.test\r\nTo: bob@example.org\r\nSubject: Files 2\r\n\
Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nHi again\r\n\
--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\nPDF\r\n\
--b\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=b.txt\r\n\r\nBEE\r\n--b--\r\n";
        let change = Element::new("AirSync:Change").with(
            Element::new("AirSync:ApplicationData")
                .with(mime(second))
                .with(
                    Element::new("AirSyncBase:Attachments")
                        .with(Element::new("AirSyncBase:Delete").with(Element::text(
                            "AirSyncBase:FileReference",
                            format!("Drafts:{uid}:1"),
                        )))
                        .with(
                            Element::new("AirSyncBase:Add")
                                .with(Element::text("AirSyncBase:ClientId", "c"))
                                .with(Element::text("AirSyncBase:DisplayName", "c.txt"))
                                .with(Element::text("AirSyncBase:Content", "SEA")),
                        ),
                ),
        );
        let (new, references) = session
            .save_draft(&mut mailbox, "Drafts", &change, Some((uid, uid)))
            .unwrap();
        let edited = file(&mailbox, new);
        assert!(
            edited.contains("Subject: Files 2\r\n") && text(&edited).contains("Hi again"),
            "{edited}"
        );
        assert!(edited.contains("From: team@example.test\r\n"), "{edited}");
        assert!(!edited.contains("a.pdf"), "{edited}");
        assert!(
            edited.contains("b.txt") && edited.contains("c.txt"),
            "{edited}"
        );
        // The added file's reference names its part of the stored copy.
        let parts = crate::mime::parts(edited.as_bytes());
        assert_eq!(references.len(), 1);
        let (client, reference) = &references[0];
        assert_eq!(client, "c");
        let index: usize = reference.rsplit_once(':').unwrap().1.parse().unwrap();
        assert_eq!(parts[index].filename.as_deref(), Some("c.txt"));
        assert_eq!(parts[index].body, b"SEA");
    }

    #[test]
    fn version_16_mail_carries_draft_and_reply_state() {
        let raw = "From: a@example.org\r\nBcc: hidden@example.org\r\nSubject: s\r\n\r\nx\r\n";
        let mut answered = message(3, raw, true);
        answered.flags.push("\\Answered".into());
        let state = CollectionState {
            body_type: 1,
            ..CollectionState::default()
        };
        let old = application_data(&answered, &state, "Drafts", 141);
        assert!(
            old.child("Email2:IsDraft").is_none() && old.child("Email2:LastVerbExecuted").is_none()
        );
        let new = application_data(&answered, &state, "Drafts", 161);
        assert_eq!(new.child_text("Email2:IsDraft"), Some("1"));
        assert_eq!(new.child_text("Email2:Bcc"), Some("hidden@example.org"));
        assert_eq!(new.child_text("Email2:LastVerbExecuted"), Some("1"));
        let inbox = application_data(&message(4, raw, false), &state, "INBOX", 160);
        assert_eq!(inbox.child_text("Email2:IsDraft"), Some("0"));
        assert!(inbox.child("Email2:Bcc").is_none());
        assert!(wbxml::decode(&wbxml::encode(&new)).is_ok());
    }

    const SERIES: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:weekly\r\n\
SUMMARY:Standup\r\nDTSTART:20261102T090000Z\r\nDTEND:20261102T093000Z\r\n\
LOCATION:Room 1\r\nRRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:weekly\r\n\
RECURRENCE-ID:20261109T090000Z\r\nSUMMARY:Moved\r\nDTSTART:20261109T100000Z\r\n\
DTEND:20261109T103000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn version_16_calendar_uses_instance_ids_and_airsyncbase_location() {
        let old = pim_data(SERIES, true, 141);
        assert_eq!(old.child_text("Calendar:Location"), Some("Room 1"));
        let new = pim_data(SERIES, true, 161);
        assert!(new.child("Calendar:Location").is_none());
        assert_eq!(
            new.child("AirSyncBase:Location")
                .and_then(|l| l.child_text("AirSyncBase:DisplayName")),
            Some("Room 1")
        );
        let exception = new
            .child("Calendar:Exceptions")
            .and_then(|e| e.child("Calendar:Exception"))
            .unwrap();
        assert_eq!(
            exception.child_text("AirSyncBase:InstanceId"),
            Some("20261109T090000Z")
        );
        assert!(exception.child("Calendar:ExceptionStartTime").is_none());
        assert!(wbxml::decode(&wbxml::encode(&new)).is_ok());

        // Deleting one occurrence excludes it (and drops its edited copy).
        let cancelled = cancel_occurrence(SERIES, "20261109T090000Z").unwrap();
        assert!(
            cancelled.contains("EXDATE:20261109T090000Z\r\nEND:VEVENT"),
            "{cancelled}"
        );
        assert!(!cancelled.contains("Moved"), "{cancelled}");
        assert!(cancelled.contains("RRULE:FREQ=WEEKLY"));
        assert!(
            cancel_occurrence(
                "BEGIN:VEVENT\r\nUID:x\r\nEND:VEVENT\r\n",
                "20261109T090000Z"
            )
            .is_none()
        );

        // Editing one occurrence: its own copy, the rest from the series.
        let data = Element::new("AirSync:ApplicationData")
            .with(Element::text("Calendar:StartTime", "20261116T110000Z"));
        let edited = edit_occurrence(SERIES, "20261116T090000Z", &data).unwrap();
        let copy = &edited[edited.find("RECURRENCE-ID:20261116T090000Z").unwrap()..];
        let copy = &copy[..copy.find("END:VEVENT").unwrap()];
        assert!(copy.contains("\r\nDTSTAMP:"), "{copy}");
        assert!(
            copy.contains("DTSTART:20261116T110000Z\r\nDTEND:20261116T113000Z\r\n"),
            "{copy}"
        );
        for kept in ["SUMMARY:Standup", "LOCATION:Room 1"] {
            assert!(copy.contains(kept), "{kept}: {copy}");
        }
        assert!(
            !copy.contains("RRULE") && !copy.contains("DTSTART:20261102"),
            "{copy}"
        );
        assert!(edited.contains("SUMMARY:Moved"), "other edits stay");
        // Editing an edited occurrence replaces that copy.
        let data =
            Element::new("AirSync:ApplicationData").with(Element::text("Calendar:Subject", "Late"));
        let edited = edit_occurrence(SERIES, "20261109T090000Z", &data).unwrap();
        assert!(!edited.contains("Moved"), "{edited}");
        assert!(
            edited.contains("DTSTART:20261109T100000Z\r\nSUMMARY:Late\r\nDTEND:20261109T103000Z"),
            "{edited}"
        );

        let data = Element::new("AirSync:ApplicationData")
            .with(Element::text("Calendar:EndTime", "20261109T110000Z"));
        let edited = edit_occurrence(SERIES, "20261109T090000Z", &data).unwrap();
        assert!(
            edited.contains("DTSTART:20261109T100000Z\r\nDTEND:20261109T110000Z"),
            "{edited}"
        );
        // The master's attendees, alarm and status go into the copy; a local
        // (TZID) series gets RECURRENCE-ID and EXDATE in its own form.
        let local = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:team\r\nSUMMARY:Team\r\n\
DTSTART;TZID=Europe/Vienna:20261102T090000\r\nDTEND;TZID=Europe/Vienna:20261102T100000\r\n\
RRULE:FREQ=WEEKLY\r\nSTATUS:CONFIRMED\r\nATTENDEE;CN=Bob:mailto:bob@example.org\r\n\
BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let data = Element::new("AirSync:ApplicationData")
            .with(Element::text("Calendar:Subject", "Team (moved)"));
        let edited = edit_occurrence(local, "20261109T080000Z", &data).unwrap();
        let copy = &edited[edited.rfind("BEGIN:VEVENT").unwrap()..];
        for kept in [
            "RECURRENCE-ID;TZID=Europe/Vienna:20261109T090000\r\n",
            "DTSTART;TZID=Europe/Vienna:20261109T090000\r\n",
            "DTEND;TZID=Europe/Vienna:20261109T100000\r\n",
            "SUMMARY:Team (moved)",
            "STATUS:CONFIRMED",
            "ATTENDEE;CN=Bob:mailto:bob@example.org",
            "BEGIN:VALARM\r\nTRIGGER:-PT15M",
            "DTSTAMP:",
        ] {
            assert!(copy.contains(kept), "{kept}: {copy}");
        }
        assert!(
            !copy.contains("RRULE") && !copy.contains("SUMMARY:Team\r\n"),
            "{copy}"
        );
        let cancelled = cancel_occurrence(local, "20261116T080000Z").unwrap();
        assert!(
            cancelled.contains("EXDATE;TZID=Europe/Vienna:20261116T090000\r\n"),
            "{cancelled}"
        );
        let all_day_series = "BEGIN:VEVENT\r\nUID:a\r\nDTSTART;VALUE=DATE:20261102\r\nRRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\n";
        assert!(
            cancel_occurrence(all_day_series, "20261109T000000Z")
                .unwrap()
                .contains("EXDATE;VALUE=DATE:20261109\r\n")
        );

        // 16.x all-day events carry no TimeZone.
        let all_day = "BEGIN:VEVENT\r\nUID:d\r\nDTSTART;VALUE=DATE:20261224\r\nEND:VEVENT\r\n";
        assert!(
            pim_data(all_day, true, 161)
                .child("Calendar:TimeZone")
                .is_none()
        );
        assert!(
            pim_data(all_day, true, 141)
                .child("Calendar:TimeZone")
                .is_some()
        );

        // A partial 16.x change keeps what the phone left out.
        let fresh = ics_from(
            &Element::new("AirSync:ApplicationData")
                .with(Element::text("Calendar:Subject", "Daily")),
            "weekly",
            None,
        );
        let only = sent_properties(
            &Element::new("AirSync:ApplicationData")
                .with(Element::text("Calendar:Subject", "Daily")),
        );
        let merged = merge_pim(SERIES, &fresh, true, Some(&only));
        assert!(merged.contains("SUMMARY:Daily"), "{merged}");
        for kept in [
            "DTSTART:20261102T090000Z",
            "LOCATION:Room 1",
            "RRULE:FREQ=WEEKLY",
            "SUMMARY:Moved",
        ] {
            assert!(merged.contains(kept), "{kept}: {merged}");
        }
        // iOS resends the Recurrence with every edit, without Exceptions:
        // only the rule is replaced, exclusions and edited copies stay.
        let excluded = cancel_occurrence(SERIES, "20261116T090000Z").unwrap();
        let resent = Element::new("AirSync:ApplicationData")
            .with(Element::text("Calendar:Subject", "Standup"))
            .with(
                Element::new("Calendar:Recurrence")
                    .with(Element::text("Calendar:Type", "1"))
                    .with(Element::text("Calendar:Interval", "2"))
                    .with(Element::text("Calendar:DayOfWeek", "2")),
            );
        let fresh = ics_from(&resent, "weekly", None);
        let merged = merge_pim(&excluded, &fresh, true, Some(&sent_properties(&resent)));
        assert!(merged.contains("INTERVAL=2"), "{merged}");
        assert!(!merged.contains("RRULE:FREQ=WEEKLY\r\n"), "{merged}");
        assert!(merged.contains("EXDATE:20261116T090000Z"), "{merged}");
        assert!(merged.contains("SUMMARY:Moved"), "{merged}");
    }

    #[test]
    fn calendar_times_use_their_time_zones() {
        let b64 = |blob: &[u8]| base64::engine::general_purpose::STANDARD.encode(blob);
        let local = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:team\r\nSUMMARY:Team\r\n\
DTSTART;TZID=Europe/Vienna:20261102T090000\r\nDTEND;TZID=Europe/Vienna:20261102T100000\r\n\
RRULE:FREQ=WEEKLY\r\nEXDATE;TZID=Europe/Vienna:20261116T090000\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:team\r\nRECURRENCE-ID;TZID=Europe/Vienna:20261109T090000\r\n\
DTSTART;TZID=Europe/Vienna:20261109T110000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let data = pim_data(local, true, 161);
        assert_eq!(
            data.child_text("Calendar:StartTime"),
            Some("20261102T080000Z")
        );
        assert_eq!(
            data.child_text("Calendar:EndTime"),
            Some("20261102T090000Z")
        );
        let blob = base64::engine::general_purpose::STANDARD
            .decode(data.child_text("Calendar:TimeZone").unwrap())
            .unwrap();
        assert_eq!(i32::from_le_bytes(blob[..4].try_into().unwrap()), -60);
        let exceptions: Vec<&Element> = data
            .child("Calendar:Exceptions")
            .unwrap()
            .children_named("Calendar:Exception")
            .collect();
        let ids: Vec<_> = exceptions
            .iter()
            .map(|e| e.child_text("AirSyncBase:InstanceId").unwrap())
            .collect();
        assert_eq!(ids, ["20261116T080000Z", "20261109T080000Z"]);
        assert_eq!(
            exceptions[1].child_text("Calendar:StartTime"),
            Some("20261109T100000Z")
        );
        // Summer time, and a zone only the file's VTIMEZONE defines.
        let summer =
            "BEGIN:VEVENT\r\nUID:s\r\nDTSTART;TZID=Europe/Vienna:20260702T090000\r\nEND:VEVENT\r\n";
        assert_eq!(
            pim_data(summer, true, 161).child_text("Calendar:StartTime"),
            Some("20260702T070000Z")
        );
        let at = crate::ical_tz::instant("20261102T080000Z", None).unwrap();
        let custom = format!(
            "BEGIN:VCALENDAR\r\n{}BEGIN:VEVENT\r\nUID:c\r\nDTSTART;TZID=\"My Zone\":20261102T090000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            crate::ical_tz::vtimezone("Europe/Vienna", at)
                .unwrap()
                .replace("TZID:Europe/Vienna", "TZID:My Zone")
        );
        assert_eq!(
            pim_data(&custom, true, 161).child_text("Calendar:StartTime"),
            Some("20261102T080000Z")
        );
        // UTC events keep the all-zero TimeZone.
        let utc = pim_data(SERIES, true, 161);
        assert_eq!(
            utc.child_text("Calendar:TimeZone"),
            Some(b64(&[0; 172]).as_str())
        );

        // A new appointment in the phone's zone is stored in that zone.
        let vienna = crate::ical_tz::zone("Europe/Vienna").unwrap();
        let appointment = Element::new("AirSync:ApplicationData")
            .with(Element::text(
                "Calendar:TimeZone",
                b64(&crate::ical_tz::eas_timezone(&vienna, at)),
            ))
            .with(Element::text("Calendar:StartTime", "20261102T080000Z"))
            .with(Element::text("Calendar:EndTime", "20261102T090000Z"))
            .with(Element::text("Calendar:Subject", "Team"));
        let zone = phone_zone(&appointment);
        assert_eq!(zone.as_ref().map(|z| z.0.as_str()), Some("Europe/Vienna"));
        let ics = ics_from(&appointment, "n1", zone.as_ref());
        assert!(
            ics.contains("DTSTART;TZID=Europe/Vienna:20261102T090000\r\n"),
            "{ics}"
        );
        assert!(
            ics.contains("BEGIN:VTIMEZONE\r\nTZID:Europe/Vienna"),
            "{ics}"
        );
        assert_eq!(
            pim_data(&ics, true, 161).child_text("Calendar:StartTime"),
            Some("20261102T080000Z")
        );
        // An edit of a TZID event stays in its zone.
        let zone = stored_zone(local);
        let moved = Element::new("AirSync:ApplicationData")
            .with(Element::text("Calendar:StartTime", "20261102T090000Z"));
        let fresh = ics_from(&moved, "team", zone.as_ref());
        let merged = merge_pim(local, &fresh, true, Some(&sent_properties(&moved)));
        assert!(
            merged.contains("DTSTART;TZID=Europe/Vienna:20261102T100000\r\n"),
            "{merged}"
        );
    }

    #[test]
    fn moving_a_series_start_realigns_its_exceptions() {
        // Weekly on Mondays 09:00Z, 11-09 edited, 11-16 cancelled.
        let stored = cancel_occurrence(SERIES, "20261116T090000Z").unwrap();
        let change = |start: &str, end: &str| {
            let data = Element::new("AirSync:ApplicationData")
                .with(Element::text("Calendar:StartTime", start))
                .with(Element::text("Calendar:EndTime", end));
            let fresh = ics_from(&data, "weekly", None);
            let merged = merge_pim(&stored, &fresh, true, Some(&sent_properties(&data)));
            realign_exceptions(&stored, &merged)
        };
        // An hour later: the exceptions move with the occurrences.
        let later = change("20261102T100000Z", "20261102T103000Z");
        assert!(later.contains("EXDATE:20261116T100000Z\r\n"), "{later}");
        assert!(
            later.contains("RECURRENCE-ID:20261109T100000Z\r\n"),
            "{later}"
        );
        assert!(later.contains("SUMMARY:Moved"), "{later}");
        // On Tuesdays: no Monday exception is an occurrence any more.
        let tuesday = change("20261103T090000Z", "20261103T093000Z");
        assert!(!tuesday.contains("EXDATE"), "{tuesday}");
        assert!(!tuesday.contains("Moved"), "{tuesday}");
        assert!(tuesday.contains("RRULE:FREQ=WEEKLY"), "{tuesday}");
        // Starting a week later: 11-09 is before the start, 11-16 stays.
        let next = change("20261116T090000Z", "20261116T093000Z");
        assert!(!next.contains("Moved"), "{next}");
        assert!(next.contains("EXDATE:20261116T090000Z\r\n"), "{next}");
        // Same start: untouched.
        assert_eq!(realign_exceptions(&stored, &stored), stored);
        // An occurrence edited only in its title moves with the series.
        let retitled = Element::new("AirSync:ApplicationData")
            .with(Element::text("Calendar:Subject", "Retro"));
        let titled = edit_occurrence(SERIES, "20261116T090000Z", &retitled).unwrap();
        let data = Element::new("AirSync:ApplicationData")
            .with(Element::text("Calendar:StartTime", "20261102T100000Z"))
            .with(Element::text("Calendar:EndTime", "20261102T103000Z"));
        let fresh = ics_from(&data, "weekly", None);
        let merged = merge_pim(&titled, &fresh, true, Some(&sent_properties(&data)));
        let moved = realign_exceptions(&titled, &merged);
        let copy = &moved[moved.find("RECURRENCE-ID:20261116T100000Z").unwrap()..];
        let copy = &copy[..copy.find("END:VEVENT").unwrap()];
        assert!(copy.contains("DTSTART:20261116T100000Z\r\n"), "{copy}");
        assert!(copy.contains("DTEND:20261116T103000Z\r\n"), "{copy}");
        assert!(copy.contains("SUMMARY:Retro"), "{copy}");
        // The edited one with its own time keeps it.
        assert!(
            moved.contains("RECURRENCE-ID:20261109T100000Z\r\n"),
            "{moved}"
        );
        assert!(
            moved.contains("DTSTART:20261109T100000Z\r\nDTEND:20261109T103000Z"),
            "{moved}"
        );
        // A TZID series moved an hour keeps its zone.
        let local = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:team\r\n\
DTSTART;TZID=Europe/Vienna:20261102T090000\r\nRRULE:FREQ=WEEKLY\r\n\
EXDATE;TZID=Europe/Vienna:20261116T090000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let moved = local.replace("20261102T090000", "20261102T100000");
        let realigned = realign_exceptions(local, &moved);
        assert!(
            realigned.contains("EXDATE;TZID=Europe/Vienna:20261116T100000\r\n"),
            "{realigned}"
        );
    }

    #[test]
    fn tzid_events_synced_before_zones_are_sent_again() {
        let root = tempfile::tempdir().unwrap();
        let session = session_with(root.path(), 161, None);
        let calendar = root.path().join("dav/ann@example.test/calendars/default");
        std::fs::create_dir_all(&calendar).unwrap();
        let event = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:team\r\nSUMMARY:Team\r\n\
DTSTART;TZID=Europe/Vienna:20261102T090000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        std::fs::write(calendar.join("team.ics"), event).unwrap();
        let request = |key: &str, commands: Option<Element>| {
            let mut c = Element::new("AirSync:Collection")
                .with(Element::text("AirSync:SyncKey", key))
                .with(Element::text("AirSync:CollectionId", CALENDAR_ID));
            c.children.extend(commands);
            c
        };
        session.sync_pim(&request("0", None), None);
        session.sync_pim(&request("1", None), None);
        // The phone got the event before times were zoned (the old hash).
        let path = session.collection_path(CALENDAR_ID);
        let mut state: PimCollection = read_json(&path).unwrap();
        let held = state.current.items.values_mut().next().unwrap();
        assert_eq!(*held, item_hash(event));
        assert_ne!(*held, content_hash(event));
        *held = content_hash(event);
        write_json(&path, &state).unwrap();
        // Its edit of the old rendering is refused, the event sent again.
        let change = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", "@calendar:team"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Calendar:StartTime", "20261102T090000Z")),
                ),
        );
        let reply = session.sync_pim(&request("2", Some(change)), None);
        let refused = reply
            .child("AirSync:Responses")
            .and_then(|r| r.child("AirSync:Change"))
            .unwrap_or_else(|| panic!("{reply:?}"));
        assert_eq!(refused.child_text("AirSync:Status"), Some("7"));
        assert_eq!(
            std::fs::read_to_string(calendar.join("team.ics")).unwrap(),
            event
        );
        let resent = reply
            .child("AirSync:Commands")
            .and_then(|c| c.child("AirSync:Change"))
            .and_then(|c| c.child("AirSync:ApplicationData"))
            .unwrap_or_else(|| panic!("{reply:?}"));
        assert_eq!(
            resent.child_text("Calendar:StartTime"),
            Some("20261102T080000Z")
        );
        // Events without TZID keep their hash.
        assert_eq!(item_hash(SERIES), content_hash(SERIES));
    }

    #[tokio::test]
    async fn version_16_calendar_sync_edits_single_occurrences() {
        let root = tempfile::tempdir().unwrap();
        let session = session_with(root.path(), 161, None);
        let calendar = root.path().join("dav/ann@example.test/calendars/default");
        std::fs::create_dir_all(&calendar).unwrap();
        std::fs::write(calendar.join("weekly.ics"), SERIES).unwrap();
        let request = |key: &str, commands: Option<Element>| {
            let mut c = Element::new("AirSync:Collection")
                .with(Element::text("AirSync:SyncKey", key))
                .with(Element::text("AirSync:CollectionId", CALENDAR_ID));
            if let Some(commands) = commands {
                c.push(commands);
            }
            c
        };
        session.sync_pim(&request("0", None), None);
        let first = session.sync_pim(&request("1", None), None);
        let id = first
            .child("AirSync:Commands")
            .and_then(|c| c.child("AirSync:Add"))
            .and_then(|a| a.child_text("AirSync:ServerId"))
            .unwrap()
            .to_owned();
        let delete = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Delete")
                .with(Element::text("AirSync:ServerId", id.as_str()))
                .with(Element::text("AirSyncBase:InstanceId", "20261123T090000Z")),
        );
        let reply = session.sync_pim(&request("2", Some(delete)), None);
        let stored = std::fs::read_to_string(calendar.join("weekly.ics")).unwrap();
        assert!(
            stored.contains("EXDATE:20261123T090000Z"),
            "series kept: {stored}"
        );
        assert!(reply.child("AirSync:Commands").is_none(), "nothing to echo");
        // A new event gets its UID back.
        let add = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "e1"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Calendar:Subject", "Lunch"))
                        .with(Element::text("Calendar:ClientUid", "phone-1"))
                        .with(Element::text("Calendar:StartTime", "20261201T120000Z"))
                        .with(Element::text("Calendar:EndTime", "20261201T130000Z"))
                        .with(
                            Element::new("AirSyncBase:Location")
                                .with(Element::text("AirSyncBase:DisplayName", "Cafe")),
                        ),
                ),
        );
        let key = reply.child_text("AirSync:SyncKey").unwrap().to_owned();
        let reply = session.sync_pim(&request(&key, Some(add)), None);
        let added = reply
            .child("AirSync:Responses")
            .and_then(|r| r.child("AirSync:Add"))
            .unwrap();
        let uid = added
            .child("AirSync:ApplicationData")
            .and_then(|d| d.child_text("Calendar:UID"))
            .unwrap();
        let (_, stem) = added
            .child_text("AirSync:ServerId")
            .unwrap()
            .split_once(':')
            .unwrap();
        let text = std::fs::read_to_string(calendar.join(format!("{stem}.ics"))).unwrap();
        assert!(
            text.contains(&format!("UID:{uid}")) && text.contains("LOCATION:Cafe"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn timed_out_of_office_with_an_outside_reply() {
        let root = tempfile::tempdir().unwrap();
        let sieve = crate::sieve_store::SieveLibrary::shared(&root.path().join("sieve")).unwrap();
        let session = session_with(root.path(), 161, Some(sieve.clone()));
        let message = |audience: &'static str, enabled: &str, text: &str| {
            Element::new("Settings:OofMessage")
                .with(Element::new(audience))
                .with(Element::text("Settings:Enabled", enabled))
                .with(Element::text("Settings:ReplyMessage", text))
                .with(Element::text("Settings:BodyType", "Text"))
        };
        let set = |start: Option<&str>, end: Option<&str>| {
            let mut set =
                Element::new("Settings:Set").with(Element::text("Settings:OofState", "2"));
            if let Some(start) = start {
                set.push(Element::text("Settings:StartTime", start));
            }
            if let Some(end) = end {
                set.push(Element::text("Settings:EndTime", end));
            }
            set.push(message("Settings:AppliesToInternal", "1", "Back Monday"));
            set.push(message(
                "Settings:AppliesToExternalKnown",
                "1",
                "Out of office",
            ));
            set.push(message(
                "Settings:AppliesToExternalUnknown",
                "1",
                "Out of office",
            ));
            Element::new("Settings:Settings").with(Element::new("Settings:Oof").with(set))
        };
        assert_eq!(
            oof_status(&session, &set(Some("2026-12-01T00:00:00.000Z"), None))
                .await
                .0,
            "2"
        );
        assert_eq!(
            oof_status(
                &session,
                &set(
                    Some("2026-12-02T00:00:00.000Z"),
                    Some("2026-12-01T00:00:00.000Z")
                )
            )
            .await
            .0,
            "2"
        );
        assert_eq!(
            oof_status(
                &session,
                &set(
                    Some("2026-12-01T08:00:00.000Z"),
                    Some("2026-12-24T17:00:00.000Z")
                )
            )
            .await
            .0,
            "1"
        );
        let script = sieve.read("ann@example.test").unwrap().unwrap();
        assert!(
            script.contains("require [\"fileinto\", \"vacation\", \"date\", \"relational\"];"),
            "{script}"
        );
        assert!(
            script.contains("currentdate :zone \"+0000\" :value \"ge\" \"iso8601\" \"2026-12-01T08:00:00+00:00\""),
            "{script}"
        );
        assert!(
            script.contains("if address :domain :is \"from\" \"example.test\""),
            "{script}"
        );
        assert!(
            script.contains("\"Back Monday\"") && script.contains("\"Out of office\""),
            "{script}"
        );
        // Delivery can run it (an unsupported test would defer all mail).
        let parsed = crate::sieve::Validator::new(crate::sieve::Limits::default())
            .unwrap()
            .validate(script.as_bytes())
            .unwrap();
        crate::sieve_exec::check_supported(&parsed).unwrap();
        // Shift the window to now so the script can be run.
        let mut settings = crate::webmail::stored_settings(Some(&script)).unwrap();
        let now = crate::util::unix_now();
        (settings.vacation.start, settings.vacation.end) = (Some(now - 60), Some(now + 3600));
        let running = crate::webmail::settings_script(&settings).unwrap();
        let running = crate::sieve::Validator::new(crate::sieve::Limits::default())
            .unwrap()
            .validate(running.as_bytes())
            .unwrap();
        let reply_to = |from: &str| {
            let raw = format!("From: {from}\r\nTo: ann@example.test\r\nSubject: hi\r\n\r\nx\r\n");
            let view =
                crate::sieve_exec::MessageView::new(raw.as_bytes(), Some(from), "ann@example.test")
                    .unwrap();
            crate::sieve_exec::execute(&running, &view)
                .unwrap()
                .actions
                .into_iter()
                .find_map(|action| match action {
                    crate::sieve_exec::Action::Vacation { reason, .. } => Some(reason),
                    _ => None,
                })
        };
        assert_eq!(reply_to("bob@example.test").as_deref(), Some("Back Monday"));
        assert_eq!(
            reply_to("eve@example.org").as_deref(),
            Some("Out of office")
        );
        let get =
            Element::new("Settings:Settings").with(Element::new("Settings:Oof").with(
                Element::new("Settings:Get").with(Element::text("Settings:BodyType", "Text")),
            ));
        let (_, oof) = oof_status(&session, &get).await;
        let got = oof.child("Settings:Get").unwrap();
        assert_eq!(got.child_text("Settings:OofState"), Some("2"));
        assert_eq!(
            got.child_text("Settings:StartTime"),
            Some("2026-12-01T08:00:00.000Z")
        );
        assert_eq!(
            got.child_text("Settings:EndTime"),
            Some("2026-12-24T17:00:00.000Z")
        );
        let texts: Vec<_> = got
            .children_named("Settings:OofMessage")
            .map(|m| {
                m.child_text("Settings:ReplyMessage")
                    .unwrap_or("")
                    .to_owned()
            })
            .collect();
        assert_eq!(texts, ["Back Monday", "Out of office", "Out of office"]);
        // OofState 1 makes it permanent again; times without state 2 are ignored.
        let permanent = Element::new("Settings:Settings").with(
            Element::new("Settings:Oof").with(
                Element::new("Settings:Set")
                    .with(Element::text("Settings:OofState", "1"))
                    .with(Element::text(
                        "Settings:StartTime",
                        "2026-12-01T08:00:00.000Z",
                    ))
                    .with(Element::text(
                        "Settings:EndTime",
                        "2026-12-24T17:00:00.000Z",
                    ))
                    .with(message("Settings:AppliesToInternal", "1", "Away"))
                    .with(message("Settings:AppliesToExternalKnown", "1", "Away")),
            ),
        );
        assert_eq!(oof_status(&session, &permanent).await.0, "1");
        let settings =
            crate::webmail::stored_settings(sieve.read("ann@example.test").unwrap().as_deref())
                .unwrap();
        assert_eq!(
            (settings.vacation.start, settings.vacation.external),
            (None, None)
        );
        assert_eq!(parse_eas_time("1970-01-02T00:00:01Z"), Some(86_401));
        // An external audience turned off: no outside reply at all (known and
        // unknown senders cannot be told apart).
        let split = |known: &str, unknown: &str| {
            let set = Element::new("Settings:Set")
                .with(message("Settings:AppliesToInternal", "1", "Inside"))
                .with(message("Settings:AppliesToExternalKnown", known, "Outside"))
                .with(message(
                    "Settings:AppliesToExternalUnknown",
                    unknown,
                    "Outside",
                ));
            oof_messages(&set, "example.test")
        };
        let (inside, outside) = split("1", "0");
        assert_eq!(inside.as_deref(), Some("Inside"));
        assert_eq!(outside.unwrap().message, "");
        assert_eq!(split("1", "1").1.unwrap().message, "Outside");
        // Outside senders only: the own domain gets nothing.
        let set = Element::new("Settings:Set")
            .with(message("Settings:AppliesToInternal", "0", ""))
            .with(message("Settings:AppliesToExternalKnown", "1", "Outside"))
            .with(message("Settings:AppliesToExternalUnknown", "1", "Outside"));
        let (inside, outside) = oof_messages(&set, "example.test");
        let mut settings = crate::webmail::stored_settings(None).unwrap();
        settings.vacation.enabled = true;
        settings.vacation.message = inside.unwrap();
        settings.vacation.external = outside;
        let script = crate::webmail::settings_script(&settings).unwrap();
        assert!(
            script.contains("if not address :domain :is \"from\" \"example.test\" { vacation"),
            "{script}"
        );
        assert_eq!(parse_eas_time("2026-13-01T00:00:00Z"), None);
    }

    #[tokio::test]
    async fn hard_deletes_remove_the_message() {
        let root = tempfile::tempdir().unwrap();
        let maildir = root.path().join("mail/example.test/ann/Maildir");
        let inbox = crate::maildir::Maildir::create(&maildir).unwrap();
        for subject in ["keep", "drop"] {
            inbox
                .deliver(
                    format!("Subject: {subject}\r\n\r\nx\r\n").as_bytes(),
                    crate::maildir::MaildirLimits::default(),
                )
                .unwrap();
        }
        let session = test_session(root.path(), None);
        session.sync(Some(&sync_request("0", None)));
        let first = decoded(session.sync(Some(&sync_request("1", None)))).await;
        let drop = collection(&first)
            .child("AirSync:Commands")
            .unwrap()
            .children_named("AirSync:Add")
            .find(|a| {
                a.child("AirSync:ApplicationData")
                    .and_then(|d| d.child_text("Email:Subject"))
                    == Some("drop")
            })
            .and_then(|a| a.child_text("AirSync:ServerId"))
            .unwrap()
            .to_owned();
        let key = collection(&first)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        // DeletesAsMoves 0: no Trash copy, the message is gone.
        let mut request = sync_request(
            &key,
            Some(
                Element::new("AirSync:Commands").with(
                    Element::new("AirSync:Delete")
                        .with(Element::text("AirSync:ServerId", drop.as_str())),
                ),
            ),
        );
        request.children[0].children[0].push(Element::text("AirSync:DeletesAsMoves", "0"));
        decoded(session.sync(Some(&request))).await;
        let left = folder_files(&maildir);
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].contains("Subject: keep"));
        assert!(
            !maildir.join(".Trash").exists() || folder_files(&maildir.join(".Trash")).is_empty()
        );
    }

    #[tokio::test]
    async fn a_failed_move_to_trash_keeps_the_message() {
        let root = tempfile::tempdir().unwrap();
        let maildir = root.path().join("mail/example.test/ann/Maildir");
        let inbox = crate::maildir::Maildir::create(&maildir).unwrap();
        inbox
            .deliver(
                b"Subject: precious\r\n\r\nx\r\n",
                crate::maildir::MaildirLimits::default(),
            )
            .unwrap();
        // Trash cannot be a folder here: the move fails.
        std::fs::write(maildir.join(".Trash"), b"not a folder").unwrap();
        let session = test_session(root.path(), None);
        session.sync(Some(&sync_request("0", None)));
        let first = decoded(session.sync(Some(&sync_request("1", None)))).await;
        let id = collection(&first)
            .child("AirSync:Commands")
            .and_then(|c| c.child("AirSync:Add"))
            .and_then(|a| a.child_text("AirSync:ServerId"))
            .unwrap()
            .to_owned();
        let key = collection(&first)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let doc = decoded(session.sync(Some(&sync_request(
            &key,
            Some(Element::new("AirSync:Commands").with(
                Element::new("AirSync:Delete").with(Element::text("AirSync:ServerId", id.as_str())),
            )),
        ))))
        .await;
        let refused = collection(&doc)
            .child("AirSync:Responses")
            .and_then(|r| r.child("AirSync:Delete"))
            .unwrap();
        assert_eq!(refused.child_text("AirSync:Status"), Some("5"));
        assert_eq!(folder_files(&maildir).len(), 1, "the mail is kept");
        // And it goes back to the phone.
        let back = collection(&doc)
            .child("AirSync:Commands")
            .and_then(|c| c.child("AirSync:Add"))
            .and_then(|a| a.child_text("AirSync:ServerId"));
        assert_eq!(back, Some(id.as_str()));
    }

    #[tokio::test]
    async fn concurrent_retries_send_a_draft_once() {
        let root = tempfile::tempdir().unwrap();
        let maildir = root.path().join("mail/example.test/ann/Maildir");
        crate::maildir::Maildir::create(&maildir).unwrap();
        crate::maildir::Maildir::create(maildir.join(".Drafts")).unwrap();
        let session = session_with(root.path(), 161, None);
        let twin = Session {
            state: session.state.clone(),
            address: session.address.clone(),
            device_dir: session.device_dir.clone(),
            version: 161,
            grant: None,
        };
        // Deterministic: a Sync waits while its collection's file lock is held.
        let held = session
            .state
            .collection_lock(&session.collection_path("Drafts"))
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let response = std::thread::scope(|scope| {
            scope.spawn(|| {
                let start = drafts_request("0", Element::new("AirSync:Commands"));
                tx.send(twin.sync(Some(&start))).unwrap();
            });
            assert!(
                rx.recv_timeout(Duration::from_millis(300)).is_err(),
                "waits for the lock"
            );
            drop(held);
            rx.recv().unwrap()
        });
        let first = decoded(response).await;
        let mut key = collection(&first)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        for round in 0..10 {
            let send = drafts_request(
                &key,
                Element::new("AirSync:Commands").with(
                    Element::new("AirSync:Add")
                        .with(Element::text("AirSync:ClientId", format!("c{round}")))
                        .with(
                            Element::new("AirSync:ApplicationData")
                                .with(Element::text("Email:To", "bob@example.org"))
                                .with(Element::text("Email:Subject", "Once"))
                                .with(
                                    Element::new("AirSyncBase:Body")
                                        .with(Element::text("AirSyncBase:Type", "1"))
                                        .with(Element::text("AirSyncBase:Data", "x")),
                                ),
                        )
                        .with(Element::new("Email2:Send")),
                ),
            );
            // The phone retries with the same SyncKey while the first try runs.
            let barrier = std::sync::Barrier::new(2);
            let (one, _two) = std::thread::scope(|scope| {
                let a = scope.spawn(|| {
                    barrier.wait();
                    session.sync(Some(&send))
                });
                let b = scope.spawn(|| {
                    barrier.wait();
                    twin.sync(Some(&send))
                });
                (a.join().unwrap(), b.join().unwrap())
            });
            let sent = session.state.outbox.as_ref().unwrap().lock().unwrap().len();
            assert_eq!(sent, round + 1, "round {round}: sent once");
            key = collection(&decoded(one).await)
                .child_text("AirSync:SyncKey")
                .unwrap()
                .to_owned();
        }
    }

    #[tokio::test]
    async fn a_sync_naming_one_folder_many_times_gets_a_bounded_reply() {
        let root = tempfile::tempdir().unwrap();
        let maildir =
            crate::maildir::Maildir::create(root.path().join("mail/example.test/ann/Maildir"))
                .unwrap();
        for _ in 0..5 {
            maildir
                .deliver(
                    b"Subject: again\r\n\r\nx\r\n",
                    crate::maildir::MaildirLimits::default(),
                )
                .unwrap();
        }
        let session = test_session(root.path(), None);
        session.sync(Some(&sync_request("0", None)));
        let request = |count: usize| {
            let mut collections = Element::new("AirSync:Collections");
            for _ in 0..count {
                collections.push(
                    Element::new("AirSync:Collection")
                        .with(Element::text("AirSync:SyncKey", "1"))
                        .with(Element::text("AirSync:CollectionId", "INBOX")),
                );
            }
            Element::new("AirSync:Sync").with(collections)
        };
        // Each repeat matches the previous key and would replay all five.
        let doc = decoded(session.sync(Some(&request(MAX_SYNC_COLLECTIONS)))).await;
        let replies: Vec<&Element> = doc
            .child("AirSync:Collections")
            .unwrap()
            .children_named("AirSync:Collection")
            .collect();
        let adds: usize = replies
            .iter()
            .filter_map(|c| c.child("AirSync:Commands"))
            .map(|c| c.children_named("AirSync:Add").count())
            .sum();
        assert_eq!(adds, MAX_WINDOW);
        assert!(
            replies
                .last()
                .unwrap()
                .child("AirSync:MoreAvailable")
                .is_some()
        );

        let doc = decoded(session.sync(Some(&request(MAX_SYNC_COLLECTIONS + 1)))).await;
        assert_eq!(doc.child_text("AirSync:Status"), Some("15"));
        assert!(doc.child("AirSync:Collections").is_none());
    }

    #[tokio::test]
    async fn flags_set_elsewhere_reach_the_phone() {
        let root = tempfile::tempdir().unwrap();
        let maildir = root.path().join("mail/example.test/ann/Maildir");
        crate::maildir::Maildir::create(&maildir)
            .unwrap()
            .deliver(
                b"Subject: flag me\r\n\r\nx\r\n",
                crate::maildir::MaildirLimits::default(),
            )
            .unwrap();
        let session = test_session(root.path(), None);
        session.sync(Some(&sync_request("0", None)));
        let first = decoded(session.sync(Some(&sync_request("1", None)))).await;
        let id = collection(&first)
            .child("AirSync:Commands")
            .and_then(|c| c.child("AirSync:Add"))
            .and_then(|a| a.child_text("AirSync:ServerId"))
            .unwrap()
            .to_owned();
        let mut key = collection(&first)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let uid = uid_of(&id, "INBOX").unwrap();
        let folders = ["INBOX".to_owned()];
        assert!(
            session
                .changed_folders(&folders, &mut HashMap::new())
                .is_empty()
        );
        for (mode, status) in [(StoreMode::Add, Some("2")), (StoreMode::Remove, None)] {
            // As IMAP or webmail would.
            session
                .mailbox()
                .unwrap()
                .store_flags(
                    "INBOX",
                    uid,
                    &FlagUpdate {
                        mode,
                        flags: vec!["\\Flagged".into()],
                    },
                )
                .unwrap();
            assert_eq!(
                session.changed_folders(&folders, &mut HashMap::new()),
                folders,
                "Ping sees the flag change"
            );
            let doc = decoded(session.sync(Some(&sync_request(&key, None)))).await;
            let change = collection(&doc)
                .child("AirSync:Commands")
                .and_then(|c| c.child("AirSync:Change"))
                .unwrap_or_else(|| panic!("{doc:?}"));
            assert_eq!(change.child_text("AirSync:ServerId"), Some(id.as_str()));
            let data = change.child("AirSync:ApplicationData").unwrap();
            // Cleared: an empty Flag element.
            assert_eq!(
                data.child("Email:Flag")
                    .unwrap_or_else(|| panic!("{doc:?}"))
                    .child_text("Email:FlagStatus"),
                status
            );
            assert!(data.child("Email:Read").is_none(), "read did not change");
            key = collection(&doc)
                .child_text("AirSync:SyncKey")
                .unwrap()
                .to_owned();
            assert!(
                session
                    .changed_folders(&folders, &mut HashMap::new())
                    .is_empty()
            );
        }
        // State files written before flags were tracked still load.
        let old: CollectionState = serde_json::from_str(
            r#"{"current":{"key":3,"items":{"1":true}},"previous":null,"uid_validity":7,
                "filter_days":null,"body_type":1,"truncation":null}"#,
        )
        .unwrap();
        assert!(old.current.flagged.is_empty());
        assert_eq!(old.current.items.get(&1), Some(&true));
    }

    #[test]
    fn folder_roles_are_shared() {
        for (name, kind) in [
            ("INBOX", 2),
            ("Drafts", 3),
            ("Trash", 4),
            ("Deleted Items", 4),
            ("Deleted Messages", 4),
            ("Sent", 5),
            ("Sent Items", 5),
            ("Sent Messages", 5),
            ("Junk", 12),
            ("Archive", 12),
            ("Projects", 12),
        ] {
            assert_eq!(folder_type(name, &[name.to_owned()]), kind, "{name}");
        }
        // One default folder per role: the canonical name wins.
        let both: Vec<String> = ["Sent", "Sent Messages", "Trash", "Deleted Items"]
            .map(String::from)
            .into();
        assert_eq!(folder_type("Sent", &both), 5);
        assert_eq!(folder_type("Sent Messages", &both), 12);
        assert_eq!(folder_type("Trash", &both), 4);
        assert_eq!(folder_type("Deleted Items", &both), 12);
    }

    #[tokio::test]
    async fn deletes_move_to_the_folder_with_the_trash_role() {
        let root = tempfile::tempdir().unwrap();
        let maildir = root.path().join("mail/example.test/ann/Maildir");
        crate::maildir::Maildir::create(&maildir)
            .unwrap()
            .deliver(
                b"Subject: bin me\r\n\r\nx\r\n",
                crate::maildir::MaildirLimits::default(),
            )
            .unwrap();
        // An Outlook-style account: "Deleted Items", no "Trash".
        crate::maildir::Maildir::create(maildir.join(".Deleted Items")).unwrap();
        let session = test_session(root.path(), None);
        session.sync(Some(&sync_request("0", None)));
        let first = decoded(session.sync(Some(&sync_request("1", None)))).await;
        let id = collection(&first)
            .child("AirSync:Commands")
            .and_then(|c| c.child("AirSync:Add"))
            .and_then(|a| a.child_text("AirSync:ServerId"))
            .unwrap()
            .to_owned();
        let key = collection(&first)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let doc = decoded(session.sync(Some(&sync_request(
            &key,
            Some(Element::new("AirSync:Commands").with(
                Element::new("AirSync:Delete").with(Element::text("AirSync:ServerId", id.as_str())),
            )),
        ))))
        .await;
        assert!(
            collection(&doc).child("AirSync:Responses").is_none(),
            "{doc:?}"
        );
        assert!(folder_files(&maildir).is_empty());
        let binned = folder_files(&maildir.join(".Deleted Items"));
        assert_eq!(binned.len(), 1);
        assert!(binned[0].contains("Subject: bin me"));
        assert!(!maildir.join(".Trash").exists());
    }

    #[tokio::test]
    async fn flagging_and_editing_a_draft_keeps_the_flag_in_one_change() {
        let root = tempfile::tempdir().unwrap();
        let maildir = root.path().join("mail/example.test/ann/Maildir");
        crate::maildir::Maildir::create(&maildir).unwrap();
        crate::maildir::Maildir::create(maildir.join(".Drafts")).unwrap();
        let session = test_session(root.path(), None);
        session.sync(Some(&drafts_request("0", Element::new("AirSync:Commands"))));
        let add = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "c1"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Email:Subject", "A")),
                ),
        );
        let doc = decoded(session.sync(Some(&drafts_request("1", add)))).await;
        let id = collection(&doc)
            .child("AirSync:Responses")
            .and_then(|r| r.child("AirSync:Add"))
            .and_then(|a| a.child_text("AirSync:ServerId"))
            .unwrap_or_else(|| panic!("{doc:?}"))
            .to_owned();
        let key = collection(&doc)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let change = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", id.as_str()))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Email:Subject", "B"))
                        .with(
                            Element::new("Email:Flag").with(Element::text("Email:FlagStatus", "2")),
                        ),
                ),
        );
        let doc = decoded(session.sync(Some(&drafts_request(&key, change)))).await;
        let commands = collection(&doc)
            .child("AirSync:Commands")
            .unwrap_or_else(|| panic!("{doc:?}"));
        assert_eq!(
            commands.children.len(),
            1,
            "one Change per ServerId: {doc:?}"
        );
        let rebuilt = &commands.children[0];
        assert_eq!(rebuilt.child_text("AirSync:ServerId"), Some(id.as_str()));
        assert_eq!(
            rebuilt
                .child("AirSync:ApplicationData")
                .and_then(|d| d.child("Email:Flag"))
                .and_then(|f| f.child_text("Email:FlagStatus")),
            Some("2")
        );
        let stored = session
            .mailbox()
            .unwrap()
            .snapshot("Drafts")
            .unwrap()
            .unwrap();
        assert_eq!(stored.messages.len(), 1);
        assert!(
            stored.messages[0].flags.iter().any(|f| f == "\\Flagged"),
            "the edited copy keeps \\Flagged"
        );
        let key = collection(&doc)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        let next = decoded(session.sync(Some(&drafts_request(
            &key,
            Element::new("AirSync:Commands"),
        ))))
        .await;
        assert!(
            collection(&next).child("AirSync:Commands").is_none(),
            "nothing left to sync: {next:?}"
        );
    }

    #[tokio::test]
    async fn deletes_in_a_second_trash_folder_move_to_trash() {
        let root = tempfile::tempdir().unwrap();
        let maildir = root.path().join("mail/example.test/ann/Maildir");
        crate::maildir::Maildir::create(&maildir).unwrap();
        crate::maildir::Maildir::create(maildir.join(".Trash")).unwrap();
        crate::maildir::Maildir::create(maildir.join(".Deleted Items"))
            .unwrap()
            .deliver(
                b"Subject: old bin\r\n\r\nx\r\n",
                crate::maildir::MaildirLimits::default(),
            )
            .unwrap();
        let session = test_session(root.path(), None);
        let request = |key: &str, commands: Option<Element>| {
            let mut request = sync_request(key, commands);
            request.children[0].children[0].children[1] =
                Element::text("AirSync:CollectionId", "Deleted Items");
            request
        };
        session.sync(Some(&request("0", None)));
        let first = decoded(session.sync(Some(&request("1", None)))).await;
        let id = collection(&first)
            .child("AirSync:Commands")
            .and_then(|c| c.child("AirSync:Add"))
            .and_then(|a| a.child_text("AirSync:ServerId"))
            .unwrap_or_else(|| panic!("{first:?}"))
            .to_owned();
        let key = collection(&first)
            .child_text("AirSync:SyncKey")
            .unwrap()
            .to_owned();
        decoded(session.sync(Some(&request(
            &key,
            Some(Element::new("AirSync:Commands").with(
                Element::new("AirSync:Delete").with(Element::text("AirSync:ServerId", id.as_str())),
            )),
        ))))
        .await;
        // Trash is the folder phones delete into; this one is not erased.
        assert!(folder_files(&maildir.join(".Deleted Items")).is_empty());
        let binned = folder_files(&maildir.join(".Trash"));
        assert_eq!(binned.len(), 1);
        assert!(binned[0].contains("Subject: old bin"));
    }

    #[tokio::test]
    async fn phase6_activesync_regressions() {
        // #71: reject iCalendar/header metacharacters and whitespace.
        assert!(valid_address("alice@example.test"));
        for bad in [
            "a@b.test;ROLE=CHAIR",
            "a@b.test:mailto:c",
            "a@b.test,c@d.test",
            "a@b.test<x>",
            "a b@example.test",
            "\"a\"@example.test",
        ] {
            assert!(!valid_address(bad), "{bad}");
        }
        // #73: FAX skipped, grouped item1.TEL mapped cleanly.
        let vcard = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ada\r\n\
TEL;TYPE=FAX:+1000\r\nitem1.TEL;TYPE=WORK:+2000\r\nEND:VCARD\r\n";
        let xml = pim_data(vcard, false, 160);
        assert!(xml.child_text("Contacts:HomePhoneNumber").is_none());
        assert_eq!(
            xml.child_text("Contacts:BusinessPhoneNumber"),
            Some("+2000")
        );
        // #68: DayOfMonth / MonthOfYear / WeekOfMonth round-trip + Type 3/6.
        let yearly = recurrence_from("FREQ=YEARLY;BYMONTH=5;BYMONTHDAY=12", None).unwrap();
        assert_eq!(yearly.child_text("Calendar:Type"), Some("5"));
        assert_eq!(yearly.child_text("Calendar:MonthOfYear"), Some("5"));
        assert_eq!(yearly.child_text("Calendar:DayOfMonth"), Some("12"));
        let rrule = rrule_from(&yearly).unwrap();
        assert!(rrule.contains("BYMONTH=5") && rrule.contains("BYMONTHDAY=12"));
        let nth = recurrence_from("FREQ=MONTHLY;BYDAY=2TU", None).unwrap();
        assert_eq!(nth.child_text("Calendar:Type"), Some("3"));
        assert_eq!(nth.child_text("Calendar:WeekOfMonth"), Some("2"));
        assert!(rrule_from(&nth).unwrap().contains("BYDAY=2TU"));
        let ynth = recurrence_from("FREQ=YEARLY;BYMONTH=11;BYDAY=4TH", None).unwrap();
        assert_eq!(ynth.child_text("Calendar:Type"), Some("6"));
        let last_wd = Element::new("Calendar:Recurrence")
            .with(Element::text("Calendar:Type", "3"))
            .with(Element::text("Calendar:WeekOfMonth", "5"))
            .with(Element::text("Calendar:DayOfWeek", "62"));
        assert_eq!(
            rrule_from(&last_wd).as_deref(),
            Some("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1")
        );
        // #69: Provision Status != "1" never persists policy_key.
        let root = tempfile::tempdir().unwrap();
        let first = decoded(provision(None, root.path(), root.path())).await;
        let key = first
            .child("Provision:Policies")
            .and_then(|p| p.child("Provision:Policy"))
            .and_then(|p| p.child_text("Provision:PolicyKey"))
            .unwrap()
            .to_owned();
        let rejected = Element::new("Provision:Provision").with(
            Element::new("Provision:Policies").with(
                Element::new("Provision:Policy")
                    .with(Element::text(
                        "Provision:PolicyType",
                        "MS-EAS-Provisioning-WBXML",
                    ))
                    .with(Element::text("Provision:PolicyKey", key.as_str()))
                    .with(Element::text("Provision:Status", "2")),
            ),
        );
        let rejected_res = decoded(provision(Some(&rejected), root.path(), root.path())).await;
        assert_eq!(
            rejected_res
                .child("Provision:Policies")
                .and_then(|p| p.child("Provision:Policy"))
                .and_then(|p| p.child_text("Provision:Status")),
            Some("2")
        );
        assert!(!root.path().join("policy_key").exists());
        // #72: DURATION and all-day without DTEND compute real EndTime.
        let dur_ics = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n\
DTSTART:20261102T100000Z\r\nDURATION:PT90M\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert_eq!(
            event_end_time(dur_ics, &props(dur_ics, "VEVENT")).as_deref(),
            Some("20261102T113000Z")
        );
        let all_day = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n\
DTSTART;VALUE=DATE:20261102\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert_eq!(
            event_end_time(all_day, &props(all_day, "VEVENT")).as_deref(),
            Some("20261103T000000Z")
        );
    }
}
