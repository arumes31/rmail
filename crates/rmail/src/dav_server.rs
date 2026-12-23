//! CalDAV / CardDAV server (RFC 4791, RFC 6352) for calendars and contacts,
//! signed in with the mailbox address and password (HTTP Basic).
//!
//! ```text
//! /.well-known/caldav, /.well-known/carddav    -> /dav/
//! /dav/principals/<address>/                   current-user-principal
//! /dav/calendars/<address>/<collection>/<item>.ics
//! /dav/addressbooks/<address>/<collection>/<item>.vcf
//! ```
//!
//! Items are files under `<root>/<address>/{calendars,addressbooks}/<collection>/`;
//! the ETag is a hash of the content, the collection tag a hash of its
//! listing; imported items keep their legacy ETag (and the collection its
//! legacy sync token) until they change, see [`LegacyState`]. Old client
//! URLs under `/dav.php/` redirect to `/dav/` (a sharee's old share URL to the
//! owner's collection, see [`LegacyShares`]). A shared calendar (see `shares.json` in a collection) appears in
//! the grantee's calendar home with read or read-write access.
//! REPORT bodies go through the bounded parser in [`crate::dav`]
//! (multiget hrefs, calendar/address-book query filters, sync-collection).
//! shortcut: PROPFIND always answers the standard property set instead of
//! honouring `<prop>` filters (clients ignore extra properties); parse the
//! `<prop>` list with `crate::dav::parse_xml` if a client needs selection.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::dav::xml_escape;
use crate::smtp_auth::SmtpAuthenticator;

pub const MAX_ITEM_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ITEMS: usize = 20_000;
const MAX_COLLECTIONS: usize = 100;
/// Total item bytes per collection. Every read of a collection (PROPFIND,
/// REPORT, ActiveSync Sync) holds all its items at once, so this bounds one
/// request's memory: a no-filter REPORT peaks near 3x this (bytes, escaped
/// copies, joined body), well under the 2 GiB process limit. Real calendars
/// stay far below (20,000 events at ~6 KiB each).
pub const MAX_COLLECTION_BYTES: u64 = 128 * 1024 * 1024;
/// Bytes all of one owner's collections may hold together: the per-collection
/// caps alone would allow 100 collections of each kind.
pub const MAX_USER_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Calendar,
    Contacts,
}

impl Kind {
    fn dir(self) -> &'static str {
        match self {
            Self::Calendar => "calendars",
            Self::Contacts => "addressbooks",
        }
    }

    fn extension(self) -> &'static str {
        match self {
            Self::Calendar => "ics",
            Self::Contacts => "vcf",
        }
    }

    fn content_type(self) -> &'static str {
        match self {
            Self::Calendar => "text/calendar; charset=utf-8",
            Self::Contacts => "text/vcard; charset=utf-8",
        }
    }

    fn from_segment(segment: &str) -> Option<Self> {
        match segment {
            "calendars" => Some(Self::Calendar),
            "addressbooks" => Some(Self::Contacts),
            _ => None,
        }
    }
}

/// Who may use a shared calendar.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct Share {
    pub address: String,
    #[serde(default)]
    pub write: bool,
}

pub struct DavState {
    root: PathBuf,
    auth: SmtpAuthenticator,
    throttle: Arc<crate::failure_throttle::FailureThrottle>,
    /// Sends iTIP mail for organisers and attendees ([`crate::itip`]).
    submit: std::sync::OnceLock<(crate::submit::SubmitServices, tokio::runtime::Handle)>,
    /// Lower-case User-Agent substrings of clients that mail invitations
    /// themselves (`ITIP_CLIENT_AGENTS`); the server does not schedule for them.
    client_agents: Vec<String>,
}

/// `ITIP_CLIENT_AGENTS`: comma-separated, case-insensitive User-Agent
/// substrings; unset or empty uses the default list, `none` lists none.
fn client_agents(value: Option<&str>) -> Vec<String> {
    let value = match value.map(str::trim) {
        Some(v) if v.eq_ignore_ascii_case("none") => return Vec::new(),
        Some(v) if !v.is_empty() => v,
        _ => "Thunderbird,Evolution,eM Client",
    };
    value
        .split(',')
        .map(|agent| agent.trim().to_ascii_lowercase())
        .filter(|agent| !agent.is_empty())
        .collect()
}

impl DavState {
    pub fn new(
        root: PathBuf,
        auth: SmtpAuthenticator,
        throttle: Arc<crate::failure_throttle::FailureThrottle>,
    ) -> Self {
        Self {
            root,
            auth,
            throttle,
            submit: std::sync::OnceLock::new(),
            client_agents: client_agents(std::env::var("ITIP_CLIENT_AGENTS").ok().as_deref()),
        }
    }

    /// Send iTIP mail for events the signed-in user organises. Must be called
    /// inside the server runtime; grants come from this server's sign-in.
    pub fn enable_sending(&self, mut services: crate::submit::SubmitServices) {
        services.auth = self.auth.clone();
        let _ = self
            .submit
            .set((services, tokio::runtime::Handle::current()));
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/.well-known/caldav", any(well_known))
            .route("/.well-known/carddav", any(well_known))
            .route("/dav", any(handle))
            .route("/dav/", any(handle))
            .route("/dav/{*path}", any(handle))
            .route("/dav.php", any(legacy_redirect))
            .route("/dav.php/{*path}", any(legacy_redirect))
            .with_state(self)
    }

    fn collection_dir(&self, owner: &str, kind: Kind, collection: &str) -> PathBuf {
        self.root.join(owner).join(kind.dir()).join(collection)
    }
}

async fn well_known() -> Response {
    let mut response = StatusCode::MOVED_PERMANENTLY.into_response();
    response
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static("/dav/"));
    response
}

/// Client URLs of the previous server (`/dav.php/...`) move to `/dav/...`:
/// 301 for GET/HEAD, 308 otherwise so PROPFIND/REPORT/PUT keep method and body.
/// A sharee's old URL of an imported shared calendar moves to the owner's
/// collection, but only for the signed-in sharee, so it never reveals a share.
/// Calendar collection URLs therefore ask for sign-in first (401, as `/dav`
/// would): clients that send credentials only after a 401 (Thunderbird, iOS)
/// still reach the share, and neither the answer nor its timing tells whether
/// a share exists.
async fn legacy_redirect(State(state): State<Arc<DavState>>, request: Request) -> Response {
    let path = request.uri().path();
    let collection = path
        .strip_prefix("/dav.php/calendars/")
        .is_some_and(|rest| {
            let mut segments = rest.split('/');
            segments.next().is_some_and(|s| !s.is_empty())
                && segments.next().is_some_and(|s| !s.is_empty())
        });
    if !collection {
        return redirect_to_dav(request.method(), request.uri(), None);
    }
    let client = request
        .extensions()
        .get::<crate::http_guard::ClientAddr>()
        .map(|addr| addr.0);
    let address = match basic_sign_in(&state.auth, &state.throttle, request.headers(), client).await
    {
        Ok((address, _)) => address,
        Err(error) => return error.response(unauthorized),
    };
    let path = request.uri().path().to_owned();
    let root = state.root.clone();
    let shared = tokio::task::spawn_blocking(move || {
        legacy_share_path(&root, &path)
            .filter(|(sharee, _)| *sharee == address)
            .map(|(_, path)| path)
    })
    .await
    .ok()
    .flatten();
    redirect_to_dav(request.method(), request.uri(), shared)
}

/// The redirect to `/dav` + `path` (default: the request path minus `/dav.php`).
fn redirect_to_dav(method: &Method, uri: &axum::http::Uri, path: Option<String>) -> Response {
    let rest = path.unwrap_or_else(|| {
        uri.path()
            .strip_prefix("/dav.php")
            .unwrap_or_default()
            .to_owned()
    });
    let first = rest.trim_start_matches('/').split('/').next().unwrap_or("");
    if !["", "calendars", "addressbooks", "principals"].contains(&first) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut location = if rest.is_empty() {
        "/dav/".to_owned()
    } else {
        format!("/dav{rest}")
    };
    if let Some(query) = uri.query() {
        location.push('?');
        location.push_str(query);
    }
    let status = if *method == Method::GET || *method == Method::HEAD {
        StatusCode::MOVED_PERMANENTLY
    } else {
        StatusCode::PERMANENT_REDIRECT
    };
    match HeaderValue::from_str(&location) {
        Ok(value) => (status, [(header::LOCATION, value)]).into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

/// Per-sharee file `rmail-import import-legacy` writes into
/// `<root>/<sharee>/calendars/`, so the sharee's old calendar URLs keep working.
const LEGACY_SHARES_FILE: &str = ".legacy-shares.json";
const MAX_LEGACY_SHARES_BYTES: u64 = 1024 * 1024;

/// Legacy share instance name -> (owner, owner's collection).
pub type LegacyShares = std::collections::BTreeMap<String, (String, String)>;

pub fn write_legacy_shares(
    root: &Path,
    sharee: &str,
    shares: &LegacyShares,
) -> std::io::Result<()> {
    let dir = root.join(sharee).join(Kind::Calendar.dir());
    std::fs::create_dir_all(&dir)?;
    let bytes = serde_json::to_vec(shares).map_err(|_| std::io::ErrorKind::InvalidData)?;
    write_atomic(&dir, LEGACY_SHARES_FILE, &bytes)
}

/// `/dav.php/calendars/<sharee>/<instance>[/rest]` of an imported share:
/// (sharee, `/calendars/<owner>/<collection>[/rest]`).
fn legacy_share_path(root: &Path, path: &str) -> Option<(String, String)> {
    let mut parts = path.strip_prefix("/dav.php/calendars/")?.splitn(3, '/');
    let sharee = percent_decode(parts.next()?).to_ascii_lowercase();
    let instance = percent_decode(parts.next()?);
    let rest = parts.next().map(|r| format!("/{r}")).unwrap_or_default();
    if !segment_ok(&sharee) || !segment_ok(&instance) {
        return None;
    }
    let home = root.join(&sharee).join(Kind::Calendar.dir());
    // The sharee's own calendar of that name wins.
    if home.join(&instance).is_dir() {
        return None;
    }
    let file = home.join(LEGACY_SHARES_FILE);
    if std::fs::metadata(&file).ok()?.len() > MAX_LEGACY_SHARES_BYTES {
        return None;
    }
    let shares: LegacyShares = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
    let (owner, collection) = shares.get(&instance)?;
    (segment_ok(owner) && segment_ok(collection))
        .then(|| (sharee, format!("/calendars/{owner}/{collection}{rest}")))
}

/// Item count and bytes one collection holds, for the write caps shared by
/// every writer of the DAV tree (DAV PUT, ActiveSync).
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    items: usize,
    bytes: u64,
    largest: u64,
    /// Bytes in the owner's other collections.
    rest: u64,
}

/// `name` ends in `.<extension>` (given with or without the dot), the rule
/// webmail PIM and ActiveSync use: `itemics` or `analytics` are no items.
fn has_extension(name: &str, extension: &str) -> bool {
    let extension = extension.trim_start_matches('.');
    name.len() > extension.len() + 1
        && name
            .rsplit_once('.')
            .is_some_and(|(_, ext)| ext == extension)
}

impl Usage {
    pub fn of(dir: &Path, extension: &str) -> Self {
        let mut usage = Self::default();
        if let Ok(read) = std::fs::read_dir(dir) {
            for entry in read
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|n| segment_ok(n) && has_extension(n, extension))
                })
                .take(MAX_ITEMS + 1)
            {
                let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                usage.items += 1;
                usage.bytes += len;
                usage.largest = usage.largest.max(len);
            }
        }
        usage.rest = owner_bytes(dir).saturating_sub(usage.bytes);
        usage
    }

    /// Whether [`read_collection`] can list the collection (checked from
    /// metadata, so a writer can refuse before changing anything).
    pub fn readable(&self) -> bool {
        self.items <= MAX_ITEMS
            && self.bytes <= MAX_COLLECTION_BYTES
            && self.largest <= MAX_ITEM_BYTES as u64
    }

    /// Whether writing `len` bytes over an item of `old` bytes (`None`: a new
    /// item) stays within the caps; records the write when it does.
    pub fn admit(&mut self, old: Option<u64>, len: usize) -> bool {
        let len = len as u64;
        if len > MAX_ITEM_BYTES as u64 {
            return false;
        }
        let next = Self {
            items: self.items + usize::from(old.is_none()),
            bytes: self.bytes.saturating_sub(old.unwrap_or(0)) + len,
            largest: self.largest.max(len),
            rest: self.rest,
        };
        let bytes_fit = next.bytes <= MAX_COLLECTION_BYTES
            && self.rest.saturating_add(next.bytes) <= MAX_USER_BYTES;
        let fits = match old {
            // An over-cap collection (e.g. a legacy import) may still shrink.
            Some(old) => bytes_fit || len <= old,
            None => next.items <= MAX_ITEMS && bytes_fit,
        };
        if fits {
            *self = next;
        }
        fits
    }
}

/// Whether writing `len` bytes to the item at `path` keeps its collection
/// within the caps (for single writes; batch writers keep a [`Usage`]).
pub fn fits(path: &Path, len: usize) -> bool {
    let (Some(dir), Some(extension)) = (path.parent(), path.extension().and_then(|e| e.to_str()))
    else {
        return false;
    };
    let old = std::fs::metadata(path)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len());
    Usage::of(dir, extension).admit(old, len)
}

/// Bytes in all of an owner's collections, `dir` being one of them
/// (`<owner>/<kind>/<collection>`; 0 for any other layout).
fn owner_bytes(dir: &Path) -> u64 {
    let kinds = [Kind::Calendar.dir(), Kind::Contacts.dir()];
    let kind = dir.parent().filter(|k| {
        k.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| kinds.contains(&n))
    });
    // (An empty owner would read the working directory.)
    let Some(owner) = kind
        .and_then(Path::parent)
        .filter(|o| !o.as_os_str().is_empty())
    else {
        return 0;
    };
    let list = |dir: PathBuf| {
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
    };
    [Kind::Calendar, Kind::Contacts]
        .into_iter()
        .flat_map(|kind| {
            // Directories only, as `collections` lists them, and the items
            // `Usage::of` counts: no share lists, sync state or temp files.
            list(owner.join(kind.dir()))
                .filter(|entry| entry.path().is_dir())
                .take(MAX_COLLECTIONS)
                .flat_map(move |collection| {
                    list(collection.path())
                        .filter(move |item| {
                            item.file_name().to_str().is_some_and(|name| {
                                segment_ok(name) && has_extension(name, kind.extension())
                            })
                        })
                        .take(MAX_ITEMS + 1)
                })
        })
        .map(|item| item.metadata().map_or(0, |m| m.len()))
        .sum()
}

/// Safe path segment (address, collection or item name).
fn segment_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 200
        && value != "."
        && value != ".."
        && !value.starts_with('.')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@._+-%".contains(c))
}

pub(crate) fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(byte) = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn etag_of(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let hex: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!("\"{hex}\"")
}

/// Per-collection file `rmail-import import-legacy` writes, so clients of the
/// previous server keep their ETags and sync token (no full resync).
const LEGACY_STATE_FILE: &str = ".legacy.json";
const MAX_LEGACY_STATE_BYTES: u64 = 16 * 1024 * 1024;
const SYNC_PREFIX: &str = "http://rmail/sync/";

/// What clients of the previous server know about an imported collection.
#[derive(Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct LegacyState {
    /// The collection's legacy sync token (an integer counter).
    pub sync_token: u64,
    /// Oldest legacy token whose changes are all in `changes`.
    pub floor: u64,
    /// Item name -> ETag served while the content is unchanged since import.
    pub items: std::collections::BTreeMap<String, LegacyItem>,
    /// Legacy change log: (token at the change, item name).
    pub changes: Vec<(u64, String)>,
}

#[derive(Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct LegacyItem {
    /// [`content_etag`] of the content at import.
    pub hash: String,
    /// Quoted legacy ETag.
    pub etag: String,
}

/// rmail's own ETag of item content.
pub fn content_etag(bytes: &[u8]) -> String {
    etag_of(bytes)
}

pub fn write_legacy_state(dir: &Path, state: &LegacyState) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(state).map_err(|_| std::io::ErrorKind::InvalidData)?;
    write_atomic(dir, LEGACY_STATE_FILE, &bytes)
}

pub fn read_legacy_state(dir: &Path) -> Option<LegacyState> {
    let path = dir.join(LEGACY_STATE_FILE);
    if std::fs::metadata(&path).ok()?.len() > MAX_LEGACY_STATE_BYTES {
        return None;
    }
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// The ETag to serve for `name`: the legacy one while the content is still
/// what was imported, else the content hash. Also says which one it is.
fn served_etag(legacy: Option<&LegacyState>, name: &str, bytes: &[u8]) -> (String, bool) {
    let etag = etag_of(bytes);
    match legacy.and_then(|l| l.items.get(name)) {
        Some(item) if item.hash == etag => (item.etag.clone(), true),
        _ => (etag, false),
    }
}

// shortcut: parses the sidecar per GET/DELETE; cache it by mtime if a full
// item-by-item resync of a big imported collection shows up as load.
fn item_etag(dir: &Path, name: &str, bytes: &[u8]) -> String {
    served_etag(read_legacy_state(dir).as_ref(), name, bytes).0
}

/// Items a sync-collection with `token` must report, or None for a token
/// the client must drop (it then re-lists the collection, RFC 6578 3.2).
/// shortcut: rmail keeps no change log, so only an empty token, the current
/// token and a legacy token of an imported collection unchanged in rmail
/// since are answered incrementally; an older rmail token makes the client
/// re-list (unchanged ETags spare the downloads). Add a per-collection
/// change log if clients with stale tokens become common.
fn sync_changes(
    token: Option<&str>,
    current: &str,
    legacy: Option<&LegacyState>,
    list: &[Item],
) -> Option<Vec<String>> {
    let Some(token) = token else {
        return Some(list.iter().map(|i| i.name.clone()).collect());
    };
    if token == current {
        return Some(Vec::new());
    }
    if token.starts_with(SYNC_PREFIX) {
        return None;
    }
    let legacy = legacy?;
    // The previous server's tokens end in "/<counter>".
    let known: u64 = token.rsplit('/').next()?.parse().ok()?;
    let unchanged = list.len() == legacy.items.len() && list.iter().all(|i| i.imported);
    if !unchanged || known > legacy.sync_token || known < legacy.floor {
        return None;
    }
    let mut names: Vec<String> = legacy
        .changes
        .iter()
        .filter(|(at, _)| *at >= known)
        .map(|(_, name)| name.clone())
        .collect();
    names.sort();
    names.dedup();
    Some(names)
}

fn invalid_sync_token() -> Response {
    dav_response(
        StatusCode::FORBIDDEN,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<d:error xmlns:d=\"DAV:\"><d:valid-sync-token/></d:error>\n".to_owned(),
    )
}

fn dav_response(status: StatusCode, body: String) -> Response {
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    response
}

fn multistatus(responses: &[String]) -> Response {
    let mut body = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<d:multistatus xmlns:d=\"DAV:\" \
xmlns:c=\"urn:ietf:params:xml:ns:caldav\" xmlns:card=\"urn:ietf:params:xml:ns:carddav\" \
xmlns:cs=\"http://calendarserver.org/ns/\">\n",
    );
    for response in responses {
        body.push_str(response);
    }
    body.push_str("</d:multistatus>\n");
    dav_response(StatusCode::MULTI_STATUS, body)
}

fn prop_response(href: &str, props: &str) -> String {
    format!(
        "<d:response><d:href>{}</d:href><d:propstat><d:prop>{props}</d:prop>\
<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>\n",
        xml_escape(href)
    )
}

/// A home listing entry for a collection over the read limits: still a
/// collection (so clients keep it), but no ctag or sync token (507).
fn over_limit_response(kind: Kind, href: &str, name: &str) -> String {
    let resource = match kind {
        Kind::Calendar => "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>",
        Kind::Contacts => "<d:resourcetype><d:collection/><card:addressbook/></d:resourcetype>",
    };
    format!(
        "<d:response><d:href>{}</d:href><d:propstat><d:prop>{resource}<d:displayname>{}</d:displayname></d:prop>\
<d:status>HTTP/1.1 200 OK</d:status></d:propstat><d:propstat><d:prop><cs:getctag/><d:sync-token/></d:prop>\
<d:status>HTTP/1.1 507 Insufficient Storage</d:status></d:propstat></d:response>\n",
        xml_escape(href),
        xml_escape(name)
    )
}

fn unauthorized() -> Response {
    let mut response = StatusCode::UNAUTHORIZED.into_response();
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"Rmail calendars and contacts\", charset=\"UTF-8\""),
    );
    response
}

/// Why [`basic_sign_in`] let nobody in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignInError {
    /// Missing or wrong credentials, a disabled mailbox, or throttled: 401.
    Denied,
    /// No verdict (store down or busy): 503 with `Retry-After`, never 401,
    /// so clients do not take it for a wrong password.
    Unavailable,
}

impl SignInError {
    /// The response: `denied` (the caller's 401 with its realm) or 503.
    pub(crate) fn response(self, denied: fn() -> Response) -> Response {
        match self {
            Self::Denied => denied(),
            Self::Unavailable => {
                let mut response = StatusCode::SERVICE_UNAVAILABLE.into_response();
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
                response
            }
        }
    }
}

/// HTTP Basic sign-in with mailbox credentials (DAV, ActiveSync, JMAP): the
/// canonical address and the grant for sending. Failures are throttled per
/// client and login ([`crate::failure_throttle::LoginKeys`]); disabled
/// mailboxes are refused. `client` is the guard's resolved client address.
/// A verified password is remembered for a few minutes and re-checked with
/// one query per request ([`SmtpAuthenticator::recall_verified`]), so a
/// syncing phone does not queue for password hashing on every request.
pub(crate) async fn basic_sign_in(
    auth: &SmtpAuthenticator,
    throttle: &crate::failure_throttle::FailureThrottle,
    headers: &HeaderMap,
    client: Option<std::net::IpAddr>,
) -> Result<(String, crate::smtp_auth::SmtpAuthGrant), SignInError> {
    use crate::smtp_auth::SmtpAuthError;
    use SignInError::{Denied, Unavailable};
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or(Denied)?;
    let encoded = value.strip_prefix("Basic ").ok_or(Denied)?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|_| Denied)?;
    let decoded = zeroize::Zeroizing::new(decoded);
    let colon = decoded.iter().position(|b| *b == b':').ok_or(Denied)?;
    let login = std::str::from_utf8(&decoded[..colon])
        .map_err(|_| Denied)?
        .trim()
        .to_ascii_lowercase();
    let password = &decoded[colon + 1..];
    let key: [u8; 32] = Sha256::new()
        .chain_update(login.as_bytes())
        .chain_update([0])
        .chain_update(password)
        .finalize()
        .into();
    match auth.recall_verified(&key).await {
        Ok(Some((grant, context))) => return Ok((context.address().to_ascii_lowercase(), grant)),
        Ok(None) => {}
        Err(_) => return Err(Unavailable),
    }
    let keys = crate::failure_throttle::LoginKeys::new(client, &login);
    throttle
        .reserve_login_shared(&keys, crate::failure_throttle::now_ms())
        .await
        .map_err(|error| match error {
            crate::failure_throttle::ThrottleError::Throttled => Denied,
            crate::failure_throttle::ThrottleError::Unavailable => Unavailable,
        })?;
    let grant = match auth.authenticate_mail_client(&login, password).await {
        Ok(Some(grant)) => grant,
        // Size or cost limits (overlong password, too many credentials): no
        // password verdict, so it counts for the throttle but not as spraying.
        Err(SmtpAuthError::LimitExceeded) => return Err(Denied),
        Ok(None) | Err(SmtpAuthError::InvalidInput | SmtpAuthError::UnsupportedCredential) => {
            throttle.fail_login(&keys);
            return Err(Denied);
        }
        // No verdict (backend down or busy): do not count it as a failure.
        Err(_) => {
            throttle.release_login(&keys);
            return Err(Unavailable);
        }
    };
    let context = match auth.read_sender_context(&grant).await {
        Ok(Some(context)) => context,
        Ok(None) => return Err(Denied),
        Err(_) => {
            throttle.release_login(&keys);
            return Err(Unavailable);
        }
    };
    if context.disabled() == Some(true) {
        return Err(Denied);
    }
    throttle.succeed_login(&keys);
    auth.remember_verified(key, &grant);
    Ok((context.address().to_ascii_lowercase(), grant))
}

/// Parsed `/dav/...` path.
#[derive(Debug, PartialEq, Eq)]
enum Target {
    Root,
    Principal(String),
    Home(Kind, String),
    Collection(Kind, String, String),
    Item(Kind, String, String, String),
}

fn parse_target(path: &str) -> Option<Target> {
    let rest = path.strip_prefix("/dav")?.trim_start_matches('/');
    let parts: Vec<String> = rest
        .split('/')
        .filter(|p| !p.is_empty())
        .map(percent_decode)
        .collect();
    if !parts.iter().all(|p| segment_ok(p)) {
        return None;
    }
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    match parts.as_slice() {
        [] => Some(Target::Root),
        ["principals", owner] => Some(Target::Principal((*owner).to_ascii_lowercase())),
        [kind, owner] => Some(Target::Home(
            Kind::from_segment(kind)?,
            (*owner).to_ascii_lowercase(),
        )),
        [kind, owner, collection] => Some(Target::Collection(
            Kind::from_segment(kind)?,
            (*owner).to_ascii_lowercase(),
            (*collection).to_owned(),
        )),
        [kind, owner, collection, item] => Some(Target::Item(
            Kind::from_segment(kind)?,
            (*owner).to_ascii_lowercase(),
            (*collection).to_owned(),
            (*item).to_owned(),
        )),
        _ => None,
    }
}

/// Access of `user` to `owner`'s collection: Some(true) = write.
fn access(state: &DavState, user: &str, owner: &str, kind: Kind, collection: &str) -> Option<bool> {
    if user == owner {
        return Some(true);
    }
    shares(state, owner, kind, collection)
        .into_iter()
        .find(|share| share.address.eq_ignore_ascii_case(user))
        .map(|share| share.write)
}

fn shares(state: &DavState, owner: &str, kind: Kind, collection: &str) -> Vec<Share> {
    read_shares(&state.root, owner, kind, collection)
}

/// The share list of `owner`'s collection (empty when there is none).
pub fn read_shares(root: &Path, owner: &str, kind: Kind, collection: &str) -> Vec<Share> {
    std::fs::read(
        root.join(owner)
            .join(kind.dir())
            .join(collection)
            .join(".shares.json"),
    )
    .ok()
    .and_then(|bytes| serde_json::from_slice(&bytes).ok())
    .unwrap_or_default()
}

/// Every shared calendar and address book under `root`:
/// (owner, kind, collection, shares), sorted by owner and collection.
pub fn all_shares(root: &Path) -> Vec<(String, Kind, String, Vec<Share>)> {
    let mut found = Vec::new();
    for owner in std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .take(10_000)
    {
        let Ok(owner_name) = owner.file_name().into_string() else {
            continue;
        };
        if !segment_ok(&owner_name) {
            continue;
        }
        for kind in [Kind::Calendar, Kind::Contacts] {
            for collection in std::fs::read_dir(owner.path().join(kind.dir()))
                .into_iter()
                .flatten()
                .flatten()
                .take(MAX_COLLECTIONS)
            {
                let Ok(name) = collection.file_name().into_string() else {
                    continue;
                };
                let list = read_shares(root, &owner_name, kind, &name);
                if segment_ok(&name) && !list.is_empty() {
                    found.push((owner_name.clone(), kind, name, list));
                }
            }
        }
    }
    found.sort_by(|a, b| (&a.0, &a.2).cmp(&(&b.0, &b.2)));
    found
}

/// A user or collection name that is safe as one path segment.
pub fn valid_segment(value: &str) -> bool {
    segment_ok(value)
}

/// Exclusive flock on `dir/.rmail.lock`, shared across processes using the
/// same DAV collection directory.
pub(crate) fn lock_collection(dir: &Path) -> std::io::Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(".rmail.lock"))?;
    file.lock()?;
    Ok(file)
}

/// HTTP `If-Match` check: supports `*`, comma-separated lists, and weak tags.
fn etag_matches(header: &str, current: Option<&str>) -> bool {
    fn strip_weak(tag: &str) -> &str {
        let tag = tag.trim();
        tag.strip_prefix("W/").unwrap_or(tag)
    }
    let header = header.trim();
    if header == "*" {
        return current.is_some();
    }
    let Some(current) = current.map(strip_weak) else {
        return false;
    };
    header.split(',').any(|tag| strip_weak(tag) == current)
}

type SharedCache = std::collections::HashMap<
    (PathBuf, String, u8),
    (std::time::Instant, Vec<(String, String, bool)>),
>;

static SHARED_CACHE: std::sync::OnceLock<std::sync::Mutex<SharedCache>> =
    std::sync::OnceLock::new();

fn shared_cache() -> &'static std::sync::Mutex<SharedCache> {
    SHARED_CACHE.get_or_init(Default::default)
}

fn invalidate_shared_cache() {
    if let Ok(mut cache) = shared_cache().lock() {
        cache.clear();
    }
}

/// Write the share list of `owner`'s collection (the owner only).
pub fn set_shares(
    root: &Path,
    owner: &str,
    kind: Kind,
    collection: &str,
    list: &[Share],
) -> std::io::Result<()> {
    let dir = root.join(owner).join(kind.dir()).join(collection);
    let _guard = lock_collection(&dir)?;
    write_shares(root, owner, kind, collection, list)
}

/// Change the share list of `owner`'s collection atomically with respect to
/// every other share write: read, `change`, write, all under one lock.
pub fn update_shares(
    root: &Path,
    owner: &str,
    kind: Kind,
    collection: &str,
    change: impl FnOnce(&mut Vec<Share>),
) -> std::io::Result<()> {
    let dir = root.join(owner).join(kind.dir()).join(collection);
    let _guard = lock_collection(&dir)?;
    let mut list = read_shares(root, owner, kind, collection);
    change(&mut list);
    write_shares(root, owner, kind, collection, &list)
}

fn write_shares(
    root: &Path,
    owner: &str,
    kind: Kind,
    collection: &str,
    list: &[Share],
) -> std::io::Result<()> {
    let dir = root.join(owner).join(kind.dir()).join(collection);
    let bytes = serde_json::to_vec(list).map_err(|_| std::io::ErrorKind::InvalidData)?;
    write_atomic(&dir, ".shares.json", &bytes)?;
    invalidate_shared_cache();
    Ok(())
}

/// Replace `dir/name` atomically (the directory must exist).
pub(crate) fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    crate::util::write_atomic(&dir.join(name), bytes, 0o600)
}

/// Adds the missing VTIMEZONE blocks ([`crate::pim::add_missing_vtimezones`])
/// to the calendar items under `root`, rewriting only changed files (their
/// content ETag changes, so clients fetch them again). Returns how many.
/// Run before serving, so no client write races the rewrite.
/// shortcut: reads every item on each start; mark the store as done if large
/// stores make startup slow.
pub fn add_missing_vtimezones(root: &Path) -> usize {
    let dirs = |dir: &Path| -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .map(|read| read.filter_map(|e| e.ok()).map(|e| e.path()).collect())
            .unwrap_or_default()
    };
    let mut changed = 0;
    for owner in dirs(root) {
        for collection in dirs(&owner.join(Kind::Calendar.dir())) {
            for path in dirs(&collection) {
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !segment_ok(name) || !name.ends_with(".ics") {
                    continue;
                }
                let fits = std::fs::metadata(&path)
                    .is_ok_and(|m| m.is_file() && m.len() <= MAX_ITEM_BYTES as u64);
                let Some(text) = fits
                    .then(|| std::fs::read(&path).ok())
                    .flatten()
                    .and_then(|b| String::from_utf8(b).ok())
                else {
                    continue;
                };
                let fixed = crate::pim::add_missing_vtimezones(&text);
                // shortcut: re-checks just before the rename, so an outside
                // writer (an import) racing in the last instant can still lose;
                // lock items if a writer runs beside rmail routinely.
                let unchanged = || std::fs::read(&path).is_ok_and(|b| b == text.as_bytes());
                if fixed != text
                    && unchanged()
                    && write_atomic(&collection, name, fixed.as_bytes()).is_ok()
                {
                    changed += 1;
                }
            }
        }
    }
    changed
}

/// Collections of `owner` (creating the default one on first use).
fn collections(state: &DavState, owner: &str, kind: Kind) -> Vec<String> {
    let home = state.root.join(owner).join(kind.dir());
    let default = home.join("default");
    if !default.exists() {
        let _ = std::fs::create_dir_all(&default);
    }
    let mut names: Vec<String> = std::fs::read_dir(&home)
        .map(|read| {
            read.filter_map(|entry| entry.ok())
                .filter(|entry| entry.path().is_dir())
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| segment_ok(name))
                .take(MAX_COLLECTIONS)
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// Collections of `kind` other users shared with `user`: (owner, collection, write).
fn shared_with(state: &DavState, user: &str, kind: Kind) -> Vec<(String, String, bool)> {
    let kind_key = u8::from(kind == Kind::Contacts);
    let cache_key = (state.root.clone(), user.to_ascii_lowercase(), kind_key);
    let now = std::time::Instant::now();
    if let Ok(cache) = shared_cache().lock()
        && let Some((at, list)) = cache.get(&cache_key)
        && now.duration_since(*at) < std::time::Duration::from_secs(15)
    {
        return list.clone();
    }
    let mut found = Vec::new();
    let Ok(owners) = std::fs::read_dir(&state.root) else {
        return found;
    };
    for owner in owners.filter_map(|e| e.ok()).take(10_000) {
        let Ok(owner_name) = owner.file_name().into_string() else {
            continue;
        };
        if owner_name == user || !segment_ok(&owner_name) {
            continue;
        }
        let home = owner.path().join(kind.dir());
        let Ok(read) = std::fs::read_dir(home) else {
            continue;
        };
        for collection in read.filter_map(|e| e.ok()) {
            let Ok(name) = collection.file_name().into_string() else {
                continue;
            };
            if let Some(share) = shares(state, &owner_name, kind, &name)
                .into_iter()
                .find(|s| s.address.eq_ignore_ascii_case(user))
            {
                found.push((owner_name.clone(), name, share.write));
            }
        }
    }
    if let Ok(mut cache) = shared_cache().lock() {
        if cache.len() >= 1_000 {
            cache.clear();
        }
        cache.insert(cache_key, (now, found.clone()));
    }
    found
}

struct Item {
    name: String,
    etag: String,
    bytes: Vec<u8>,
    /// Unchanged since the legacy import (serves the legacy ETag).
    imported: bool,
}

/// A collection's items (name, bytes), sorted by name, or `None` when it is
/// over the read limits (more than [`MAX_ITEMS`] items, an item over
/// [`MAX_ITEM_BYTES`] or more than [`MAX_COLLECTION_BYTES`] in total). Every
/// reader fails the request then: a partial listing reads as deletions to
/// sync clients. Shared by DAV, ActiveSync and webmail.
pub(crate) fn read_collection(dir: &Path, extension: &str) -> Option<Vec<(String, Vec<u8>)>> {
    let over = |why: &str| {
        eprintln!(
            "rmail: collection {} {why}; refusing to list it",
            dir.display()
        );
        None
    };
    // Only an item that vanished mid-read is left out; any other error
    // refuses the read, as a partial listing would.
    let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let read = match std::fs::read_dir(dir) {
        Ok(read) => read,
        Err(e) if gone(&e) => return Some(Vec::new()),
        Err(e) => return over(&format!("is unreadable ({e})")),
    };
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in read {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => return over(&format!("is unreadable ({e})")),
        };
        // A name that is not UTF-8 never passes segment_ok: not an item.
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !(segment_ok(&name) && has_extension(&name, extension)) {
            continue;
        }
        if entries.len() == MAX_ITEMS {
            return over("holds more than MAX_ITEMS items");
        }
        entries.push((name, entry.path()));
    }
    entries.sort();
    let mut budget = MAX_COLLECTION_BYTES;
    let mut out = Vec::with_capacity(entries.len());
    for (name, path) in entries {
        match read_item(&path, &name, &mut budget) {
            Ok(Some(bytes)) => out.push((name, bytes)),
            Ok(None) => {}
            Err(why) => return over(&why),
        }
    }
    Some(out)
}

/// One item file charged to `budget`: `Ok(None)` when it vanished or is no
/// file, `Err(why)` when the whole read must be refused.
fn read_item(path: &Path, name: &str, budget: &mut u64) -> Result<Option<Vec<u8>>, String> {
    let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let meta = match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => meta,
        // A directory named like an item is no item.
        Ok(_) => return Ok(None),
        Err(e) if gone(&e) => return Ok(None),
        Err(e) => return Err(format!("has unreadable item {name} ({e})")),
    };
    if meta.len() > MAX_ITEM_BYTES as u64 {
        return Err(format!("has item {name} over MAX_ITEM_BYTES"));
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if gone(&e) => return Ok(None),
        Err(e) => return Err(format!("has unreadable item {name} ({e})")),
    };
    // Re-checked on the bytes read, in case the file grew.
    if bytes.len() > MAX_ITEM_BYTES {
        return Err(format!("has item {name} over MAX_ITEM_BYTES"));
    }
    *budget = budget
        .checked_sub(bytes.len() as u64)
        .ok_or("is over MAX_COLLECTION_BYTES")?;
    Ok(Some(bytes))
}

type EtagCacheKey = (
    PathBuf,
    u64,
    Option<std::time::SystemTime>,
    Option<std::time::SystemTime>,
);
static ETAG_CACHE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<EtagCacheKey, (String, bool)>>,
> = std::sync::OnceLock::new();

fn cached_etag(
    dir: &Path,
    legacy: Option<&LegacyState>,
    legacy_stamp: Option<std::time::SystemTime>,
    name: &str,
    bytes: &[u8],
) -> (String, bool) {
    let path = dir.join(name);
    let mtime = std::fs::metadata(&path)
        .ok()
        .and_then(|m| m.modified().ok());
    let key = (path, bytes.len() as u64, mtime, legacy_stamp);
    let cache = ETAG_CACHE.get_or_init(Default::default);
    if mtime.is_some()
        && let Ok(map) = cache.lock()
        && let Some(hit) = map.get(&key)
    {
        return hit.clone();
    }
    let result = served_etag(legacy, name, bytes);
    if mtime.is_some()
        && let Ok(mut map) = cache.lock()
    {
        if map.len() >= 50_000 {
            map.clear();
        }
        map.insert(key, result.clone());
    }
    result
}

fn to_items(dir: &Path, read: Vec<(String, Vec<u8>)>) -> Vec<Item> {
    let legacy = read_legacy_state(dir);
    let legacy_stamp = std::fs::metadata(dir.join(LEGACY_STATE_FILE))
        .ok()
        .and_then(|m| m.modified().ok());
    read.into_iter()
        .map(|(name, bytes)| {
            let (etag, imported) = cached_etag(dir, legacy.as_ref(), legacy_stamp, &name, &bytes);
            Item {
                name,
                etag,
                bytes,
                imported,
            }
        })
        .collect()
}

fn items(dir: &Path, kind: Kind) -> Option<Vec<Item>> {
    Some(to_items(dir, read_collection(dir, kind.extension())?))
}

/// Only the `names` of a collection (multiget), sorted, under the limits of
/// [`read_collection`]; a name that is no item is left out (reads as 404).
fn named_items(dir: &Path, kind: Kind, names: &[String]) -> Option<Vec<Item>> {
    let names: std::collections::BTreeSet<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|name| segment_ok(name) && has_extension(name, kind.extension()))
        .collect();
    let mut budget = MAX_COLLECTION_BYTES;
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        match read_item(&dir.join(name), name, &mut budget) {
            Ok(Some(bytes)) => out.push((name.to_owned(), bytes)),
            Ok(None) => {}
            Err(why) => {
                eprintln!(
                    "rmail: collection {} {why}; refusing to read it",
                    dir.display()
                );
                return None;
            }
        }
    }
    Some(to_items(dir, out))
}

/// Collection tag / sync token: changes whenever any item changes.
fn ctag(items: &[Item]) -> String {
    let mut hasher = Sha256::new();
    for item in items {
        hasher.update(item.name.as_bytes());
        hasher.update(item.etag.as_bytes());
    }
    let digest = hasher.finalize();
    digest.iter().take(12).map(|b| format!("{b:02x}")).collect()
}

fn collection_props(kind: Kind, href_name: &str, items: &[Item], write: bool) -> String {
    let tag = ctag(items);
    let resource = match kind {
        Kind::Calendar => {
            "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>\
<c:supported-calendar-component-set><c:comp name=\"VEVENT\"/><c:comp name=\"VTODO\"/></c:supported-calendar-component-set>"
        }
        Kind::Contacts => "<d:resourcetype><d:collection/><card:addressbook/></d:resourcetype>",
    };
    let privileges = if write {
        "<d:current-user-privilege-set><d:privilege><d:read/></d:privilege><d:privilege><d:write/></d:privilege></d:current-user-privilege-set>"
    } else {
        "<d:current-user-privilege-set><d:privilege><d:read/></d:privilege></d:current-user-privilege-set>"
    };
    format!(
        "{resource}<d:displayname>{}</d:displayname><cs:getctag>{tag}</cs:getctag>\
<d:sync-token>{SYNC_PREFIX}{tag}</d:sync-token>{privileges}",
        xml_escape(href_name)
    )
}

fn item_props(kind: Kind, item: &Item, with_data: bool) -> String {
    let data = if with_data {
        let text = xml_escape(&String::from_utf8_lossy(&item.bytes));
        match kind {
            Kind::Calendar => format!("<c:calendar-data>{text}</c:calendar-data>"),
            Kind::Contacts => format!("<card:address-data>{text}</card:address-data>"),
        }
    } else {
        String::new()
    };
    format!(
        "<d:getetag>{}</d:getetag><d:getcontenttype>{}</d:getcontenttype>{data}",
        xml_escape(&item.etag),
        kind.content_type()
    )
}

async fn handle(State(state): State<Arc<DavState>>, request: Request) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let headers = request.headers().clone();
    if method == Method::OPTIONS {
        let mut response = StatusCode::OK.into_response();
        let h = response.headers_mut();
        h.insert(
            "DAV",
            HeaderValue::from_static("1, 3, calendar-access, addressbook"),
        );
        h.insert(
            header::ALLOW,
            HeaderValue::from_static(
                "OPTIONS, GET, PUT, DELETE, PROPFIND, REPORT, MKCOL, MKCALENDAR",
            ),
        );
        return response;
    }
    let client = request
        .extensions()
        .get::<crate::http_guard::ClientAddr>()
        .map(|addr| addr.0);
    let (user, grant) = match basic_sign_in(&state.auth, &state.throttle, &headers, client).await {
        Ok(signed_in) => signed_in,
        Err(error) => return error.response(unauthorized),
    };
    let Some(target) = parse_target(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // Same read rules as webmail/ActiveSync uploads: a trickled body times out.
    let body = match crate::activesync::read_body(
        &headers,
        request.into_body(),
        MAX_ITEM_BYTES,
        std::time::Duration::from_secs(60),
    )
    .await
    {
        Ok(body) => body,
        Err(status) => return status.into_response(),
    };
    let state2 = state.clone();
    match tokio::task::spawn_blocking(move || {
        let scheduled = scheduled_item(&state2, &user, &method, &target, &headers);
        let (response, locked_change) = dispatch_with_change(
            &state2,
            &user,
            &method,
            &target,
            &headers,
            &body,
            scheduled.is_some(),
        );
        if let Some(path) = scheduled
            && response.status().is_success()
            && let Some((old, new)) = locked_change
        {
            schedule(&state2, &user, grant, &path, old.as_deref(), new.as_deref());
        }
        response
    })
    .await
    {
        Ok(response) => response,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

type LockedChange = Option<(Option<String>, Option<String>)>;

#[cfg(test)]
fn dispatch(
    state: &DavState,
    user: &str,
    method: &Method,
    target: &Target,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    dispatch_with_change(state, user, method, target, headers, body, false).0
}

fn dispatch_with_change(
    state: &DavState,
    user: &str,
    method: &Method,
    target: &Target,
    headers: &HeaderMap,
    body: &Bytes,
    capture_change: bool,
) -> (Response, LockedChange) {
    let plain = |r: Response| (r, None);
    let method = method.as_str();
    let depth_one = headers
        .get("depth")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "1");
    match (method, target) {
        ("PROPFIND", Target::Root | Target::Principal(_)) => {
            let principal = format!("/dav/principals/{user}/");
            let props = format!(
                "<d:resourcetype><d:collection/><d:principal/></d:resourcetype>\
<d:current-user-principal><d:href>{p}</d:href></d:current-user-principal>\
<d:principal-URL><d:href>{p}</d:href></d:principal-URL>\
<d:displayname>{u}</d:displayname>\
<c:calendar-home-set><d:href>/dav/calendars/{u}/</d:href></c:calendar-home-set>\
<card:addressbook-home-set><d:href>/dav/addressbooks/{u}/</d:href></card:addressbook-home-set>\
<c:calendar-user-address-set><d:href>mailto:{u}</d:href></c:calendar-user-address-set>",
                p = xml_escape(&principal),
                u = xml_escape(user)
            );
            let href = match target {
                Target::Root => "/dav/".to_owned(),
                _ => principal,
            };
            plain(multistatus(&[prop_response(&href, &props)]))
        }
        ("PROPFIND", Target::Home(kind, owner)) => {
            if owner != user {
                return plain(StatusCode::FORBIDDEN.into_response());
            }
            let home = format!("/dav/{}/{user}/", kind.dir());
            let mut responses = vec![prop_response(
                &home,
                "<d:resourcetype><d:collection/></d:resourcetype>",
            )];
            if depth_one {
                for name in collections(state, user, *kind) {
                    let dir = state.collection_dir(user, *kind, &name);
                    let href = format!("{home}{name}/");
                    responses.push(match items(&dir, *kind) {
                        Some(list) => {
                            prop_response(&href, &collection_props(*kind, &name, &list, true))
                        }
                        None => over_limit_response(*kind, &href, &name),
                    });
                }
                for (owner, name, write) in shared_with(state, user, *kind) {
                    let dir = state.collection_dir(&owner, *kind, &name);
                    let href = format!("/dav/{}/{owner}/{name}/", kind.dir());
                    let label = format!("{name} ({owner})");
                    responses.push(match items(&dir, *kind) {
                        Some(list) => {
                            prop_response(&href, &collection_props(*kind, &label, &list, write))
                        }
                        None => over_limit_response(*kind, &href, &label),
                    });
                }
            }
            plain(multistatus(&responses))
        }
        ("PROPFIND", Target::Collection(kind, owner, name)) => {
            let Some(write) = access(state, user, owner, *kind, name) else {
                return plain(StatusCode::FORBIDDEN.into_response());
            };
            let dir = state.collection_dir(owner, *kind, name);
            if !dir.is_dir() {
                return plain(StatusCode::NOT_FOUND.into_response());
            }
            let Some(list) = items(&dir, *kind) else {
                return plain(StatusCode::INSUFFICIENT_STORAGE.into_response());
            };
            let href = format!("/dav/{}/{owner}/{name}/", kind.dir());
            let mut responses = vec![prop_response(
                &href,
                &collection_props(*kind, name, &list, write),
            )];
            if depth_one {
                for item in &list {
                    responses.push(prop_response(
                        &format!("{href}{}", item.name),
                        &item_props(*kind, item, false),
                    ));
                }
            }
            plain(multistatus(&responses))
        }
        ("REPORT", Target::Collection(kind, owner, name)) => {
            if access(state, user, owner, *kind, name).is_none() {
                return plain(StatusCode::FORBIDDEN.into_response());
            }
            let text = String::from_utf8_lossy(body);
            let Ok(query) = crate::dav::DavReportQuery::parse_xml(&text) else {
                return plain(StatusCode::BAD_REQUEST.into_response());
            };
            let dir = state.collection_dir(owner, *kind, name);
            // Else a missing collection (e.g. an old share URL) reads as empty
            // and the client deletes its copy.
            if !dir.is_dir() {
                return plain(StatusCode::NOT_FOUND.into_response());
            }
            if let crate::dav::DavReportQuery::FreeBusyQuery(range) = &query {
                return plain(match kind {
                    Kind::Calendar
                        if !crate::freebusy::rate_ok(user, std::time::Instant::now()) =>
                    {
                        StatusCode::TOO_MANY_REQUESTS.into_response()
                    }
                    Kind::Calendar => free_busy_report(&dir, range),
                    Kind::Contacts => StatusCode::FORBIDDEN.into_response(),
                });
            }
            let names_of = |hrefs: &[String]| -> Vec<String> {
                let mut seen = std::collections::BTreeSet::new();
                hrefs
                    .iter()
                    .filter_map(|h| percent_decode(h).rsplit('/').next().map(str::to_owned))
                    .filter(|name| seen.insert(name.clone()))
                    .collect()
            };
            // A multiget reads only the named files, not the whole collection.
            let list = match &query {
                crate::dav::DavReportQuery::CalendarMultiget(q) => {
                    named_items(&dir, *kind, &names_of(&q.hrefs))
                }
                crate::dav::DavReportQuery::AddressbookMultiget(q) => {
                    named_items(&dir, *kind, &names_of(&q.hrefs))
                }
                _ => items(&dir, *kind),
            };
            let Some(list) = list else {
                return plain(StatusCode::INSUFFICIENT_STORAGE.into_response());
            };
            let base = format!("/dav/{}/{owner}/{name}/", kind.dir());
            let all = || list.iter().map(|i| i.name.clone()).collect::<Vec<_>>();
            let matching = |keep: &dyn Fn(&str) -> bool| {
                list.iter()
                    .filter(|i| keep(&String::from_utf8_lossy(&i.bytes)))
                    .map(|i| i.name.clone())
                    .collect::<Vec<_>>()
            };
            let (wanted, with_data, sync) = match &query {
                crate::dav::DavReportQuery::CalendarMultiget(q) => {
                    (names_of(&q.hrefs), true, false)
                }
                crate::dav::DavReportQuery::AddressbookMultiget(q) => {
                    (names_of(&q.hrefs), true, false)
                }
                crate::dav::DavReportQuery::CalendarQuery(q) => match &q.comp_filter {
                    Some(filter) => (matching(&|ics| filter.matches(ics)), true, false),
                    None => (all(), true, false),
                },
                crate::dav::DavReportQuery::AddressbookQuery(q) => {
                    (matching(&|vcf| q.matches(vcf)), true, false)
                }
                crate::dav::DavReportQuery::SyncCollection(q) => {
                    let current = format!("{SYNC_PREFIX}{}", ctag(&list));
                    let legacy = read_legacy_state(&dir);
                    match sync_changes(q.sync_token.as_deref(), &current, legacy.as_ref(), &list) {
                        Some(names) => (names, false, true),
                        None => return plain(invalid_sync_token()),
                    }
                }
                // Answered above.
                crate::dav::DavReportQuery::FreeBusyQuery(_) => (Vec::new(), false, false),
            };
            let mut responses: Vec<String> = Vec::new();
            for name in wanted {
                // `list` is sorted by name.
                match list
                    .binary_search_by(|i| i.name.as_str().cmp(&name))
                    .ok()
                    .map(|at| &list[at])
                {
                    Some(item) => responses.push(prop_response(&format!("{base}{}", item.name), &item_props(*kind, item, with_data))),
                    None => responses.push(format!(
                        "<d:response><d:href>{}</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>\n",
                        xml_escape(&format!("{base}{name}"))
                    )),
                }
            }
            if sync {
                let body = format!(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<d:multistatus xmlns:d=\"DAV:\" \
xmlns:c=\"urn:ietf:params:xml:ns:caldav\" xmlns:card=\"urn:ietf:params:xml:ns:carddav\" \
xmlns:cs=\"http://calendarserver.org/ns/\">\n{}<d:sync-token>{SYNC_PREFIX}{}</d:sync-token>\n</d:multistatus>\n",
                    responses.concat(),
                    ctag(&list)
                );
                return (dav_response(StatusCode::MULTI_STATUS, body), None);
            }
            plain(multistatus(&responses))
        }
        ("GET" | "HEAD", Target::Item(kind, owner, name, item)) => {
            if access(state, user, owner, *kind, name).is_none() {
                return plain(StatusCode::FORBIDDEN.into_response());
            }
            let dir = state.collection_dir(owner, *kind, name);
            plain(match std::fs::read(dir.join(item)) {
                Ok(bytes) => {
                    let etag = item_etag(&dir, item, &bytes);
                    let mut response = bytes.into_response();
                    let h = response.headers_mut();
                    h.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static(kind.content_type()),
                    );
                    if let Ok(value) = HeaderValue::from_str(&etag) {
                        h.insert(header::ETAG, value);
                    }
                    response
                }
                Err(_) => StatusCode::NOT_FOUND.into_response(),
            })
        }
        ("PUT", Target::Item(kind, owner, name, item)) => {
            if access(state, user, owner, *kind, name) != Some(true) {
                return plain(StatusCode::FORBIDDEN.into_response());
            }
            if !has_extension(item, kind.extension()) {
                return plain(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response());
            }
            let marker = match kind {
                Kind::Calendar => "BEGIN:VCALENDAR",
                Kind::Contacts => "BEGIN:VCARD",
            };
            if !String::from_utf8_lossy(body)
                .trim_start()
                .starts_with(marker)
            {
                return plain(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response());
            }
            let dir = state.collection_dir(owner, *kind, name);
            if !dir.is_dir() {
                return plain(StatusCode::CONFLICT.into_response());
            }
            let Ok(_lock) = lock_collection(&dir) else {
                return plain(StatusCode::INTERNAL_SERVER_ERROR.into_response());
            };
            let path = dir.join(item);
            let legacy = read_legacy_state(&dir);
            let old_bytes = std::fs::read(&path).ok();
            let current = old_bytes
                .as_ref()
                .map(|b| served_etag(legacy.as_ref(), item, b).0);
            let header_value = |name: &str| {
                headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
            };
            if header_value("if-none-match") == Some("*") && current.is_some() {
                return plain(StatusCode::PRECONDITION_FAILED.into_response());
            }
            if let Some(expected) = header_value("if-match")
                && !etag_matches(expected, current.as_deref())
            {
                return plain(StatusCode::PRECONDITION_FAILED.into_response());
            }
            let old_len = old_bytes.as_ref().map(|b| b.len() as u64);
            if !Usage::of(&dir, kind.extension()).admit(old_len, body.len()) {
                return plain(StatusCode::INSUFFICIENT_STORAGE.into_response());
            }
            if write_atomic(&dir, item, body).is_err() {
                return plain(StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
            let change = capture_change.then(|| {
                (
                    old_bytes.and_then(|b| String::from_utf8(b).ok()),
                    std::str::from_utf8(body).ok().map(str::to_owned),
                )
            });
            let mut response = if current.is_some() {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::CREATED
            }
            .into_response();
            if let Ok(value) = HeaderValue::from_str(&served_etag(legacy.as_ref(), item, body).0) {
                response.headers_mut().insert(header::ETAG, value);
            }
            (response, change)
        }
        ("DELETE", Target::Item(kind, owner, name, item)) => {
            if access(state, user, owner, *kind, name) != Some(true) {
                return plain(StatusCode::FORBIDDEN.into_response());
            }
            let dir = state.collection_dir(owner, *kind, name);
            if !dir.is_dir() {
                return plain(StatusCode::NOT_FOUND.into_response());
            }
            let Ok(_lock) = lock_collection(&dir) else {
                return plain(StatusCode::INTERNAL_SERVER_ERROR.into_response());
            };
            let path = dir.join(item);
            let old_bytes = std::fs::read(&path).ok();
            if let Some(expected) = headers.get("if-match").and_then(|v| v.to_str().ok()) {
                let current = old_bytes.as_ref().map(|b| item_etag(&dir, item, b));
                if !etag_matches(expected, current.as_deref()) {
                    return plain(StatusCode::PRECONDITION_FAILED.into_response());
                }
            }
            match std::fs::remove_file(path) {
                Ok(()) => (
                    StatusCode::NO_CONTENT.into_response(),
                    capture_change
                        .then(|| (old_bytes.and_then(|b| String::from_utf8(b).ok()), None)),
                ),
                Err(_) => plain(StatusCode::NOT_FOUND.into_response()),
            }
        }
        ("MKCALENDAR" | "MKCOL", Target::Collection(kind, owner, name)) => {
            if owner != user {
                return plain(StatusCode::FORBIDDEN.into_response());
            }
            if collections(state, user, *kind).len() >= MAX_COLLECTIONS {
                return plain(StatusCode::INSUFFICIENT_STORAGE.into_response());
            }
            let dir = state.collection_dir(owner, *kind, name);
            if dir.exists() {
                return plain(StatusCode::METHOD_NOT_ALLOWED.into_response());
            }
            plain(match std::fs::create_dir_all(dir) {
                Ok(()) => StatusCode::CREATED.into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            })
        }
        ("DELETE", Target::Collection(kind, owner, name)) => {
            if owner != user || name == "default" {
                return plain(StatusCode::FORBIDDEN.into_response());
            }
            plain(
                match std::fs::remove_dir_all(state.collection_dir(owner, *kind, name)) {
                    Ok(()) => StatusCode::NO_CONTENT.into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                },
            )
        }
        _ => plain(StatusCode::METHOD_NOT_ALLOWED.into_response()),
    }
}

/// Longest range a free-busy-query covers; a longer one is cut there.
const MAX_FREE_BUSY_DAYS: i64 = 366;

/// CALDAV:free-busy-query (RFC 4791 7.10) on the calendar `dir`: its busy
/// time in the range as one VFREEBUSY (200 text/calendar, no multistatus).
fn free_busy_report(dir: &Path, range: &crate::dav::TimeRangeFilter) -> Response {
    let at = |v: &Option<String>| {
        v.as_deref()
            .filter(|v| v.trim().ends_with('Z'))
            .and_then(|v| crate::ical_tz::instant(v, None))
    };
    let Some(from) = at(&range.start) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let longest = jiff::SignedDuration::from_hours(24 * MAX_FREE_BUSY_DAYS);
    let Ok(cap) = from.checked_add(longest) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let to = at(&range.end).map_or(cap, |end| end.min(cap));
    if to <= from {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(list) = items(dir, Kind::Calendar) else {
        return StatusCode::INSUFFICIENT_STORAGE.into_response();
    };
    let texts: Vec<String> = list
        .iter()
        .map(|i| String::from_utf8_lossy(&i.bytes).into_owned())
        .collect();
    let busy = crate::freebusy::texts_busy(texts.iter().map(String::as_str), from, to, None);
    let mut response =
        crate::freebusy::vfreebusy(&busy, from, to, jiff::Timestamp::now()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(Kind::Calendar.content_type()),
    );
    response
}

/// The client mails invitations itself: its User-Agent contains one of `agents`.
fn schedules_itself(agents: &[String], headers: &HeaderMap) -> bool {
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    agents.iter().any(|a| agent.contains(a.as_str()))
}

/// The owner's own calendar item a PUT / DELETE changes, when sending is on
/// and the client does not mail invitations itself (`ITIP_CLIENT_AGENTS`).
fn scheduled_item(
    state: &DavState,
    user: &str,
    method: &Method,
    target: &Target,
    headers: &HeaderMap,
) -> Option<PathBuf> {
    let Target::Item(Kind::Calendar, owner, collection, item) = target else {
        return None;
    };
    (owner == user
        && (*method == Method::PUT || *method == Method::DELETE)
        && !schedules_itself(&state.client_agents, headers)
        && state.submit.get().is_some())
    .then(|| {
        state
            .collection_dir(owner, Kind::Calendar, collection)
            .join(item)
    })
}

/// iMIP for the user's change, as organiser or attendee, of the item at `path` (see
/// [`crate::itip::plan`]), sent through submission like any mail of the user
/// after the DAV response. Best effort: a refused send is logged (and traced
/// by submission) and never fails the DAV request.
fn schedule(
    state: &DavState,
    user: &str,
    grant: crate::smtp_auth::SmtpAuthGrant,
    path: &Path,
    old: Option<&str>,
    new: Option<&str>,
) {
    if let Some(submit) = state.submit.get().cloned() {
        send_scheduling(submit, &state.root, user, Arc::new(grant), path, old, new);
    }
}

/// [`schedule`] with the given submission services: also for the web
/// client's calendar ([`crate::pim`]).
pub(crate) fn send_scheduling(
    (services, runtime): (crate::submit::SubmitServices, tokio::runtime::Handle),
    root: &Path,
    user: &str,
    grant: Arc<crate::smtp_auth::SmtpAuthGrant>,
    path: &Path,
    old: Option<&str>,
    new: Option<&str>,
) {
    let owns = |address: &str| {
        address == user || matches!(services.directory.may_send_as(address, user), Ok(true))
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mails = plan_change(root, user, path, old, new, now, owns);
    if mails.is_empty() {
        return;
    }
    let user = user.to_owned();
    let handle = runtime.clone();
    drop(handle.spawn_blocking(move || {
        for mail in mails {
            let message =
                crate::itip::compose(&mail.from, &mail.recipients, mail.method, &mail.ics, now);
            let sent = send_with_retry(ITIP_RETRY_DELAY, || {
                services.submit_as(
                    runtime.clone(),
                    grant.clone(),
                    &mail.from,
                    &mail.recipients,
                    &message,
                )
            });
            if let Err(failure) = sent {
                eprintln!(
                    "dav: iTIP {} for {user} not sent: {} {} {}",
                    mail.method.as_str(),
                    failure.code,
                    failure.status,
                    failure.text
                );
            }
        }
    }));
}

/// [`crate::itip::plan`] for the item at `path`. Clients move an event as a
/// PUT into the new calendar, then a DELETE from the old one: neither is a
/// new invitation or a cancellation while another copy of the UID exists.
fn plan_change(
    root: &Path,
    user: &str,
    path: &Path,
    old: Option<&str>,
    new: Option<&str>,
    now: u64,
    owns: impl Fn(&str) -> bool,
) -> Vec<crate::itip::Outgoing> {
    let mails = crate::itip::plan(old, new, now, &owns);
    if mails.is_empty() {
        return mails;
    }
    match (old, new) {
        (None, Some(new)) => match crate::itip::other_copy(root, user, new, path) {
            Some(copy) => crate::itip::plan(Some(&copy), Some(new), now, &owns),
            None => mails,
        },
        (Some(old), None) if crate::itip::other_copy(root, user, old, path).is_some() => Vec::new(),
        _ => mails,
    }
}

/// A temporary refusal (scanner down, service busy) is retried once.
const ITIP_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(30);

fn send_with_retry(
    delay: std::time::Duration,
    mut send: impl FnMut() -> Result<(), crate::lmtp::Failure>,
) -> Result<(), crate::lmtp::Failure> {
    match send() {
        Err(failure) if (400..500).contains(&failure.code) => {
            std::thread::sleep(delay);
            send()
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collection_caps_bound_writes_and_reads() {
        let mut full = Usage {
            items: MAX_ITEMS,
            ..Default::default()
        };
        assert!(!full.admit(None, 1), "no new item past MAX_ITEMS");
        assert!(full.admit(Some(10), 20), "edits still fit");
        let mut usage = Usage {
            items: 1,
            bytes: MAX_COLLECTION_BYTES - 10,
            ..Default::default()
        };
        assert!(!usage.admit(None, MAX_ITEM_BYTES + 1), "item too big");
        assert!(!usage.admit(None, 11), "collection would overflow");
        assert!(usage.admit(None, 10));
        assert_eq!(usage.items, 2);
        let mut over = Usage {
            items: 1,
            bytes: MAX_COLLECTION_BYTES + 500,
            ..Default::default()
        };
        assert!(
            over.admit(Some(100), 50),
            "an over-cap collection may shrink"
        );
        assert!(!over.admit(Some(50), 60), "but not grow");
        let mut shared = Usage {
            rest: MAX_USER_BYTES - 10,
            ..Default::default()
        };
        assert!(!shared.admit(None, 11), "the owner's total would overflow");
        assert!(shared.admit(None, 10));

        // The owner's other collections of both kinds count.
        let owner = tempfile::tempdir().unwrap();
        for (dir, file) in [
            ("calendars/a", "1.ics"),
            ("calendars/b", "2.ics"),
            ("addressbooks/c", "3.vcf"),
        ] {
            std::fs::create_dir_all(owner.path().join(dir)).unwrap();
            std::fs::write(owner.path().join(dir).join(file), "12345").unwrap();
        }
        // Share lists, sync state and files beside the collections do not.
        for sidecar in [
            "calendars/.legacy-shares.json",
            "calendars/b/.legacy.json",
            "calendars/b/notes.txt",
            "addressbooks/c/.shares.json",
        ] {
            std::fs::write(owner.path().join(sidecar), "1234567").unwrap();
        }
        let usage = Usage::of(&owner.path().join("calendars/a"), "ics");
        assert_eq!((usage.bytes, usage.rest), (5, 10));
        assert_eq!(owner_bytes(Path::new("calendars/a")), 0);

        // Reads list everything or refuse: never a partial listing.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("b.ics"), "BEGIN:VCALENDAR").unwrap();
        std::fs::write(dir.path().join("a.ics"), "BEGIN:VCALENDAR").unwrap();
        let names = |list: Vec<Item>| list.into_iter().map(|i| i.name).collect::<Vec<_>>();
        assert_eq!(
            names(items(dir.path(), Kind::Calendar).unwrap()),
            ["a.ics", "b.ics"]
        );
        std::fs::File::create(dir.path().join("big.ics"))
            .unwrap()
            .set_len(MAX_COLLECTION_BYTES + 1)
            .unwrap();
        assert!(items(dir.path(), Kind::Calendar).is_none());
        assert!(!Usage::of(dir.path(), "ics").readable());
        std::fs::remove_file(dir.path().join("b.ics")).unwrap();
        let usage = Usage::of(dir.path(), "ics");
        assert_eq!(
            (usage.items, usage.bytes),
            (2, MAX_COLLECTION_BYTES + 1 + 15)
        );
    }

    #[test]
    fn items_need_a_dotted_extension() {
        for (name, ok) in [
            ("a.ics", true),
            ("analytics", false),
            ("item_ics", false),
            (".ics", false),
            ("a.vcf", false),
        ] {
            assert_eq!(has_extension(name, "ics"), ok, "{name}");
            assert_eq!(has_extension(name, ".ics"), ok, "{name}");
        }
    }

    #[test]
    fn client_agents_list_and_retry() {
        let default = client_agents(None);
        assert_eq!(default, ["thunderbird", "evolution", "em client"]);
        assert_eq!(client_agents(Some(" ")), default);
        assert!(client_agents(Some("None")).is_empty());
        assert_eq!(client_agents(Some("Foo, ,BAR")), ["foo", "bar"]);

        let mut headers = HeaderMap::new();
        assert!(!schedules_itself(&default, &headers));
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static("Mozilla/5.0 Thunderbird/128.0"),
        );
        assert!(schedules_itself(&default, &headers));
        assert!(
            !schedules_itself(&[], &headers),
            "none: the server schedules"
        );
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static("iOS/17.0 (21A329) dataaccessd/1.0"),
        );
        assert!(!schedules_itself(&default, &headers));

        let temporary = || -> Result<(), crate::lmtp::Failure> {
            Err(crate::lmtp::Failure::temporary("4.3.0", "scanner down"))
        };
        let mut calls = 0;
        let sent = send_with_retry(std::time::Duration::ZERO, || {
            calls += 1;
            if calls == 1 { temporary() } else { Ok(()) }
        });
        assert!(sent.is_ok());
        assert_eq!(calls, 2);
        let mut calls = 0;
        let refused = send_with_retry(std::time::Duration::ZERO, || {
            calls += 1;
            Err(crate::lmtp::Failure::new(554, "5.7.1", "limit"))
        });
        assert_eq!(refused.unwrap_err().code, 554);
        assert_eq!(calls, 1, "a permanent refusal is not retried");
    }

    #[test]
    fn moving_an_event_between_calendars_sends_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("ann@x.test/calendars");
        let (work, private) = (home.join("work"), home.join("private"));
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&private).unwrap();
        let event = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:m-1\r\nDTSTART:20990101T100000Z\r\n\
SUMMARY:Plan\r\nORGANIZER:mailto:ann@x.test\r\nATTENDEE:mailto:bob@y.test\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n";
        let owns = |a: &str| a == "ann@x.test";
        let (old_path, new_path) = (work.join("m-1.ics"), private.join("copy.ics"));
        std::fs::write(&old_path, event).unwrap();
        // A new event elsewhere is an invitation.
        let fresh = event.replace("UID:m-1", "UID:m-2");
        let sent = plan_change(
            dir.path(),
            "ann@x.test",
            &new_path,
            None,
            Some(&fresh),
            0,
            owns,
        );
        assert_eq!(sent.len(), 1);
        // PUT of the same UID into another calendar: the old copy is the old
        // version, unchanged, so nothing is sent.
        std::fs::write(&new_path, event).unwrap();
        let put = plan_change(
            dir.path(),
            "ann@x.test",
            &new_path,
            None,
            Some(event),
            0,
            owns,
        );
        assert!(put.is_empty(), "{put:?}");
        // DELETE of the old copy while the new one exists: no CANCEL.
        std::fs::remove_file(&old_path).unwrap();
        let delete = plan_change(
            dir.path(),
            "ann@x.test",
            &old_path,
            Some(event),
            None,
            0,
            owns,
        );
        assert!(delete.is_empty(), "{delete:?}");
        // Deleting the last copy cancels.
        std::fs::remove_file(&new_path).unwrap();
        let last = plan_change(
            dir.path(),
            "ann@x.test",
            &new_path,
            Some(event),
            None,
            0,
            owns,
        );
        assert_eq!(last[0].method, crate::itip::Method::Cancel);
    }

    #[test]
    fn paths_parse_and_reject_traversal() {
        assert_eq!(parse_target("/dav/"), Some(Target::Root));
        assert_eq!(
            parse_target("/dav/calendars/Ann@Example.test/default/e1.ics"),
            Some(Target::Item(
                Kind::Calendar,
                "ann@example.test".into(),
                "default".into(),
                "e1.ics".into()
            ))
        );
        assert_eq!(parse_target("/dav/calendars/ann@x.test/../../etc"), None);
        assert_eq!(parse_target("/dav/calendars/ann@x.test/%2e%2e/x.ics"), None);
        assert_eq!(parse_target("/dav/other/ann@x.test"), None);
    }

    fn state(dir: &Path) -> DavState {
        DavState::new(
            dir.to_path_buf(),
            SmtpAuthenticator::new("postgres://u:p@127.0.0.1:1/x", Default::default()).unwrap(),
            crate::submit::default_throttle(),
        )
    }

    #[test]
    fn put_get_etag_and_shares() {
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path());
        let headers = HeaderMap::new();
        let event = Bytes::from_static(
            b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        );
        let item = Target::Item(
            Kind::Calendar,
            "ann@x.test".into(),
            "default".into(),
            "1.ics".into(),
        );
        // The default collection appears on first listing.
        let home = Target::Home(Kind::Calendar, "ann@x.test".into());
        let mut depth = HeaderMap::new();
        depth.insert("depth", HeaderValue::from_static("1"));
        assert_eq!(
            dispatch(
                &state,
                "ann@x.test",
                &Method::from_bytes(b"PROPFIND").unwrap(),
                &home,
                &depth,
                &Bytes::new()
            )
            .status(),
            StatusCode::MULTI_STATUS
        );
        assert_eq!(
            dispatch(&state, "ann@x.test", &Method::PUT, &item, &headers, &event).status(),
            StatusCode::CREATED
        );
        let mut if_none = HeaderMap::new();
        if_none.insert("if-none-match", HeaderValue::from_static("*"));
        assert_eq!(
            dispatch(&state, "ann@x.test", &Method::PUT, &item, &if_none, &event).status(),
            StatusCode::PRECONDITION_FAILED
        );
        let got = dispatch(
            &state,
            "ann@x.test",
            &Method::GET,
            &item,
            &headers,
            &Bytes::new(),
        );
        assert_eq!(got.status(), StatusCode::OK);
        assert_eq!(got.headers()[header::ETAG], etag_of(&event).as_str());
        // Bob cannot read Ann's calendar until it is shared read-only.
        assert_eq!(
            dispatch(
                &state,
                "bob@x.test",
                &Method::GET,
                &item,
                &headers,
                &Bytes::new()
            )
            .status(),
            StatusCode::FORBIDDEN
        );
        set_shares(
            dir.path(),
            "ann@x.test",
            Kind::Calendar,
            "default",
            &[Share {
                address: "bob@x.test".into(),
                write: false,
            }],
        )
        .unwrap();
        assert_eq!(
            dispatch(
                &state,
                "bob@x.test",
                &Method::GET,
                &item,
                &headers,
                &Bytes::new()
            )
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            dispatch(&state, "bob@x.test", &Method::PUT, &item, &headers, &event).status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            shared_with(&state, "bob@x.test", Kind::Calendar),
            vec![("ann@x.test".to_owned(), "default".to_owned(), false)]
        );
        let bad = Bytes::from_static(b"not a calendar");
        let other = Target::Item(
            Kind::Calendar,
            "ann@x.test".into(),
            "default".into(),
            "2.ics".into(),
        );
        assert_eq!(
            dispatch(&state, "ann@x.test", &Method::PUT, &other, &headers, &bad).status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(
            dispatch(
                &state,
                "ann@x.test",
                &Method::DELETE,
                &item,
                &headers,
                &Bytes::new()
            )
            .status(),
            StatusCode::NO_CONTENT
        );
    }

    #[test]
    fn an_over_limit_collection_fails_alone() {
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path());
        let ann = |name: &str| state.collection_dir("ann@x.test", Kind::Calendar, name);
        for name in ["default", "big"] {
            std::fs::create_dir_all(ann(name)).unwrap();
            std::fs::write(ann(name).join("a.ics"), "BEGIN:VCALENDAR").unwrap();
        }
        std::fs::File::create(ann("big").join("huge.ics"))
            .unwrap()
            .set_len(MAX_ITEM_BYTES as u64 + 1)
            .unwrap();
        let propfind = Method::from_bytes(b"PROPFIND").unwrap();
        let mut depth = HeaderMap::new();
        depth.insert("depth", HeaderValue::from_static("1"));
        let home = Target::Home(Kind::Calendar, "ann@x.test".into());
        let response = dispatch(
            &state,
            "ann@x.test",
            &propfind,
            &home,
            &depth,
            &Bytes::new(),
        );
        assert_eq!(response.status(), StatusCode::MULTI_STATUS);
        let body = body_text(response);
        assert_eq!(body.matches("<cs:getctag>").count(), 1, "{body}");
        assert_eq!(
            body.matches("507 Insufficient Storage").count(),
            1,
            "{body}"
        );
        let big = Target::Collection(Kind::Calendar, "ann@x.test".into(), "big".into());
        let response = dispatch(&state, "ann@x.test", &propfind, &big, &depth, &Bytes::new());
        assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
    }

    fn body_text(response: Response) -> String {
        let bytes = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(axum::body::to_bytes(response.into_body(), usize::MAX))
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[test]
    fn imported_collections_keep_legacy_etags_and_sync_token() {
        let root = tempfile::tempdir().unwrap();
        // What `rmail-import import-legacy` writes for a legacy calendar.
        let dir = root.path().join("ann@x.test/calendars/work");
        std::fs::create_dir_all(&dir).unwrap();
        let e1 = b"BEGIN:VCALENDAR\r\nUID:1\r\nEND:VCALENDAR\r\n";
        let e2 = b"BEGIN:VCALENDAR\r\nUID:2\r\nEND:VCALENDAR\r\n";
        std::fs::write(dir.join("e1.ics"), e1).unwrap();
        std::fs::write(dir.join("e2.ics"), e2).unwrap();
        let item = |data: &[u8], etag: &str| LegacyItem {
            hash: content_etag(data),
            etag: etag.to_owned(),
        };
        write_legacy_state(
            &dir,
            &LegacyState {
                sync_token: 5,
                floor: 0,
                items: [
                    ("e1.ics".to_owned(), item(e1, "\"abc123\"")),
                    ("e2.ics".to_owned(), item(e2, "\"def456\"")),
                ]
                .into_iter()
                .collect(),
                changes: vec![(4, "gone.ics".to_owned()), (3, "e1.ics".to_owned())],
            },
        )
        .unwrap();
        let state = state(root.path());
        let user = "ann@x.test";
        let none = HeaderMap::new();
        let item = Target::Item(Kind::Calendar, user.into(), "work".into(), "e1.ics".into());
        let collection = Target::Collection(Kind::Calendar, user.into(), "work".into());
        let report = Method::from_bytes(b"REPORT").unwrap();
        let sync = |token: &str| {
            let body = format!(
                "<?xml version=\"1.0\"?><d:sync-collection xmlns:d=\"DAV:\"><d:sync-token>{token}</d:sync-token>\
<d:sync-level>1</d:sync-level><d:prop><d:getetag/></d:prop></d:sync-collection>"
            );
            dispatch(
                &state,
                user,
                &report,
                &collection,
                &none,
                &Bytes::from(body),
            )
        };

        // The legacy ETag is served for unchanged items.
        let got = dispatch(&state, user, &Method::GET, &item, &none, &Bytes::new());
        assert_eq!(got.headers()[header::ETAG], "\"abc123\"");
        let mut depth = HeaderMap::new();
        depth.insert("depth", HeaderValue::from_static("1"));
        let listing = body_text(dispatch(
            &state,
            user,
            &Method::from_bytes(b"PROPFIND").unwrap(),
            &collection,
            &depth,
            &Bytes::new(),
        ));
        assert!(listing.contains("&quot;def456&quot;"), "{listing}");

        // The client's last legacy token: nothing to fetch, only a new token.
        let current = body_text(sync("http://old.example/ns/sync/5"));
        assert!(!current.contains("<d:response>"), "{current}");
        assert!(current.contains(SYNC_PREFIX), "{current}");
        // An older legacy token gets only the logged changes.
        let older = body_text(sync("http://old.example/ns/sync/4"));
        assert!(
            older.contains("gone.ics</d:href><d:status>HTTP/1.1 404"),
            "{older}"
        );
        assert!(
            !older.contains("e1.ics") && !older.contains("e2.ics"),
            "{older}"
        );
        assert!(body_text(sync("http://old.example/ns/sync/3")).contains("e1.ics"));
        // rmail's current token is incremental too; unknown tokens are refused.
        let token = format!(
            "{SYNC_PREFIX}{}",
            ctag(
                &items(
                    &state.collection_dir(user, Kind::Calendar, "work"),
                    Kind::Calendar
                )
                .unwrap()
            )
        );
        assert!(!body_text(sync(&token)).contains("<d:response>"));
        assert_eq!(sync("http://rmail/sync/0").status(), StatusCode::FORBIDDEN);
        assert_eq!(
            sync("http://old.example/ns/sync/6").status(),
            StatusCode::FORBIDDEN
        );

        // A change in rmail switches that item to rmail's ETag.
        let changed =
            Bytes::from_static(b"BEGIN:VCALENDAR\r\nUID:1\r\nSUMMARY:new\r\nEND:VCALENDAR\r\n");
        let mut if_match = HeaderMap::new();
        if_match.insert("if-match", HeaderValue::from_static("\"abc123\""));
        let put = dispatch(&state, user, &Method::PUT, &item, &if_match, &changed);
        assert_eq!(put.status(), StatusCode::NO_CONTENT);
        assert_eq!(put.headers()[header::ETAG], etag_of(&changed).as_str());
        let got = dispatch(&state, user, &Method::GET, &item, &none, &Bytes::new());
        assert_eq!(got.headers()[header::ETAG], etag_of(&changed).as_str());
        // The legacy token no longer describes the collection.
        assert_eq!(
            sync("http://old.example/ns/sync/5").status(),
            StatusCode::FORBIDDEN
        );
        // A collection that does not exist (an old share URL) is not "empty".
        let missing = Target::Collection(Kind::Calendar, user.into(), "shared-cal".into());
        let body = Bytes::from_static(b"<?xml version=\"1.0\"?><d:sync-collection xmlns:d=\"DAV:\"><d:sync-token/><d:prop><d:getetag/></d:prop></d:sync-collection>");
        let got = dispatch(&state, user, &report, &missing, &none, &body);
        assert_eq!(got.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn multiget_reads_only_the_named_items() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("ann@x.test/calendars/work");
        std::fs::create_dir_all(&dir).unwrap();
        let e1 = b"BEGIN:VCALENDAR\r\nUID:1\r\nEND:VCALENDAR\r\n";
        std::fs::write(dir.join("e1.ics"), e1).unwrap();
        // An unread item over the limit must not fail a multiget of others.
        std::fs::write(dir.join("big.ics"), vec![b'x'; MAX_ITEM_BYTES + 1]).unwrap();
        let state = state(root.path());
        let user = "ann@x.test";
        let collection = Target::Collection(Kind::Calendar, user.into(), "work".into());
        let body = Bytes::from_static(
            b"<?xml version=\"1.0\"?><c:calendar-multiget xmlns:d=\"DAV:\" \
xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><d:prop><d:getetag/><c:calendar-data/></d:prop>\
<d:href>/dav/calendars/ann@x.test/work/e1.ics</d:href>\
<d:href>/dav/calendars/ann@x.test/work/missing.ics</d:href>\
<d:href>/dav/calendars/ann@x.test/work/e1.ics</d:href></c:calendar-multiget>",
        );
        let got = dispatch(
            &state,
            user,
            &Method::from_bytes(b"REPORT").unwrap(),
            &collection,
            &HeaderMap::new(),
            &body,
        );
        assert_eq!(got.status(), StatusCode::MULTI_STATUS);
        let text = body_text(got);
        assert!(text.contains("UID:1"), "{text}");
        assert!(text.contains(&xml_escape(&etag_of(e1))), "{text}");
        assert!(
            text.contains("missing.ics</d:href><d:status>HTTP/1.1 404"),
            "{text}"
        );
    }

    #[test]
    fn free_busy_query_answers_a_vfreebusy() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("ann@x.test/calendars/work");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a.ics"),
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\nSUMMARY:Private\r\n\
DTSTART:20261102T090000Z\r\nDTEND:20261102T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        )
        .unwrap();
        let state = state(root.path());
        let report = |user: &str, range: &str| {
            let body = format!(
                "<?xml version=\"1.0\"?><C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
<C:time-range {range}/></C:free-busy-query>"
            );
            dispatch(
                &state,
                user,
                &Method::from_bytes(b"REPORT").unwrap(),
                &Target::Collection(Kind::Calendar, "ann@x.test".into(), "work".into()),
                &HeaderMap::new(),
                &Bytes::from(body),
            )
        };
        let got = report(
            "ann@x.test",
            "start=\"20261102T000000Z\" end=\"20261103T000000Z\"",
        );
        assert_eq!(got.status(), StatusCode::OK);
        assert!(
            got.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/calendar")
        );
        let text = body_text(got);
        assert!(text.contains("BEGIN:VFREEBUSY"), "{text}");
        assert!(text.contains("DTSTART:20261102T000000Z\r\nDTEND:20261103T000000Z"));
        assert!(text.contains("FREEBUSY;FBTYPE=BUSY:20261102T090000Z/20261102T100000Z"));
        assert!(!text.contains("Private"));
        // No start, or an end before it: refused.
        assert_eq!(
            report("ann@x.test", "end=\"20261103T000000Z\"").status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            report(
                "ann@x.test",
                "start=\"20261103T000000Z\" end=\"20261102T000000Z\""
            )
            .status(),
            StatusCode::BAD_REQUEST
        );
        // Someone else's (unshared) calendar: forbidden.
        assert_eq!(
            report("bob@x.test", "start=\"20261102T000000Z\"").status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn old_client_urls_redirect_to_dav() {
        let cases = [
            ("GET", "/dav.php", 301, "/dav/"),
            (
                "GET",
                "/dav.php/principals/ann@x.test/",
                301,
                "/dav/principals/ann@x.test/",
            ),
            (
                "PROPFIND",
                "/dav.php/calendars/ann@x.test/work/",
                308,
                "/dav/calendars/ann@x.test/work/",
            ),
            (
                "PUT",
                "/dav.php/addressbooks/ann@x.test/default/b.vcf?x=1",
                308,
                "/dav/addressbooks/ann@x.test/default/b.vcf?x=1",
            ),
        ];
        for (method, uri, status, location) in cases {
            let response = redirect_to_dav(
                &Method::from_bytes(method.as_bytes()).unwrap(),
                &axum::http::Uri::from_static(uri),
                None,
            );
            assert_eq!(response.status().as_u16(), status, "{uri}");
            assert_eq!(response.headers()[header::LOCATION], location, "{uri}");
        }
        let other = redirect_to_dav(
            &Method::GET,
            &axum::http::Uri::from_static("/dav.php/other/x"),
            None,
        );
        assert_eq!(other.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn legacy_share_urls_map_to_the_owner_collection() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let path = |p: &str| legacy_share_path(root, p);
        assert_eq!(path("/dav.php/calendars/bob@x.test/ann-work/"), None);
        let shares: LegacyShares = [(
            "ann-work".to_owned(),
            ("ann@x.test".to_owned(), "work".to_owned()),
        )]
        .into_iter()
        .collect();
        write_legacy_shares(root, "bob@x.test", &shares).unwrap();
        for (old, new) in [
            (
                "/dav.php/calendars/bob@x.test/ann-work",
                "/calendars/ann@x.test/work",
            ),
            (
                "/dav.php/calendars/Bob%40x.test/ann-work/",
                "/calendars/ann@x.test/work/",
            ),
            (
                "/dav.php/calendars/bob@x.test/ann-work/e1.ics",
                "/calendars/ann@x.test/work/e1.ics",
            ),
        ] {
            assert_eq!(
                path(old),
                Some(("bob@x.test".to_owned(), new.to_owned())),
                "{old}"
            );
        }
        assert_eq!(path("/dav.php/calendars/bob@x.test/other/"), None);
        assert_eq!(path("/dav.php/calendars/carol@x.test/ann-work/"), None);
        assert_eq!(path("/dav.php/addressbooks/bob@x.test/ann-work/"), None);
        assert_eq!(path("/dav.php/calendars/bob@x.test/%2e%2e/"), None);
        let moved = redirect_to_dav(
            &Method::from_bytes(b"REPORT").unwrap(),
            &axum::http::Uri::from_static("/dav.php/calendars/bob@x.test/ann-work/"),
            path("/dav.php/calendars/bob@x.test/ann-work/").map(|(_, p)| p),
        );
        assert_eq!(moved.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            moved.headers()[header::LOCATION],
            "/dav/calendars/ann@x.test/work/"
        );
        // The sharee's own calendar of that name wins.
        std::fs::create_dir_all(root.join("bob@x.test/calendars/ann-work")).unwrap();
        assert_eq!(path("/dav.php/calendars/bob@x.test/ann-work/"), None);
    }

    #[tokio::test]
    async fn legacy_calendar_urls_ask_for_sign_in_first() {
        let dir = tempfile::tempdir().unwrap();
        let shares: LegacyShares = [(
            "ann-work".to_owned(),
            ("ann@x.test".to_owned(), "work".to_owned()),
        )]
        .into_iter()
        .collect();
        write_legacy_shares(dir.path(), "bob@x.test", &shares).unwrap();
        let state = Arc::new(state(dir.path()));
        let send = |method: &str, uri: &str, auth: Option<&'static str>| {
            let mut request = axum::http::Request::builder().method(method).uri(uri);
            if let Some(auth) = auth {
                request = request.header(header::AUTHORIZATION, auth);
            }
            legacy_redirect(
                State(state.clone()),
                request.body(axum::body::Body::empty()).unwrap(),
            )
        };
        // Shared or not, with no or invalid credentials: the same 401, not a
        // redirect the client would follow (and keep) without the share.
        for uri in [
            "/dav.php/calendars/bob@x.test/ann-work/",
            "/dav.php/calendars/bob@x.test/ann-work/e1.ics",
            "/dav.php/calendars/bob@x.test/other/",
        ] {
            for auth in [None, Some("Basic !!!")] {
                let response = send("PROPFIND", uri, auth).await;
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
                assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));
            }
        }
        // Other old URLs redirect without sign-in.
        for (uri, location) in [
            ("/dav.php/", "/dav/"),
            (
                "/dav.php/calendars/bob@x.test/",
                "/dav/calendars/bob@x.test/",
            ),
            (
                "/dav.php/principals/bob@x.test/",
                "/dav/principals/bob@x.test/",
            ),
        ] {
            let response = send("PROPFIND", uri, None).await;
            assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT, "{uri}");
            assert_eq!(response.headers()[header::LOCATION], location, "{uri}");
        }
    }

    #[test]
    fn startup_adds_missing_vtimezones_once() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("a@x.test/calendars/default");
        std::fs::create_dir_all(&dir).unwrap();
        let old = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\n\
DTSTART;TZID=Europe/Vienna:20261102T100000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        std::fs::write(dir.join("a.ics"), old).unwrap();
        let unknown = old.replace("Europe/Vienna", "Nowhere");
        std::fs::write(dir.join("b.ics"), &unknown).unwrap();
        assert_eq!(add_missing_vtimezones(root.path()), 1);
        let fixed = std::fs::read_to_string(dir.join("a.ics")).unwrap();
        assert_eq!(fixed.matches("BEGIN:VTIMEZONE").count(), 1);
        assert_eq!(std::fs::read_to_string(dir.join("b.ics")).unwrap(), unknown);
        assert_eq!(add_missing_vtimezones(root.path()), 0);
        // No temp files left behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
    }

    #[test]
    fn etag_matches_handles_wildcard_lists_and_weak_tags() {
        assert!(etag_matches("*", Some("\"abc\"")));
        assert!(!etag_matches("*", None));
        assert!(etag_matches("\"x\", W/\"abc\"", Some("\"abc\"")));
        assert!(etag_matches("\"abc\"", Some("W/\"abc\"")));
        assert!(!etag_matches("\"x\", \"y\"", Some("\"abc\"")));
    }
}
