//! Device setup: an Apple configuration profile (.mobileconfig) per mailbox,
//! fetched once through a short-lived link that a phone opens from a QR code,
//! plus the manual settings (and a QR of them) for Android.
//!
//! ```text
//! POST /api/v1/admin/mailboxes/{address}/device-setup  {"exchange":false,"app_password":false}  (admin, see mailbox_admin)
//! POST /api/v1/user/device-setup  {"exchange":false,"app_password":false,"current":".."}  (own mailbox, webmail session)
//! GET  /device-setup/{token}                           the profile, once, within 10 minutes
//! ```
//!
//! The profile has no password (the device asks for it). It is signed (CMS)
//! with the server's TLS certificate when one is configured, so iOS shows it
//! as "Verified"; if signing fails it is served unsigned ("Unverified"). With `"app_password": true` a new app
//! password (see `mailbox_admin`) is created and put into the profile's
//! password fields; it is in no reply, only in the one-time download. The
//! webmail must confirm that with the account password (`"current"`), like
//! a password change.
//! shortcut: a link that expires unused leaves its app password behind
//! (listed, revocable); delete it at expiry if that turns out to clutter. `exchange: false` gives IMAP + SMTP plus
//! CalDAV/CardDAV; `exchange: true` gives one ActiveSync account, which syncs
//! mail, contacts and calendar itself (both at once would duplicate them).
//! The token is 32 random bytes, bound to the rendered profile of one
//! mailbox; unknown, used and expired tokens get the same 404. Links live in
//! `rmail.device_setup_links` (migration 51), so restarts and other web
//! instances keep them: only the token's SHA-256 is stored, and the profile
//! is sealed (ChaCha20-Poly1305) with a key derived from the token itself, so
//! the database and its backups never hold a readable profile or app password.
//! Without a database (tests) they are kept in memory, sealed the same way.
// Errors are finished HTTP responses, as in webmail.rs.
#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::dav::xml_escape;
use crate::rmail_http::HttpSettings;
use crate::user_quarantine::UserQuarantineState;

/// How long a download link works.
pub const TOKEN_TTL: Duration = Duration::from_secs(10 * 60);
/// Unused links kept at once; more are refused until some expire.
const MAX_PENDING: usize = 1024;
/// Unused links one mailbox may keep open at once.
const MAX_PENDING_PER_OWNER: usize = 16;
const MAX_NAME_CHARS: usize = 200;

#[derive(Default, Deserialize)]
pub(crate) struct SetupRequest {
    /// ActiveSync account instead of IMAP/SMTP + CalDAV/CardDAV.
    #[serde(default)]
    pub exchange: bool,
    /// Create an app password and embed it in the profile.
    #[serde(default)]
    pub app_password: bool,
    /// The account password, which the webmail needs for `app_password`.
    #[serde(default)]
    pub current: Option<String>,
}

impl SetupRequest {
    /// An empty body means the defaults.
    pub(crate) fn parse(body: &[u8]) -> Result<Self, Response> {
        if body.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self::default());
        }
        serde_json::from_slice(body).map_err(|_| reply(StatusCode::BAD_REQUEST, "invalid request"))
    }
}

struct Pending {
    owner: String,
    sealed: Vec<u8>,
    expires: Instant,
}

pub struct DeviceSetup {
    settings: Arc<HttpSettings>,
    /// Public web origin, e.g. `https://mail.example.com` (see `WEBAUTHN_ORIGIN`).
    origin: String,
    pending: Mutex<HashMap<String, Pending>>,
    users: Option<Arc<UserQuarantineState>>,
    /// App passwords for the webmail's `app_password` requests.
    pool: Option<sqlx::PgPool>,
    /// The TLS certificate and key that sign downloaded profiles.
    signing: Option<rmail_config::TlsFiles>,
}

impl DeviceSetup {
    /// `origin` is where phones reach this server's web endpoints (download
    /// link, CalDAV/CardDAV, ActiveSync); mail servers use `settings.hostname`.
    pub fn new(settings: HttpSettings, origin: &str) -> Self {
        Self {
            settings: Arc::new(settings),
            origin: origin.trim().trim_end_matches('/').to_owned(),
            pending: Mutex::new(HashMap::new()),
            users: None,
            pool: None,
            signing: None,
        }
    }

    /// Sign downloaded profiles with this TLS certificate (`TLS_CERT_FILE`).
    pub fn with_signing(mut self, files: Option<rmail_config::TlsFiles>) -> Self {
        self.signing = files;
        self
    }

    /// Webmail sessions for `POST /api/v1/user/device-setup`.
    pub fn with_sessions(mut self, users: Arc<UserQuarantineState>) -> Self {
        self.users = Some(users);
        self
    }

    /// The database for app passwords made by `POST /api/v1/user/device-setup`.
    pub fn with_pool(mut self, pool: sqlx::PgPool) -> Self {
        self.pool = Some(pool);
        self
    }

    /// The public download and the signed-in user's own setup.
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/device-setup/{token}", get(download))
            .route("/api/v1/user/device-setup", post(user_setup))
            .layer(axum::extract::DefaultBodyLimit::max(4096))
            .with_state(self)
    }

    /// Render the profile for `address`, store it under a new token and
    /// return the link, its QR code and the manual settings.
    pub(crate) async fn create(
        &self,
        address: &str,
        name: Option<&str>,
        exchange: bool,
    ) -> Result<Value, Response> {
        self.create_at(address, name, exchange, None, Instant::now())
            .await
    }

    /// [`Self::create`] with a new app password of `address` in the profile.
    /// The reply names it (`app_password: {id, name}`) but never carries the
    /// plaintext; if the link cannot be made, the app password is deleted.
    pub(crate) async fn create_with_app_password(
        &self,
        pool: &sqlx::PgPool,
        address: &str,
        name: Option<&str>,
        exchange: bool,
    ) -> Result<Value, Response> {
        let label = if exchange {
            "iPhone/iPad profile (ActiveSync)"
        } else {
            "iPhone/iPad profile"
        };
        let (id, label, password) =
            crate::mailbox_admin::app_password_add(pool, address, label).await?;
        match self
            .create_at(address, name, exchange, Some(&password), Instant::now())
            .await
        {
            Ok(mut value) => {
                value["app_password"] = json!({ "id": id, "name": label });
                Ok(value)
            }
            Err(response) => {
                let _ = crate::mailbox_admin::app_password_revoke(pool, address, id).await;
                Err(response)
            }
        }
    }

    async fn create_at(
        &self,
        address: &str,
        name: Option<&str>,
        exchange: bool,
        password: Option<&str>,
        now: Instant,
    ) -> Result<Value, Response> {
        let profile = self.profile(address, name, exchange, password)?;
        let token = crate::util::random_hex(32)
            .ok_or_else(|| reply(StatusCode::SERVICE_UNAVAILABLE, "no randomness"))?;
        let unavailable = || reply(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        let sealed = seal(&token, &profile).ok_or_else(unavailable)?;
        let owner = address.to_ascii_lowercase();
        let stored = match &self.pool {
            Some(pool) => store_link(pool, &token, &owner, &sealed)
                .await
                .map_err(|_| unavailable())?,
            None => {
                let mut pending = self.pending.lock().map_err(|_| unavailable())?;
                pending.retain(|_, entry| entry.expires > now);
                let own = pending
                    .values()
                    .filter(|entry| entry.owner == owner)
                    .count();
                let room = pending.len() < MAX_PENDING && own < MAX_PENDING_PER_OWNER;
                if room {
                    let expires = now + TOKEN_TTL;
                    pending.insert(
                        token_key(&token),
                        Pending {
                            owner,
                            sealed,
                            expires,
                        },
                    );
                }
                room
            }
        };
        if !stored {
            return Err(reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many open setup links, try again in a few minutes",
            ));
        }
        let path = format!("/device-setup/{token}");
        let url = format!("{}{path}", self.origin);
        let (manual, manual_text) = self.manual(address);
        Ok(json!({
            "url": url,
            "path": path,
            "expires_in": TOKEN_TTL.as_secs(),
            "qr": qr_svg(&url),
            "manual": manual,
            "manual_qr": qr_svg(&manual_text),
        }))
    }

    /// The stored profile for `token`, removed so it works once.
    async fn take(&self, token: &str, now: Instant) -> Option<String> {
        let sealed = match &self.pool {
            Some(pool) => take_link(pool, token).await.ok()??,
            None => {
                let mut pending = self.pending.lock().ok()?;
                // Expired profiles (some with an app password) go on every download too.
                pending.retain(|_, entry| entry.expires > now);
                let entry = pending.remove(&token_key(token))?;
                (entry.expires > now).then_some(entry.sealed)?
            }
        };
        open(token, sealed)
    }

    /// Host and port of the web origin, and whether it is HTTPS.
    fn web_host(&self) -> (String, u16, bool) {
        let parsed = url::Url::parse(&self.origin).ok();
        let host = parsed
            .as_ref()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_else(|| self.settings.hostname.clone());
        let https = parsed.as_ref().is_none_or(|url| url.scheme() == "https");
        let port = parsed
            .as_ref()
            .and_then(url::Url::port_or_known_default)
            .unwrap_or(443);
        (host, port, https)
    }

    fn manual(&self, address: &str) -> (Value, String) {
        let host = &self.settings.hostname;
        let security = |tls: bool| if tls { "SSL/TLS" } else { "STARTTLS" };
        let imap = self.settings.imap_endpoints().first().copied();
        let smtp = self.settings.submission_endpoints().first().copied();
        let mut text = format!("Email: {address}\nUsername: {address}\n");
        if let Some((port, tls)) = imap {
            text.push_str(&format!("IMAP: {host}:{port} {}\n", security(tls)));
        }
        if let Some((port, tls)) = smtp {
            text.push_str(&format!("SMTP: {host}:{port} {}\n", security(tls)));
        }
        let dav = self
            .settings
            .dav_enabled
            .then(|| format!("{}/dav/", self.origin));
        if let Some(dav) = &dav {
            text.push_str(&format!("CalDAV/CardDAV: {dav}\n"));
        }
        let activesync = self.settings.activesync_enabled.then(|| self.web_host().0);
        if let Some(server) = &activesync {
            text.push_str(&format!("ActiveSync: {server}\n"));
        }
        let endpoint = |entry: Option<(u16, bool)>| {
            entry
                .map(|(port, tls)| json!({ "host": host, "port": port, "security": security(tls) }))
        };
        let manual = json!({
            "email": address,
            "username": address,
            "imap": endpoint(imap),
            "smtp": endpoint(smtp),
            "dav": dav,
            "activesync": activesync,
        });
        (manual, text)
    }

    /// The configuration profile (an XML property list).
    fn profile(
        &self,
        address: &str,
        name: Option<&str>,
        exchange: bool,
        password: Option<&str>,
    ) -> Result<String, Response> {
        let host = &self.settings.hostname;
        // The password fields, only with an app password for this profile.
        let secret = |key: &'static str| password.map(|password| (key, Plist::S(password.into())));
        let (web, web_port, https) = self.web_host();
        let name = name.map(clean_name).filter(|name| !name.is_empty());
        // The digest keeps a+b@ and a-b@ apart after identifier() folds them.
        let digest = &token_key(address)[..12];
        let base = format!(
            "rmail.{}.{}-{digest}",
            identifier(host),
            identifier(address)
        );
        let payload = |kind: &str, title: String, mut entries: Vec<(&'static str, Plist)>| {
            let id = format!("{base}.{kind}");
            entries.extend([
                ("PayloadDisplayName", Plist::S(title)),
                ("PayloadIdentifier", Plist::S(id.clone())),
                ("PayloadType", Plist::S(format!("com.apple.{kind}"))),
                ("PayloadUUID", Plist::S(stable_uuid(&id))),
                ("PayloadVersion", Plist::I(1)),
            ]);
            dict(&entries)
        };
        let mut payloads = Vec::new();
        if exchange {
            if !self.settings.activesync_enabled {
                return Err(reply(
                    StatusCode::CONFLICT,
                    "ActiveSync is not available on this server",
                ));
            }
            let mut server = web.clone();
            if web_port != 443 {
                server.push_str(&format!(":{web_port}"));
            }
            let mut eas = vec![
                ("EmailAddress", Plist::S(address.to_owned())),
                ("Host", Plist::S(server)),
                ("SSL", Plist::B(https)),
                ("UserName", Plist::S(address.to_owned())),
            ];
            eas.extend(secret("Password"));
            payloads.push(payload(
                "eas.account",
                format!("Exchange ActiveSync ({address})"),
                eas,
            ));
        } else {
            let (Some((imap_port, _)), Some((smtp_port, _))) = (
                self.settings.imap_endpoints().first().copied(),
                self.settings.submission_endpoints().first().copied(),
            ) else {
                return Err(reply(
                    StatusCode::CONFLICT,
                    "IMAP or SMTP submission is not available on this server",
                ));
            };
            // iOS uses STARTTLS on 143/587 and implicit TLS on 993/465 when SSL is on.
            let mut mail = vec![
                ("EmailAccountDescription", Plist::S(address.to_owned())),
                ("EmailAccountType", Plist::S("EmailTypeIMAP".into())),
                ("EmailAddress", Plist::S(address.to_owned())),
                (
                    "IncomingMailServerAuthentication",
                    Plist::S("EmailAuthPassword".into()),
                ),
                ("IncomingMailServerHostName", Plist::S(host.clone())),
                ("IncomingMailServerPortNumber", Plist::I(imap_port)),
                ("IncomingMailServerUseSSL", Plist::B(true)),
                ("IncomingMailServerUsername", Plist::S(address.to_owned())),
                (
                    "OutgoingMailServerAuthentication",
                    Plist::S("EmailAuthPassword".into()),
                ),
                ("OutgoingMailServerHostName", Plist::S(host.clone())),
                ("OutgoingMailServerPortNumber", Plist::I(smtp_port)),
                ("OutgoingMailServerUseSSL", Plist::B(true)),
                ("OutgoingMailServerUsername", Plist::S(address.to_owned())),
                ("OutgoingPasswordSameAsIncomingPassword", Plist::B(true)),
            ];
            if let Some(name) = &name {
                mail.push(("EmailAccountName", Plist::S(name.clone())));
            }
            mail.extend(secret("IncomingPassword"));
            mail.extend(secret("OutgoingPassword"));
            payloads.push(payload("mail.managed", format!("Mail ({address})"), mail));
            if self.settings.dav_enabled {
                let principal = format!("{}/dav/principals/{address}/", self.origin);
                for (kind, title, [description, hostname, port, ssl, username, url, pass]) in [
                    (
                        "caldav.account",
                        "Calendar",
                        [
                            "CalDAVAccountDescription",
                            "CalDAVHostName",
                            "CalDAVPort",
                            "CalDAVUseSSL",
                            "CalDAVUsername",
                            "CalDAVPrincipalURL",
                            "CalDAVPassword",
                        ],
                    ),
                    (
                        "carddav.account",
                        "Contacts",
                        [
                            "CardDAVAccountDescription",
                            "CardDAVHostName",
                            "CardDAVPort",
                            "CardDAVUseSSL",
                            "CardDAVUsername",
                            "CardDAVPrincipalURL",
                            "CardDAVPassword",
                        ],
                    ),
                ] {
                    let title = format!("{title} ({address})");
                    let mut entries = vec![
                        (description, Plist::S(title.clone())),
                        (hostname, Plist::S(web.clone())),
                        (port, Plist::I(web_port)),
                        (ssl, Plist::B(https)),
                        (username, Plist::S(address.to_owned())),
                        (url, Plist::S(principal.clone())),
                    ];
                    entries.extend(secret(pass));
                    payloads.push(payload(kind, title, entries));
                }
            }
        }
        // One top-level identifier for both account types: installing the
        // other type replaces the old profile instead of adding a second one.
        let top = format!("{base}.profile");
        let mut out = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
             \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n<dict>\n<key>PayloadContent</key>\n<array>\n",
        );
        for payload in payloads {
            out.push_str(&payload);
        }
        out.push_str("</array>\n");
        let display = match &name {
            Some(name) => format!("{name} <{address}>"),
            None => address.to_owned(),
        };
        out.push_str(&entries_xml(&[
            (
                "PayloadDescription",
                Plist::S(if password.is_some() {
                    format!(
                        "Mail settings for {address} on {host}, with an app password for this device."
                    )
                } else {
                    format!(
                        "Mail settings for {address} on {host}. The device asks for the password."
                    )
                }),
            ),
            ("PayloadDisplayName", Plist::S(display)),
            ("PayloadIdentifier", Plist::S(top.clone())),
            ("PayloadOrganization", Plist::S(host.clone())),
            ("PayloadRemovalDisallowed", Plist::B(false)),
            ("PayloadType", Plist::S("Configuration".into())),
            ("PayloadUUID", Plist::S(stable_uuid(&top))),
            ("PayloadVersion", Plist::I(1)),
        ]));
        out.push_str("</dict>\n</plist>\n");
        Ok(out)
    }
}

enum Plist {
    S(String),
    I(u16),
    B(bool),
}

fn entries_xml(entries: &[(&str, Plist)]) -> String {
    let mut out = String::new();
    for (key, value) in entries {
        out.push_str(&format!("<key>{}</key>", xml_escape(key)));
        match value {
            Plist::S(text) => out.push_str(&format!("<string>{}</string>\n", xml_escape(text))),
            Plist::I(number) => out.push_str(&format!("<integer>{number}</integer>\n")),
            Plist::B(true) => out.push_str("<true/>\n"),
            Plist::B(false) => out.push_str("<false/>\n"),
        }
    }
    out
}

fn dict(entries: &[(&str, Plist)]) -> String {
    format!("<dict>\n{}</dict>\n", entries_xml(entries))
}

/// A display name without characters XML 1.0 cannot carry, trimmed and capped.
fn clean_name(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Reverse-DNS-safe identifier part: `[A-Za-z0-9.-]`, anything else `-`.
fn identifier(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// A UUID derived from `seed`, so reinstalling a profile replaces the old one.
fn stable_uuid(seed: &str) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50; // version 5 style (name-based)
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Tokens are kept hashed, like the webmail sessions.
/// Store a sealed link for [`TOKEN_TTL`]; `false` when [`MAX_PENDING`]
/// unexpired links exist. Expired ones are deleted on the way.
pub async fn store_link(
    pool: &sqlx::PgPool,
    token: &str,
    owner: &str,
    sealed: &[u8],
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "WITH gone AS (DELETE FROM rmail.device_setup_links WHERE expires_at <= clock_timestamp())
         INSERT INTO rmail.device_setup_links(token_hash, owner, sealed, expires_at)
         SELECT $1, $2, $3, clock_timestamp() + make_interval(secs => $4)
         WHERE (SELECT count(*) FROM rmail.device_setup_links
                WHERE expires_at > clock_timestamp()) < $5
           AND (SELECT count(*) FROM rmail.device_setup_links
                WHERE owner = $2 AND expires_at > clock_timestamp()) < $6",
    )
    .bind(Sha256::digest(token.as_bytes()).to_vec())
    .bind(owner.to_ascii_lowercase())
    .bind(sealed)
    .bind(TOKEN_TTL.as_secs() as f64)
    .bind(MAX_PENDING as i64)
    .bind(MAX_PENDING_PER_OWNER as i64)
    .execute(pool)
    .await
    .map(|done| done.rows_affected() == 1)
}

/// The sealed link for `token`, deleted in the same statement: two
/// downloads (even on two instances) cannot both get it.
pub async fn take_link(pool: &sqlx::PgPool, token: &str) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "DELETE FROM rmail.device_setup_links
         WHERE token_hash = $1 AND expires_at > clock_timestamp() RETURNING sealed",
    )
    .bind(Sha256::digest(token.as_bytes()).to_vec())
    .fetch_optional(pool)
    .await
}

/// The profile key, derived from the token, which only the link carries.
fn profile_key(token: &str) -> Option<ring::aead::LessSafeKey> {
    let mut hash = Sha256::new();
    hash.update(b"rmail device-setup profile v1\0");
    hash.update(token.as_bytes());
    let key = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &hash.finalize()).ok()?;
    Some(ring::aead::LessSafeKey::new(key))
}

// Every token has its own key and seals exactly one profile: a fixed nonce is safe.
fn nonce() -> ring::aead::Nonce {
    ring::aead::Nonce::assume_unique_for_key([0; ring::aead::NONCE_LEN])
}

/// `profile` sealed under `token`'s key (see [`open`]).
pub fn seal(token: &str, profile: &str) -> Option<Vec<u8>> {
    let mut sealed = profile.as_bytes().to_vec();
    profile_key(token)?
        .seal_in_place_append_tag(nonce(), ring::aead::Aad::empty(), &mut sealed)
        .ok()?;
    Some(sealed)
}

/// The profile [`seal`]ed under `token`, `None` for any other token.
pub fn open(token: &str, mut sealed: Vec<u8>) -> Option<String> {
    let plain = profile_key(token)?
        .open_in_place(nonce(), ring::aead::Aad::empty(), &mut sealed)
        .ok()?;
    String::from_utf8(plain.to_vec()).ok()
}

fn token_key(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A QR code as SVG, black on white with the quiet zone (scans in dark themes).
pub(crate) fn qr_svg(text: &str) -> Option<String> {
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color>()
            .min_dimensions(240, 240)
            .dark_color(qrcode::render::svg::Color("#000000"))
            .light_color(qrcode::render::svg::Color("#ffffff"))
            .quiet_zone(true)
            .build(),
    )
}

fn reply(status: StatusCode, message: &str) -> Response {
    let mut response = (status, Json(json!({ "error": message }))).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn download(
    State(state): State<Arc<DeviceSetup>>,
    method: Method,
    Path(token): Path<String>,
) -> Response {
    let not_found = || {
        reply(
            StatusCode::NOT_FOUND,
            "this setup link is invalid or has expired",
        )
    };
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return not_found();
    }
    // Link scanners and HEAD probes must not use up the single download.
    if method != Method::GET {
        return not_found();
    }
    let Some(profile) = state.take(&token, Instant::now()).await else {
        return not_found();
    };
    let mut body = None;
    if let Some(files) = state.signing.clone() {
        // Reads the current (possibly renewed) certificate files.
        let content = profile.clone().into_bytes();
        match tokio::task::spawn_blocking(move || rmail_tls::cms_sign(&files, &content)).await {
            Ok(Ok(der)) => body = Some(Body::from(der)),
            Ok(Err(error)) => eprintln!("rmail: device setup profile served unsigned: {error}"),
            Err(_) => eprintln!("rmail: device setup profile served unsigned: signer failed"),
        }
    }
    let mut response = Response::new(body.unwrap_or_else(|| Body::from(profile)));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-apple-aspen-config"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"rmail.mobileconfig\""),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn user_setup(
    State(state): State<Arc<DeviceSetup>>,
    headers: HeaderMap,
    client: crate::admin_audit::Client,
    body: Bytes,
) -> Response {
    let Some(users) = state.users.as_ref() else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(address) = users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    // Only the own mailbox: a shared one (webmail's X-Rmail-Mailbox) is refused.
    if headers
        .get(crate::webmail::DELEGATE_HEADER)
        .is_some_and(|value| {
            !value
                .to_str()
                .is_ok_and(|value| value.trim().eq_ignore_ascii_case(&address))
        })
    {
        return reply(
            StatusCode::FORBIDDEN,
            "device setup is only for your own mailbox",
        );
    }
    let request = match SetupRequest::parse(&body) {
        Ok(request) => request,
        Err(response) => return response,
    };
    let created = if request.app_password {
        let Some(pool) = state.pool.as_ref() else {
            return reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "app passwords are unavailable",
            );
        };
        // As for a password change: a stolen session alone must not mint a
        // password that outlives it.
        if let Some(refused) =
            crate::passkeys::mailbox_password(users, client, &address, request.current).await
        {
            return refused;
        }
        let created = state
            .create_with_app_password(pool, &address, None, request.exchange)
            .await;
        if let Ok(value) = &created {
            let added = &value["app_password"];
            let _ = crate::admin_audit::spawn_record_as(
                pool,
                format!("user:{address}"),
                crate::admin_audit::client_ip(client),
                "mailbox.app_password.add",
                &address,
                json!({ "id": added["id"], "name": added["name"], "device_setup": true }),
            )
            .await;
        }
        created
    } else {
        state.create(&address, None, request.exchange).await
    };
    match created {
        Ok(value) => {
            let mut response = Json(value).into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(response) => response,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use tower::ServiceExt;

    fn settings() -> HttpSettings {
        HttpSettings {
            hostname: "mail.example.test".into(),
            imaps_bind: Some("0.0.0.0:993".parse().unwrap()),
            submission_bind: Some("0.0.0.0:587".parse().unwrap()),
            submission_enabled: true,
            imap_enabled: true,
            dav_enabled: true,
            activesync_enabled: true,
            ..HttpSettings::default()
        }
    }

    pub(crate) fn users(dir: &std::path::Path) -> Arc<UserQuarantineState> {
        let queue = Arc::new(
            crate::alias_forward::QueueForwarder::new(
                crate::queue_spool::QueueSpool::create(dir.join("queue")).unwrap(),
                crate::queue_spool::QueuePolicy::default(),
            )
            .unwrap(),
        );
        Arc::new(UserQuarantineState::new(
            Arc::new(
                crate::quarantine_store::QuarantineStore::open(&dir.join("q"), queue).unwrap(),
            ),
            crate::smtp_auth::SmtpAuthenticator::new(
                "postgres://u:p@127.0.0.1:1/x",
                crate::smtp_auth::SmtpAuthPolicy::default(),
            )
            .unwrap(),
            crate::submit::default_throttle(),
        ))
    }

    async fn call(app: &Router, method: Method, uri: &str, token: Option<&str>) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        app.clone()
            .oneshot(builder.body(Body::from("{}")).unwrap())
            .await
            .unwrap()
    }

    async fn body(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[test]
    fn profile_escapes_names_and_has_no_password() {
        let setup = DeviceSetup::new(settings(), "https://mail.example.test");
        let profile = setup
            .profile(
                "ann@example.test",
                Some("Ann & <Bob> \u{1}\"x\""),
                false,
                None,
            )
            .unwrap();
        assert!(
            profile.contains("<string>Ann &amp; &lt;Bob&gt; &quot;x&quot;</string>"),
            "{profile}"
        );
        assert!(!profile.contains("<Bob>") && !profile.contains('\u{1}'));
        assert!(
            !profile
                .to_ascii_lowercase()
                .contains("password</key><string")
        );
        for needle in [
            "<key>PayloadType</key><string>com.apple.mail.managed</string>",
            "<key>IncomingMailServerPortNumber</key><integer>993</integer>",
            "<key>OutgoingMailServerPortNumber</key><integer>587</integer>",
            "<key>PayloadType</key><string>com.apple.caldav.account</string>",
            "<key>CardDAVHostName</key><string>mail.example.test</string>",
            "<key>PayloadType</key><string>Configuration</string>",
        ] {
            assert!(profile.contains(needle), "{needle}");
        }
        assert!(!profile.contains("com.apple.eas.account"));
        assert!(profile.contains(
            "<key>CalDAVPrincipalURL</key><string>https://mail.example.test/dav/principals/ann@example.test/</string>"
        ));
        // Same top-level identifier for both types; different for a+b@ and a-b@.
        let top = |profile: &str| {
            let at = profile
                .rfind("<key>PayloadIdentifier</key><string>")
                .unwrap();
            profile[at..].split("</string>").next().unwrap().to_owned()
        };
        assert_eq!(
            top(&profile),
            top(&setup.profile("ann@example.test", None, true, None).unwrap())
        );
        assert_ne!(
            top(&setup
                .profile("a+b@example.test", None, false, None)
                .unwrap()),
            top(&setup
                .profile("a-b@example.test", None, false, None)
                .unwrap())
        );
        // Stable identifiers: a reinstall replaces the old profile.
        assert_eq!(
            profile,
            setup
                .profile(
                    "ann@example.test",
                    Some("Ann & <Bob> \u{1}\"x\""),
                    false,
                    None
                )
                .unwrap()
        );
        let eas = setup.profile("ann@example.test", None, true, None).unwrap();
        assert!(eas.contains("<key>PayloadType</key><string>com.apple.eas.account</string>"));
        assert!(!eas.contains("com.apple.mail.managed") && !eas.contains("caldav"));
        let off = DeviceSetup::new(
            HttpSettings {
                activesync_enabled: false,
                ..settings()
            },
            "https://mail.example.test",
        );
        assert!(off.profile("ann@example.test", None, true, None).is_err());
        let none = DeviceSetup::new(HttpSettings::default(), "https://x.test");
        assert!(none.profile("ann@example.test", None, false, None).is_err());
    }

    #[test]
    fn profile_with_an_app_password_fills_every_password_field() {
        let setup = DeviceSetup::new(settings(), "https://mail.example.test");
        let secret = "abcd-ef01-2345-6789-abcd";
        let imap = setup
            .profile("ann@example.test", None, false, Some(secret))
            .unwrap();
        for key in [
            "IncomingPassword",
            "OutgoingPassword",
            "CalDAVPassword",
            "CardDAVPassword",
        ] {
            assert!(
                imap.contains(&format!("<key>{key}</key><string>{secret}</string>")),
                "{key}"
            );
        }
        assert!(imap.contains("with an app password for this device"));
        let eas = setup
            .profile("ann@example.test", None, true, Some(secret))
            .unwrap();
        assert!(eas.contains(&format!("<key>Password</key><string>{secret}</string>")));
    }

    #[tokio::test]
    async fn app_password_setup_needs_the_own_mailbox_and_the_password() {
        let dir = tempfile::tempdir().unwrap();
        let users = users(dir.path());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(500))
            .connect_lazy("postgres://u:p@127.0.0.1:1/x")
            .unwrap();
        let app = Arc::new(
            DeviceSetup::new(settings(), "https://mail.example.test")
                .with_sessions(users.clone())
                .with_pool(pool),
        )
        .router();
        let session = users.session_for_test("ann@example.test");
        let post = |body: &'static str, mailbox: Option<&'static str>| {
            let mut builder = Request::post("/api/v1/user/device-setup")
                .header(header::AUTHORIZATION, format!("Bearer {session}"));
            if let Some(mailbox) = mailbox {
                builder = builder.header(crate::webmail::DELEGATE_HEADER, mailbox);
            }
            let request = builder.body(Body::from(body)).unwrap();
            let app = app.clone();
            async move { app.oneshot(request).await.unwrap().status() }
        };
        let with = r#"{"app_password":true,"current":"secret password"}"#;
        // A shared mailbox is refused; the own address in the header is fine.
        assert_eq!(
            post(with, Some("team@example.test")).await,
            StatusCode::FORBIDDEN
        );
        // (The link itself needs the database, unreachable here.)
        assert_eq!(
            post("{}", Some("Ann@example.test")).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        // The account password is required before anything is created.
        assert_eq!(
            post(r#"{"app_password":true}"#, None).await,
            StatusCode::BAD_REQUEST
        );
        // With one, the check runs (its database is down here).
        assert_eq!(post(with, None).await, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn qr_codes_are_svg() {
        let svg = qr_svg("https://mail.example.test/device-setup/abc").unwrap();
        assert!(svg.contains("<svg") && svg.contains("#ffffff"));
    }

    #[tokio::test]
    async fn links_work_once_and_expire() {
        let dir = tempfile::tempdir().unwrap();
        let users = users(dir.path());
        let setup = Arc::new(
            DeviceSetup::new(settings(), "https://mail.example.test/").with_sessions(users.clone()),
        );
        let app = setup.clone().router();

        // Without or with a bad session: 401.
        let uri = "/api/v1/user/device-setup";
        assert_eq!(
            call(&app, Method::POST, uri, None).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&app, Method::POST, uri, Some("nope")).await.status(),
            StatusCode::UNAUTHORIZED
        );

        let session = users.session_for_test("ann@example.test");
        let response = call(&app, Method::POST, uri, Some(&session)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let value: Value = serde_json::from_str(&body(response).await).unwrap();
        let path = value["path"].as_str().unwrap().to_owned();
        assert_eq!(value["url"], format!("https://mail.example.test{path}"));
        assert!(value["qr"].as_str().unwrap().contains("<svg"));
        assert_eq!(value["manual"]["imap"]["port"], 993);
        assert_eq!(value["manual"]["smtp"]["security"], "STARTTLS");

        // HEAD does not use the link up; GET does, once.
        assert_eq!(
            call(&app, Method::HEAD, &path, None).await.status(),
            StatusCode::NOT_FOUND
        );
        let response = call(&app, Method::GET, &path, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/x-apple-aspen-config"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let profile = body(response).await;
        assert!(profile.contains("<string>ann@example.test</string>"));
        assert_eq!(
            call(&app, Method::GET, &path, None).await.status(),
            StatusCode::NOT_FOUND
        );

        // Unknown and malformed tokens look the same.
        let unknown = format!("/device-setup/{}", "0".repeat(64));
        assert_eq!(
            call(&app, Method::GET, &unknown, None).await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(&app, Method::GET, "/device-setup/short", None)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );

        // Expired links are refused (and dropped).
        let past = Instant::now() - TOKEN_TTL - Duration::from_secs(1);
        let value = setup
            .create_at("ann@example.test", None, false, None, past)
            .await
            .unwrap();
        let path = value["path"].as_str().unwrap();
        assert_eq!(
            call(&app, Method::GET, path, None).await.status(),
            StatusCode::NOT_FOUND
        );
        // Any download attempt also drops other expired profiles.
        setup
            .create_at("ann@example.test", None, false, Some("secret"), past)
            .await
            .unwrap();
        call(&app, Method::GET, &unknown, None).await;
        assert!(setup.pending.lock().unwrap().is_empty());

        // A user cannot pick another mailbox: the session decides.
        let other = users.session_for_test("bob@example.test");
        let response = call(&app, Method::POST, uri, Some(&other)).await;
        let value: Value = serde_json::from_str(&body(response).await).unwrap();
        let response = call(&app, Method::GET, value["path"].as_str().unwrap(), None).await;
        let profile = body(response).await;
        assert!(profile.contains("bob@example.test") && !profile.contains("ann@example.test"));
    }

    #[test]
    fn profiles_are_sealed_to_their_token() {
        let token = "f".repeat(64);
        let sealed = seal(&token, "<plist>secret</plist>").unwrap();
        assert!(!String::from_utf8_lossy(&sealed).contains("secret"));
        assert_eq!(open(&"e".repeat(64), sealed.clone()), None);
        assert_eq!(
            open(&token, sealed).as_deref(),
            Some("<plist>secret</plist>")
        );
    }

    #[tokio::test]
    async fn pending_links_are_capped_per_owner() {
        let setup = DeviceSetup::new(settings(), "https://mail.example.test");
        let now = Instant::now();
        for _ in 0..MAX_PENDING_PER_OWNER {
            assert!(
                setup
                    .create_at("alice@example.test", None, false, None, now)
                    .await
                    .is_ok()
            );
        }
        assert!(
            setup
                .create_at("Alice@Example.test", None, false, None, now)
                .await
                .is_err()
        );
        assert!(
            setup
                .create_at("bob@example.test", None, false, None, now)
                .await
                .is_ok()
        );
    }
}
