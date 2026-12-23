//! Admin API for domains and mailboxes in the active identity generation,
//! through the narrow migration-23 functions (the app role cannot write the
//! identity tables directly). Passwords are hashed here (SHA512-crypt).
//!
//! ```text
//! GET    /api/v1/admin/domains
//! POST   /api/v1/admin/domains            {"name":"example.com","disabled":false}
//! PUT    /api/v1/admin/domains/{name}     {"catch_all":"bin@example.com"|""}
//! DELETE /api/v1/admin/domains/{name}
//! GET    /api/v1/admin/mailboxes[?domain=example.com]
//! POST   /api/v1/admin/mailboxes          {"address":..,"name":..,"password":..,
//!                                          "disabled":false,"redirect_to":..,
//!                                          "redirect_only":false,"domain_admin":false}
//! DELETE /api/v1/admin/mailboxes/{address}
//! POST   /api/v1/admin/mailboxes/import   text/csv: address,name,password[,forward]
//! POST   /api/v1/admin/mailboxes/{address}/empty   {"confirm":true}
//! GET    /api/v1/admin/mailboxes/{address}/detail  aliases, Sieve, created, last activity
//! POST   /api/v1/admin/mailboxes/{address}/signout ends webmail sessions
//! POST   /api/v1/admin/mailboxes/{address}/impersonate -> {"code"} one-time webmail
//!        sign-in as the user (admin accounts only, after step-up; audited)
//! POST   /api/v1/admin/mailboxes/{address}/device-setup  {"exchange":false,"app_password":false}
//!        one-time .mobileconfig link + QR codes (see crate::device_setup)
//! GET    /api/v1/admin/mailboxes/{address}/shares  members who may open it (webmail)
//! POST   /api/v1/admin/mailboxes/{address}/shares  {"member":"bob@example.com"}
//! DELETE /api/v1/admin/mailboxes/{address}/shares/{member}
//! GET/PUT /api/v1/admin/quota/notify              {"enabled":true}  80/95 % notice mails
//! GET    /api/v1/admin/mailboxes/{address}/app-passwords        name, created, last used
//! POST   /api/v1/admin/mailboxes/{address}/app-passwords        {"name"} -> {"password"} once
//! DELETE /api/v1/admin/mailboxes/{address}/app-passwords/{id}
//! ```
//!
//! `POST /mailboxes` also takes `"expires_at"` (unix seconds, 0 clears): an
//! alias stops delivering after it, and `"resource"` (`"room"`,
//! `"equipment"`, `""` for none) with `"capacity"`: a resource mailbox books
//! itself ([`crate::resources`]). The list carries each mailbox's last
//! activity ([`crate::last_seen`]), expiry and whether it is shared.

use std::io::Read;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row};
use zeroize::Zeroizing;

use crate::admin_auth::AdminAuthorizer;
use crate::admin_scope::{address_allowed, domain_allowed, domain_scope, outside};

const MAX_BODY_BYTES: usize = 16 * 1024;

#[derive(Serialize)]
struct DomainRow {
    name: String,
    disabled: bool,
    mailboxes: i64,
    catch_all: Option<String>,
}

#[derive(Deserialize)]
struct DomainSettings {
    catch_all: Option<String>,
}

#[derive(Clone, Serialize)]
struct MailboxRow {
    address: String,
    name: Option<String>,
    disabled: bool,
    redirect_to: Option<String>,
    redirect_only: bool,
    domain_admin: bool,
    super_admin: bool,
    has_password: bool,
    /// Last sign-in or use (unix seconds) and through what.
    last_seen: Option<u64>,
    last_seen_via: Option<String>,
    /// Alias expiry (unix seconds) and whether it has passed.
    expires_at: Option<i64>,
    expired: bool,
    /// Other mailboxes may open it in the webmail.
    shared: bool,
    /// A resource that books itself (crate::resources): room or equipment.
    resource: Option<String>,
    capacity: Option<i32>,
}

fn mailbox_row(row: &sqlx::postgres::PgRow) -> MailboxRow {
    MailboxRow {
        address: row.get("address"),
        name: row.get("name"),
        disabled: row.get("disabled"),
        redirect_to: row.get("redirect_to"),
        redirect_only: row.get("redirect_only"),
        domain_admin: row.get("domain_admin"),
        super_admin: row.get("super_admin"),
        has_password: row.get("has_password"),
        last_seen: None,
        last_seen_via: None,
        expires_at: None,
        expired: false,
        shared: false,
        resource: None,
        capacity: None,
    }
}

const MAILBOX_COLUMNS: &str = "SELECT address, name, disabled, redirect_to, redirect_only, \
    domain_admin, super_admin, has_password FROM rmail.admin_mailbox_list($1)";

#[derive(Deserialize)]
struct DomainRequest {
    name: String,
    #[serde(default)]
    disabled: bool,
}

/// Omitted fields keep their stored value; `""` clears name/redirect_to.
#[derive(Deserialize)]
struct MailboxRequest {
    address: String,
    name: Option<String>,
    password: Option<String>,
    disabled: Option<bool>,
    redirect_to: Option<String>,
    redirect_only: Option<bool>,
    domain_admin: Option<bool>,
    /// Alias expiry, unix seconds; 0 removes it.
    expires_at: Option<i64>,
    /// "room" or "equipment" makes it a resource (with `capacity`, 0 or
    /// none for no capacity); "" makes it a normal mailbox again.
    resource: Option<String>,
    capacity: Option<i32>,
}

/// Latest accepted expiry (9999-12-31).
const MAX_EXPIRY: i64 = 253_402_300_799;

#[derive(Deserialize)]
struct MailboxQuery {
    domain: Option<String>,
}

pub struct MailboxAdminState {
    pool: PgPool,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    mail_root: std::path::PathBuf,
    home_roots: Vec<std::path::PathBuf>,
    cleanup: Cleanup,
    /// Mailbox sessions (webmail, quarantine, PIM) for "sign out everywhere".
    users: Option<Arc<crate::user_quarantine::UserQuarantineState>>,
    /// Phone setup links; `None` answers 404 on the device-setup route.
    device_setup: Option<Arc<crate::device_setup::DeviceSetup>>,
    /// Admin sessions: who may "sign in as" a user (`None` refuses it).
    admin_sessions: Option<Arc<crate::admin_session::SessionStore>>,
}

/// Per-address data outside the Maildir that a mailbox delete removes.
#[derive(Clone, Default)]
struct Cleanup {
    dav_root: Option<std::path::PathBuf>,
    sieve_dir: Option<std::path::PathBuf>,
    quarantine: Option<Arc<crate::quarantine_store::QuarantineStore>>,
    activesync_root: Option<std::path::PathBuf>,
}

/// Archived mailboxes under `deleted-mail/` are removed after this long.
pub const DELETED_MAIL_RETENTION: std::time::Duration = std::time::Duration::from_secs(30 * 86_400);

impl MailboxAdminState {
    /// `mail_root` is the Maildir root (`/data/mail`); deleted mailboxes are
    /// archived beside it under `deleted-mail/`. `home_roots` are the allowed
    /// `HOME_OVERRIDE_ROOTS` (empty when home overrides are off).
    pub fn new(
        pool: PgPool,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
        mail_root: std::path::PathBuf,
        home_roots: Vec<std::path::PathBuf>,
    ) -> Self {
        Self {
            pool,
            authorizer,
            mail_root,
            home_roots,
            cleanup: Cleanup::default(),
            users: None,
            device_setup: None,
            admin_sessions: None,
        }
    }

    /// The admin session store that "sign in as this user" checks.
    pub fn with_admin_sessions(
        mut self,
        sessions: Arc<crate::admin_session::SessionStore>,
    ) -> Self {
        self.admin_sessions = Some(sessions);
        self
    }

    /// The mailbox session store that "sign out everywhere" clears.
    pub fn with_sessions(
        mut self,
        users: Arc<crate::user_quarantine::UserQuarantineState>,
    ) -> Self {
        self.users = Some(users);
        self
    }

    /// Phone setup links (`POST /mailboxes/{address}/device-setup`).
    pub fn with_device_setup(mut self, setup: Arc<crate::device_setup::DeviceSetup>) -> Self {
        self.device_setup = Some(setup);
        self
    }

    /// Also remove the address's DAV data (`<dav_root>/<address>` and its
    /// entries in other users' share lists), its Sieve script
    /// (`<sieve_dir>/<address>.sieve`) and quarantine entries held for it.
    pub fn with_cleanup(
        mut self,
        dav_root: Option<std::path::PathBuf>,
        sieve_dir: Option<std::path::PathBuf>,
        quarantine: Option<Arc<crate::quarantine_store::QuarantineStore>>,
    ) -> Self {
        self.cleanup = Cleanup {
            dav_root,
            sieve_dir,
            quarantine,
            activesync_root: self.cleanup.activesync_root.take(),
        };
        self
    }

    /// Also remove the address's ActiveSync device partnerships
    /// (`<root>/<address>`: sync state, block and wipe marks).
    pub fn with_activesync_state(mut self, root: std::path::PathBuf) -> Self {
        self.cleanup.activesync_root = Some(root);
        self
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(
                "/api/v1/admin/domains",
                get(list_domains).post(upsert_domain),
            )
            .route(
                "/api/v1/admin/domains/{name}",
                axum::routing::delete(delete_domain).put(update_domain),
            )
            .route(
                "/api/v1/admin/mailboxes",
                get(list_mailboxes).post(upsert_mailbox),
            )
            .route(
                "/api/v1/admin/mailboxes/{address}",
                axum::routing::delete(delete_mailbox),
            )
            .route(
                "/api/v1/admin/mailboxes/import",
                axum::routing::post(import_mailboxes),
            )
            .route(
                "/api/v1/admin/mailboxes/{address}/empty",
                axum::routing::post(empty_mailbox),
            )
            .route(
                "/api/v1/admin/mailboxes/{address}/detail",
                get(mailbox_detail),
            )
            .route(
                "/api/v1/admin/mailboxes/{address}/signout",
                axum::routing::post(sign_out),
            )
            .route(
                "/api/v1/admin/mailboxes/{address}/impersonate",
                axum::routing::post(impersonate),
            )
            .route(
                "/api/v1/admin/mailboxes/{address}/device-setup",
                axum::routing::post(device_setup),
            )
            .route(
                "/api/v1/admin/mailboxes/{address}/shares",
                get(list_shares).post(add_share),
            )
            .route(
                "/api/v1/admin/mailboxes/{address}/shares/{member}",
                axum::routing::delete(remove_share),
            )
            .route(
                "/api/v1/admin/mailboxes/{address}/app-passwords",
                get(list_app_passwords).post(add_app_password),
            )
            .route(
                "/api/v1/admin/mailboxes/{address}/app-passwords/{id}",
                axum::routing::delete(revoke_app_password),
            )
            .route(
                "/api/v1/admin/quota/notify",
                get(get_quota_notify).put(put_quota_notify),
            )
            .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
            .with_state(self)
    }
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// Map database refusals to client errors without echoing SQL details.
fn db_error(error: sqlx::Error) -> Response {
    if let sqlx::Error::Database(db) = &error {
        match db.code().as_deref() {
            Some("22023") => return reply(StatusCode::BAD_REQUEST, db.message()),
            Some("23503") => return reply(StatusCode::CONFLICT, db.message()),
            Some("23505") => return reply(StatusCode::CONFLICT, "already exists"),
            // A deleted mailbox whose stored data is not removed yet (migration 62).
            Some("55006") => return reply(StatusCode::CONFLICT, db.message()),
            _ => {}
        }
    }
    reply(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity store unavailable",
    )
}

type Client = Option<axum::Extension<crate::http_guard::ClientAddr>>;

fn client_ip(client: Client) -> Option<std::net::IpAddr> {
    client.map(|axum::Extension(crate::http_guard::ClientAddr(ip))| ip)
}

macro_rules! authorize {
    ($state:expr, $headers:expr) => {
        if !$state.authorizer.authorize(&$headers) {
            return reply(StatusCode::UNAUTHORIZED, "unauthorized");
        }
    };
}

async fn list_domains(State(state): State<Arc<MailboxAdminState>>, headers: HeaderMap) -> Response {
    authorize!(state, headers);
    let scope = domain_scope(&headers);
    match sqlx::query("SELECT name, disabled, mailboxes, catch_all FROM rmail.admin_domain_list()")
        .fetch_all(&state.pool)
        .await
    {
        Ok(rows) => {
            let domains: Vec<DomainRow> = rows
                .iter()
                .filter(|row| {
                    scope
                        .as_ref()
                        .is_none_or(|scope| domain_allowed(scope, row.get("name")))
                })
                .map(|row| DomainRow {
                    name: row.get("name"),
                    disabled: row.get("disabled"),
                    mailboxes: row.get("mailboxes"),
                    catch_all: row.get("catch_all"),
                })
                .collect();
            Json(json!({ "domains": domains })).into_response()
        }
        Err(error) => db_error(error),
    }
}

async fn upsert_domain(
    State(state): State<Arc<MailboxAdminState>>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<DomainRequest>,
) -> Response {
    authorize!(state, headers);
    let name = request
        .name
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    match sqlx::query("SELECT rmail.admin_domain_upsert($1,$2)")
        .bind(&name)
        .bind(request.disabled)
        .execute(&state.pool)
        .await
    {
        Ok(_) => {
            crate::admin_audit::record(
                &state.pool,
                &headers,
                client_ip(client),
                "domain.upsert",
                &name,
                json!({ "disabled": request.disabled }),
            )
            .await;
            Json(json!({ "name": name, "disabled": request.disabled })).into_response()
        }
        Err(error) => db_error(error),
    }
}

async fn update_domain(
    State(state): State<Arc<MailboxAdminState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<DomainSettings>,
) -> Response {
    authorize!(state, headers);
    let catch_all = request.catch_all.unwrap_or_default();
    if let Some(scope) = domain_scope(&headers)
        && (!domain_allowed(&scope, &name)
            || (!catch_all.trim().is_empty() && !address_allowed(&scope, &catch_all)))
    {
        return outside();
    }
    match sqlx::query_scalar::<_, bool>("SELECT rmail.admin_domain_catch_all($1,$2)")
        .bind(name.to_ascii_lowercase())
        .bind(catch_all.trim())
        .fetch_one(&state.pool)
        .await
    {
        Ok(true) => {
            crate::admin_audit::record(
                &state.pool,
                &headers,
                client_ip(client),
                "domain.catch_all",
                &name.to_ascii_lowercase(),
                json!({ "catch_all": catch_all.trim() }),
            )
            .await;
            Json(json!({ "name": name, "catch_all": catch_all.trim() })).into_response()
        }
        Ok(false) => reply(StatusCode::NOT_FOUND, "no such domain"),
        Err(error) => db_error(error),
    }
}

async fn delete_domain(
    State(state): State<Arc<MailboxAdminState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    client: Client,
) -> Response {
    authorize!(state, headers);
    match sqlx::query_scalar::<_, bool>("SELECT rmail.admin_domain_delete($1)")
        .bind(name.to_ascii_lowercase())
        .fetch_one(&state.pool)
        .await
    {
        Ok(true) => {
            crate::admin_audit::record(
                &state.pool,
                &headers,
                client_ip(client),
                "domain.delete",
                &name.to_ascii_lowercase(),
                json!({}),
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => reply(StatusCode::NOT_FOUND, "no such domain"),
        Err(error) => db_error(error),
    }
}

async fn list_mailboxes(
    State(state): State<Arc<MailboxAdminState>>,
    headers: HeaderMap,
    Query(query): Query<MailboxQuery>,
) -> Response {
    authorize!(state, headers);
    let scope = domain_scope(&headers);
    if let (Some(scope), Some(domain)) = (&scope, &query.domain)
        && !domain_allowed(scope, domain)
    {
        return outside();
    }
    let rows = match sqlx::query(MAILBOX_COLUMNS)
        .bind(query.domain.map(|d| d.to_ascii_lowercase()))
        .fetch_all(&state.pool)
        .await
    {
        Ok(rows) => rows,
        Err(error) => return db_error(error),
    };
    let rows: Vec<_> = rows
        .into_iter()
        .filter(|row| {
            scope
                .as_ref()
                .is_none_or(|scope| address_allowed(scope, row.get("address")))
        })
        .collect();
    let keys: Vec<String> = rows
        .iter()
        .map(|row| row.get::<String, _>("address").to_ascii_lowercase())
        .collect();
    // Extras are best effort: the list still loads without them.
    let seen = crate::last_seen::for_addresses(&state.pool, &keys)
        .await
        .unwrap_or_default();
    let expiry = expiries_for(&state.pool, &keys).await;
    let shared: std::collections::HashSet<String> = if keys.is_empty() {
        Default::default()
    } else {
        sqlx::query_scalar(
            "SELECT DISTINCT mailbox FROM rmail.mailbox_shares WHERE mailbox = ANY($1)",
        )
        .bind(&keys)
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect()
    };
    let resources: std::collections::HashMap<String, (String, Option<i32>)> = if keys.is_empty() {
        Default::default()
    } else {
        sqlx::query_as::<_, (String, String, Option<i32>)>(
            "SELECT address, kind, capacity FROM rmail.mailbox_resources WHERE address = ANY($1)",
        )
        .bind(&keys)
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(address, kind, capacity)| (address, (kind, capacity)))
        .collect()
    };
    let mailboxes: Vec<MailboxRow> = rows
        .iter()
        .zip(&keys)
        .map(|(row, key)| {
            let mut mailbox = mailbox_row(row);
            if let Some((at, via)) = seen.get(key) {
                mailbox.last_seen = Some(*at);
                mailbox.last_seen_via = Some(via.clone());
            }
            if let Some((at, expired)) = expiry.get(key) {
                mailbox.expires_at = Some(*at);
                mailbox.expired = *expired;
            }
            mailbox.shared = shared.contains(key);
            if let Some((kind, capacity)) = resources.get(key) {
                mailbox.resource = Some(kind.clone());
                mailbox.capacity = *capacity;
            }
            mailbox
        })
        .collect();
    Json(json!({ "mailboxes": mailboxes })).into_response()
}

/// address -> (expiry unix seconds, passed) for `addresses`.
async fn expiries_for(
    pool: &PgPool,
    addresses: &[String],
) -> std::collections::HashMap<String, (i64, bool)> {
    if addresses.is_empty() {
        return Default::default();
    }
    sqlx::query_as::<_, (String, i64, bool)>(
        "SELECT address, extract(epoch FROM expires_at)::bigint, expires_at <= now() \
         FROM rmail.alias_expiry WHERE address = ANY($1)",
    )
    .bind(addresses)
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|(address, at, expired)| (address, (at, expired)))
    .collect()
}

async fn upsert_mailbox(
    State(state): State<Arc<MailboxAdminState>>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<MailboxRequest>,
) -> Response {
    authorize!(state, headers);
    let address = request.address.trim().to_ascii_lowercase();
    // Setting a password or forwarding target persists past a stolen session.
    let sets_password = request.password.as_deref().is_some_and(|p| !p.is_empty());
    let sets_redirect = request
        .redirect_to
        .as_deref()
        .is_some_and(|r| !r.trim().is_empty());
    if (sets_password || sets_redirect)
        && state.admin_sessions.as_ref().is_some_and(|sessions| {
            sessions.recently_verified(&headers, crate::failure_throttle::now_ms()) == Some(false)
        })
    {
        return reply(StatusCode::FORBIDDEN, "reauth_required");
    }
    // A domain admin cannot hand out the legacy mailbox admin flag either.
    if let Some(scope) = domain_scope(&headers)
        && (!address_allowed(&scope, &address) || request.domain_admin == Some(true))
    {
        return outside();
    }
    if request
        .expires_at
        .is_some_and(|at| !(0..=MAX_EXPIRY).contains(&at))
    {
        return reply(StatusCode::BAD_REQUEST, "invalid expiry");
    }
    if request
        .resource
        .as_deref()
        .is_some_and(|kind| !matches!(kind, "" | "room" | "equipment"))
        || request
            .capacity
            .is_some_and(|c| !(0..=100_000).contains(&c))
    {
        return reply(StatusCode::BAD_REQUEST, "invalid resource");
    }
    let password = request.password.map(Zeroizing::new);
    let hash = match password.as_ref().filter(|p| !p.is_empty()) {
        Some(password) => {
            if crate::admin_users::check_new_password(password.as_bytes()).is_err() {
                return reply(StatusCode::BAD_REQUEST, "password must be 12 to 1024 bytes");
            }
            let password = Zeroizing::new(password.as_bytes().to_vec());
            // SHA512-crypt with many rounds is slow by design: keep it off the
            // async workers.
            match tokio::task::spawn_blocking(move || crate::admin_users::hash_password(&password))
                .await
            {
                Ok(Ok(hash)) => Some(hash),
                _ => return reply(StatusCode::INTERNAL_SERVER_ERROR, "password hashing failed"),
            }
        }
        None => None,
    };
    let password_changed = hash.is_some();
    let redirect = request.redirect_to.as_deref().map(|list| {
        list.split([',', '\n', ' '])
            .map(str::trim)
            .filter(|target| !target.is_empty())
            .collect::<Vec<_>>()
            .join(",")
            .to_ascii_lowercase()
    });
    let ip = client_ip(client);
    // The mailbox, its expiry and the audit entry change together or not at all.
    let saved = async {
        let mut tx = state.pool.begin().await?;
        let created = sqlx::query_scalar::<_, bool>(
            "SELECT rmail.admin_mailbox_upsert($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(&address)
        .bind(request.name.as_deref().map(str::trim))
        .bind(hash)
        .bind(request.disabled)
        .bind(redirect)
        .bind(request.redirect_only)
        .bind(request.domain_admin)
        .fetch_one(&mut *tx)
        .await?;
        match request.expires_at {
            Some(0) => {
                sqlx::query("DELETE FROM rmail.alias_expiry WHERE address = $1")
                    .bind(&address)
                    .execute(&mut *tx)
                    .await?;
            }
            Some(at) => {
                sqlx::query(
                    "INSERT INTO rmail.alias_expiry(address, expires_at) \
                     VALUES($1, to_timestamp($2)) ON CONFLICT (address) \
                     DO UPDATE SET expires_at = EXCLUDED.expires_at",
                )
                .bind(&address)
                .bind(at)
                .execute(&mut *tx)
                .await?;
            }
            None => {}
        }
        match request.resource.as_deref() {
            Some("") => {
                sqlx::query("DELETE FROM rmail.mailbox_resources WHERE address = $1")
                    .bind(&address)
                    .execute(&mut *tx)
                    .await?;
            }
            Some(kind) => {
                sqlx::query(
                    "INSERT INTO rmail.mailbox_resources(address, kind, capacity) \
                     VALUES($1, $2, NULLIF($3, 0)) ON CONFLICT (address) \
                     DO UPDATE SET kind = EXCLUDED.kind, capacity = EXCLUDED.capacity",
                )
                .bind(&address)
                .bind(kind)
                .bind(request.capacity.unwrap_or(0))
                .execute(&mut *tx)
                .await?;
            }
            None => {}
        }
        crate::admin_audit::record_in(
            &mut *tx,
            &headers,
            ip,
            if created {
                "mailbox.create"
            } else {
                "mailbox.update"
            },
            &address,
            json!({
                "password_changed": password_changed,
                "disabled": request.disabled,
                "redirect_only": request.redirect_only,
                "domain_admin": request.domain_admin,
                "redirect_changed": request.redirect_to.is_some(),
                "expires_at": request.expires_at,
                "resource": request.resource,
            }),
        )
        .await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(created)
    }
    .await;
    match saved {
        Ok(created) => (
            if created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            },
            Json(json!({ "address": address, "created": created })),
        )
            .into_response(),
        Err(error) => db_error(error),
    }
}

/// Parse one RFC 4180 CSV line (handles quoted fields containing commas and `""`).
fn parse_csv_line(line: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while matches!(chars.peek(), Some(' ' | '\t')) {
            chars.next();
        }
        let mut field = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            let mut closed = false;
            while let Some(ch) = chars.next() {
                if ch == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        field.push('"');
                    } else {
                        closed = true;
                        break;
                    }
                } else {
                    field.push(ch);
                }
            }
            if !closed {
                return None;
            }
            while matches!(chars.peek(), Some(' ' | '\t')) {
                chars.next();
            }
            if matches!(chars.peek(), Some(c) if *c != ',') {
                return None;
            }
            fields.push(field);
        } else {
            while let Some(&ch) = chars.peek() {
                if ch == ',' {
                    break;
                }
                field.push(ch);
                chars.next();
            }
            fields.push(field.trim().to_owned());
        }
        match chars.next() {
            Some(',') => continue,
            None => return Some(fields),
            Some(_) => return None,
        }
    }
}

/// One CSV row: `address,name,password[,forward]` (forward: `;`-separated).
fn import_row(line: &str) -> Option<(String, String, String, Option<String>)> {
    let fields = parse_csv_line(line)?;
    if fields.len() < 3 || fields[0].is_empty() {
        return None;
    }
    let forward = fields
        .get(3)
        .filter(|f| !f.is_empty())
        .map(|f| f.replace(';', ","));
    Some((
        fields[0].to_ascii_lowercase(),
        fields[1].clone(),
        fields[2].clone(),
        forward,
    ))
}

/// Maximum password hashes per CSV import (each runs 100k SHA512-CRYPT rounds).
const MAX_IMPORT_HASHES: usize = 100;

/// Create or update many mailboxes from CSV; returns per-line results.
async fn import_mailboxes(
    State(state): State<Arc<MailboxAdminState>>,
    headers: HeaderMap,
    client: Client,
    body: String,
) -> Response {
    authorize!(state, headers);
    let ip = client_ip(client);
    let mut results = Vec::new();
    let mut hashed = 0usize;
    for (number, line) in body.lines().enumerate().take(1000) {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || (number == 0 && line.to_ascii_lowercase().starts_with("address,"))
        {
            continue;
        }
        let Some((address, name, password, forward)) = import_row(line) else {
            results.push(json!({ "line": number + 1, "ok": false, "error": "expected address,name,password[,forward]" }));
            continue;
        };
        let password = Zeroizing::new(password.into_bytes());
        let hash = if password.is_empty() {
            None
        } else if hashed >= MAX_IMPORT_HASHES {
            results.push(json!({ "line": number + 1, "address": address, "ok": false, "error": "too many password hashes in one import (max 100)" }));
            continue;
        } else if crate::admin_users::check_new_password(&password).is_err() {
            results.push(json!({ "line": number + 1, "address": address, "ok": false, "error": "password must be 12 to 1024 bytes" }));
            continue;
        } else {
            hashed += 1;
            let password = password.clone();
            match tokio::task::spawn_blocking(move || crate::admin_users::hash_password(&password))
                .await
            {
                Ok(Ok(hash)) => Some(hash),
                _ => {
                    results.push(json!({ "line": number + 1, "address": address, "ok": false, "error": "password hashing failed" }));
                    continue;
                }
            }
        };
        let password_changed = hash.is_some();
        // Each row commits with its own audit entry (the summary below is extra).
        let outcome = async {
            let mut tx = state.pool.begin().await?;
            let created = sqlx::query_scalar::<_, bool>(
                "SELECT rmail.admin_mailbox_upsert($1,$2,$3,NULL,$4,NULL,NULL)",
            )
            .bind(&address)
            .bind(Some(name).filter(|n| !n.is_empty()))
            .bind(hash)
            .bind(&forward)
            .fetch_one(&mut *tx)
            .await?;
            crate::admin_audit::record_in(
                &mut *tx,
                &headers,
                ip,
                if created {
                    "mailbox.create"
                } else {
                    "mailbox.update"
                },
                &address,
                json!({
                    "import": true,
                    "password_changed": password_changed,
                    "redirect_changed": forward.is_some(),
                }),
            )
            .await?;
            tx.commit().await?;
            Ok::<_, sqlx::Error>(created)
        }
        .await;
        results.push(match outcome {
            Ok(created) => {
                json!({ "line": number + 1, "address": address, "ok": true, "created": created })
            }
            Err(error) => {
                let message = match &error {
                    sqlx::Error::Database(db) => match db.code().as_deref() {
                        Some("22023") => "invalid input",
                        Some("23503") => "unknown domain",
                        Some("23505") => "already exists",
                        Some("55006") => "mailbox cleanup pending",
                        _ => "database error",
                    },
                    _ => "database unavailable",
                };
                json!({ "line": number + 1, "address": address, "ok": false, "error": message })
            }
        });
    }
    let ok = results.iter().filter(|r| r["ok"] == true).count();
    crate::admin_audit::record(
        &state.pool,
        &headers,
        ip,
        "mailbox.import",
        "",
        json!({ "rows": results.len(), "ok": ok }),
    )
    .await;
    Json(json!({ "results": results })).into_response()
}

async fn delete_mailbox(
    State(state): State<Arc<MailboxAdminState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
    client: Client,
) -> Response {
    authorize!(state, headers);
    let address = address.to_ascii_lowercase();
    if let Some(scope) = domain_scope(&headers)
        && !address_allowed(&scope, &address)
    {
        return outside();
    }
    let ip = client_ip(client);
    // One transaction: the identity, every record keyed by the address
    // (rmail.mailbox_forget, so a later mailbox with this address inherits
    // nothing), the reservation of the address until its stored data is
    // removed (migration 62) and the audit entry. A failure leaves
    // everything in place for a retry.
    let deleted = async {
        let mut tx = state.pool.begin().await?;
        lock_address(&mut tx, &address).await?;
        let home = sqlx::query_scalar::<_, Option<String>>("SELECT rmail.admin_mailbox_delete($1)")
            .bind(&address)
            .fetch_one(&mut *tx)
            .await?;
        if home.is_some() {
            crate::admin_audit::record_in(
                &mut *tx,
                &headers,
                ip,
                "mailbox.delete",
                &address,
                json!({}),
            )
            .await?;
        }
        tx.commit().await?;
        Ok::<_, sqlx::Error>(home.is_some())
    }
    .await;
    match deleted {
        Ok(true) => {}
        Ok(false) => return reply(StatusCode::NOT_FOUND, "no such mailbox"),
        Err(error) => return db_error(error),
    }
    // A live webmail session would recreate the Maildir on its next poll,
    // and the address's next owner would inherit it.
    if let Some(users) = &state.users
        && users.sign_out_everywhere(&address).await.is_none()
    {
        // The delete stands; other instances end theirs at their next re-check.
        eprintln!(
            "rmail: mailbox {address} deleted, but its sessions on other instances may last up to 60 s"
        );
    }
    crate::last_seen::forget_pending(&address);
    // The row is gone, so nothing delivers here any more; move the stored
    // mail away so a later mailbox with the same address starts empty.
    match state.finish_cleanup(&address).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(()) => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "mailbox deleted, but its stored mail, DAV data, Sieve script or quarantine share could not be removed yet; the address stays reserved and the cleanup is retried",
        ),
    }
}

/// How often cleanups a delete could not finish are retried.
const CLEANUP_RETRY: std::time::Duration = std::time::Duration::from_secs(300);
/// How long one instance holds a pending cleanup (after a crash in the
/// middle of one, the next retry waits this long).
const CLEANUP_LEASE: std::time::Duration = std::time::Duration::from_secs(900);

impl MailboxAdminState {
    /// Archive the stored mail of the deleted mailbox `address` and remove
    /// its DAV, Sieve, ActiveSync and quarantine data, then end the
    /// reservation of the address (migration 62). No transaction stays open
    /// across the file work (the pool is small): a lease on the reservation
    /// keeps other instances off it, and the reservation keeps a new owner
    /// out until the files are gone. `Err` (failed, or another instance is at
    /// it) keeps the reservation for [`Self::retry_cleanups`].
    async fn finish_cleanup(&self, address: &str) -> Result<(), ()> {
        // shortcut: file work longer than the lease lets a second instance
        // start over; use a session lock if a cleanup can take that long.
        // One time for every row of the claim (statement_timestamp): it names
        // this claim below, so a claim that outlived its lease ends or gives
        // back nothing that another instance (or a later delete) holds now.
        let claimed: Vec<(String, String)> = sqlx::query_as(
            "UPDATE rmail.mailbox_pending_cleanup \
             SET claimed_until = statement_timestamp() + make_interval(secs => $2) \
             WHERE address = $1 \
               AND (claimed_until IS NULL OR claimed_until <= clock_timestamp()) \
             RETURNING home, claimed_until::text",
        )
        .bind(address)
        .bind(CLEANUP_LEASE.as_secs_f64())
        .fetch_all(&self.pool)
        .await
        .map_err(drop)?;
        let lease = claimed.first().map(|(_, until)| until.clone());
        let homes: Vec<String> = claimed.into_iter().map(|(home, _)| home).collect();
        if homes.is_empty() {
            // Nothing pending, or claimed by another instance.
            let claimed = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM rmail.mailbox_pending_cleanup WHERE address = $1)",
            )
            .bind(address)
            .fetch_one(&self.pool)
            .await
            .map_err(drop)?;
            return if claimed { Err(()) } else { Ok(()) };
        }
        let removed = async {
            // No mailbox is created with a reserved address, but an activated
            // import may bring one: its mail is not the deleted mailbox's.
            // An activation between this check and the rename below is not
            // excluded (that would take the activation lock for the file work).
            // In any case: the Maildir path is the lower-case address.
            let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
            let exists = sqlx::query(MAILBOX_COLUMNS)
                .bind(domain)
                .fetch_all(&self.pool)
                .await
                .map_err(drop)?
                .iter()
                .any(|row| mailbox_row(row).address.eq_ignore_ascii_case(address));
            if exists {
                eprintln!(
                    "rmail: {address} exists again; the stored data of its deleted mailbox is left in place"
                );
                return Ok(());
            }
            let root = self.mail_root.clone();
            let home_roots = self.home_roots.clone();
            let cleanup = self.cleanup.clone();
            let target = address.to_owned();
            let homes = homes.clone();
            let removed = tokio::task::spawn_blocking(move || {
                archive_maildir(&root, &target)?;
                for home in &homes {
                    archive_home_override(&root, &home_roots, &target, home)?;
                }
                remove_address_data(&cleanup, &target)
            })
            .await;
            if matches!(removed, Ok(Ok(()))) {
                Ok(())
            } else {
                Err(())
            }
        }
        .await;
        // Done: end the reservation. Failed: give the lease back for the retry.
        let finish = match removed {
            Ok(()) => {
                "DELETE FROM rmail.mailbox_pending_cleanup \
                 WHERE address = $1 AND home = ANY($2) AND claimed_until = $3::timestamptz"
            }
            Err(()) => {
                "UPDATE rmail.mailbox_pending_cleanup SET claimed_until = NULL \
                 WHERE address = $1 AND home = ANY($2) AND claimed_until = $3::timestamptz"
            }
        };
        sqlx::query(finish)
            .bind(address)
            .bind(&homes)
            .bind(lease)
            .execute(&self.pool)
            .await
            .map_err(drop)?;
        removed
    }

    /// Finish the cleanups of deleted mailboxes that are still pending (a
    /// crash or a full disk during the delete). Returns how many remain;
    /// `Err` when they could not be listed.
    pub async fn retry_cleanups(&self) -> Result<usize, sqlx::Error> {
        let pending = sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT address FROM rmail.mailbox_pending_cleanup ORDER BY address LIMIT 1000",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut left = 0;
        for address in pending {
            if self.finish_cleanup(&address).await.is_err() {
                eprintln!(
                    "rmail: stored data of the deleted mailbox {address} is not removed yet; the address stays reserved"
                );
                left += 1;
            }
        }
        Ok(left)
    }

    /// [`Self::retry_cleanups`] at start and every [`CLEANUP_RETRY`]; what a
    /// pass leaves pending shows as degraded (`mailbox_cleanup_pending`).
    pub async fn retry_cleanups_loop(
        self: Arc<Self>,
        health: crate::ops_health::Health,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        loop {
            // A pass that could not list them says nothing about what is pending.
            if let Ok(left) = self.retry_cleanups().await {
                health.set_mailbox_cleanup_pending(left > 0);
            }
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep(CLEANUP_RETRY) => {}
            }
        }
    }
}

/// The path's mailbox address, lower-cased: refused outside a domain admin's
/// domains, and checked before it is joined into any file path.
// The error is the refusal handed straight back to the client.
#[allow(clippy::result_large_err)]
fn target(headers: &HeaderMap, address: &str) -> Result<String, Response> {
    let address = address.trim().to_ascii_lowercase();
    if let Some(scope) = domain_scope(headers)
        && !address_allowed(&scope, &address)
    {
        return Err(outside());
    }
    let valid = address.rsplit_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && !local.starts_with('.') && crate::admin_scope::valid_domain(domain)
    }) && crate::dav_server::valid_segment(&address);
    if !valid {
        return Err(reply(StatusCode::BAD_REQUEST, "invalid address"));
    }
    Ok(address)
}

/// Serializes a mailbox delete with share grants naming the address (both
/// take it inside their transaction), so a grant can never be created for a
/// mailbox whose delete is committing.
pub(crate) async fn lock_address(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    address: &str,
) -> Result<(), sqlx::Error> {
    // Class key "rmab" (rmail mailbox), then the address hash.
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(1919770978, pg_catalog.hashtext($1))")
        .bind(address)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

/// One mailbox of the active identity generation.
async fn find_mailbox(
    executor: impl sqlx::PgExecutor<'_>,
    address: &str,
) -> Result<Option<MailboxRow>, sqlx::Error> {
    let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
    let rows = sqlx::query(MAILBOX_COLUMNS)
        .bind(domain)
        .fetch_all(executor)
        .await?;
    Ok(rows
        .iter()
        .map(mailbox_row)
        .find(|mailbox| mailbox.address.eq_ignore_ascii_case(address)))
}

/// Everything the detail page needs beyond the list: aliases and groups
/// that deliver here, shares, the Sieve script (read-only), creation time of
/// the stored mail and last activity. Devices and sign-ins come from the
/// ActiveSync and sign-in log endpoints.
async fn mailbox_detail(
    State(state): State<Arc<MailboxAdminState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
) -> Response {
    authorize!(state, headers);
    let address = match target(&headers, &address) {
        Ok(address) => address,
        Err(response) => return response,
    };
    let rows = match sqlx::query(MAILBOX_COLUMNS)
        .bind(None::<String>)
        .fetch_all(&state.pool)
        .await
    {
        Ok(rows) => rows,
        Err(error) => return db_error(error),
    };
    let all: Vec<MailboxRow> = rows.iter().map(mailbox_row).collect();
    let Some(mut mailbox) = all
        .iter()
        .find(|m| m.address.eq_ignore_ascii_case(&address))
        .cloned()
    else {
        return reply(StatusCode::NOT_FOUND, "no such mailbox");
    };
    let scope = domain_scope(&headers);
    let aliases: Vec<_> = all
        .iter()
        .filter(|alias| !alias.address.eq_ignore_ascii_case(&address))
        .filter(|alias| {
            scope
                .as_ref()
                .is_none_or(|scope| address_allowed(scope, &alias.address))
        })
        .filter(|alias| {
            alias
                .redirect_to
                .as_deref()
                .unwrap_or_default()
                .split(',')
                .any(|target| target.trim().eq_ignore_ascii_case(&address))
        })
        .map(|alias| {
            json!({
                "address": alias.address,
                "name": alias.name,
                "redirect_only": alias.redirect_only,
                "members": alias.redirect_to.as_deref().unwrap_or_default().split(',').filter(|m| !m.trim().is_empty()).count(),
                "disabled": alias.disabled,
            })
        })
        .collect();
    if let Some((at, via)) = crate::last_seen::one(&state.pool, &address).await {
        mailbox.last_seen = Some(at);
        mailbox.last_seen_via = Some(via);
    }
    if let Some((at, expired)) = expiries_for(&state.pool, std::slice::from_ref(&address))
        .await
        .remove(&address)
    {
        mailbox.expires_at = Some(at);
        mailbox.expired = expired;
    }
    let shares: Vec<String> = sqlx::query_scalar(
        "SELECT member FROM rmail.mailbox_shares WHERE mailbox = $1 ORDER BY member",
    )
    .bind(&address)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    mailbox.shared = !shares.is_empty();
    let can_open: Vec<String> = sqlx::query_scalar(
        "SELECT mailbox FROM rmail.mailbox_shares WHERE member = $1 ORDER BY mailbox",
    )
    .bind(&address)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    // Like the aliases: a domain admin sees only addresses of its domains.
    let in_scope = |list: Vec<String>| -> Vec<String> {
        list.into_iter()
            .filter(|other| {
                scope
                    .as_ref()
                    .is_none_or(|scope| address_allowed(scope, other))
            })
            .collect()
    };
    let (shares, can_open) = (in_scope(shares), in_scope(can_open));
    let (local, domain) = address.rsplit_once('@').unwrap_or_default();
    let maildir = state.mail_root.join(domain).join(local);
    let sieve_dir = state.cleanup.sieve_dir.clone();
    let sieve_name = format!("{address}.sieve");
    let (created, script) = tokio::task::spawn_blocking(move || {
        let created = std::fs::metadata(&maildir)
            .and_then(|meta| meta.created())
            .ok()
            .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|at| at.as_secs());
        // Read-only view of the user's filter script, at most 64 KiB. Try
        // the exact lower-case name first before falling back to a directory scan.
        let script = sieve_dir.as_ref().and_then(|dir| {
            let direct = std::fs::File::open(dir.join(&sieve_name));
            let file = match direct {
                Ok(file) => file,
                Err(_) => {
                    let path = std::fs::read_dir(dir)
                        .ok()?
                        .flatten()
                        .find(|entry| {
                            entry
                                .file_name()
                                .to_string_lossy()
                                .eq_ignore_ascii_case(&sieve_name)
                        })?
                        .path();
                    std::fs::File::open(path).ok()?
                }
            };
            let mut text = String::new();
            file.take(64 * 1024).read_to_string(&mut text).ok()?;
            Some(text)
        });
        (created, script)
    })
    .await
    .unwrap_or_default();
    Json(json!({
        "mailbox": mailbox,
        "created": created,
        "aliases": aliases,
        "shares": shares,
        "can_open": can_open,
        "sieve": {
            "configured": state.cleanup.sieve_dir.is_some(),
            "script": script,
        },
    }))
    .into_response()
}

/// Sign out everywhere: end the mailbox's webmail (and quarantine/PIM)
/// sessions and its imported passkey session passwords. IMAP, SMTP,
/// DAV and ActiveSync clients sign in with the password on each connection,
/// so they keep working until the password changes.
async fn sign_out(
    State(state): State<Arc<MailboxAdminState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
    client: Client,
) -> Response {
    authorize!(state, headers);
    let address = match target(&headers, &address) {
        Ok(address) => address,
        Err(response) => return response,
    };
    let sessions = match &state.users {
        Some(users) => match users.sign_out_everywhere(&address).await {
            Some(count) => count,
            None => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "error": "sessions on other instances could not be ended" })),
                )
                    .into_response();
            }
        },
        None => 0,
    };
    let imported = sqlx::query_scalar::<_, i64>("SELECT rmail.admin_mailbox_revoke_sessions($1)")
        .bind(&address)
        .fetch_one(&state.pool)
        .await;
    crate::admin_audit::record(
        &state.pool,
        &headers,
        client_ip(client),
        "mailbox.signout",
        &address,
        json!({
            "sessions": sessions,
            "session_passwords": imported.as_ref().ok(),
            "partial": imported.is_err(),
        }),
    )
    .await;
    match imported {
        Ok(passwords) => {
            Json(json!({ "sessions": sessions, "session_passwords": passwords })).into_response()
        }
        Err(error) => db_error(error),
    }
}

/// Sign in as this user: a one-time code (60 s) the admin's browser hands to
/// the webmail, which trades it for a session marked as the admin's
/// (`POST /api/v1/user/session/impersonate`). Admin accounts only (not
/// domain admins or API tokens), right after step-up; audited, the user is
/// not notified.
async fn impersonate(
    State(state): State<Arc<MailboxAdminState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
    client: Client,
) -> Response {
    authorize!(state, headers);
    if domain_scope(&headers).is_some() {
        return outside();
    }
    let address = match target(&headers, &address) {
        Ok(address) => address,
        Err(response) => return response,
    };
    let now = crate::failure_throttle::now_ms();
    let Some(admin) = state
        .admin_sessions
        .as_ref()
        .and_then(|sessions| sessions.session_admin(&headers, now))
    else {
        return reply(
            StatusCode::FORBIDDEN,
            "only a signed-in admin account can sign in as a user",
        );
    };
    if state
        .admin_sessions
        .as_ref()
        .and_then(|sessions| sessions.recently_verified(&headers, now))
        != Some(true)
    {
        return reply(StatusCode::FORBIDDEN, "reauth_required");
    }
    let Some(users) = &state.users else {
        return reply(StatusCode::NOT_FOUND, "the webmail is not available");
    };
    match find_mailbox(&state.pool, &address).await {
        Ok(Some(mailbox)) if !mailbox.disabled => {}
        Ok(Some(_)) => return reply(StatusCode::FORBIDDEN, "the mailbox is disabled"),
        Ok(None) => return reply(StatusCode::NOT_FOUND, "no such mailbox"),
        Err(error) => return db_error(error),
    }
    // Never an unrecorded sign-in: the code exists only after the audit row commits.
    if crate::admin_audit::try_record(
        &state.pool,
        &headers,
        client_ip(client),
        "mailbox.impersonate",
        &address,
        json!({ "admin": admin, "session_secs": 3600 }),
    )
    .await
    .is_err()
    {
        return reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the audit log is unavailable, not signed in",
        );
    }
    let Some(code) = users.impersonation_code(&address, &admin).await else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "try again in a minute");
    };
    Json(json!({ "code": code })).into_response()
}

/// SHA512-crypt rounds of app passwords: they are long random secrets, so
/// a low cost suffices, and every mail-client sign-in checks all of them.
const APP_PASSWORD_ROUNDS: u32 = 5_000;

/// App passwords of a mailbox: name, created and last used; never the hash.
async fn list_app_passwords(
    State(state): State<Arc<MailboxAdminState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
) -> Response {
    authorize!(state, headers);
    let address = match target(&headers, &address) {
        Ok(address) => address,
        Err(response) => return response,
    };
    match app_password_list(&state.pool, &address).await {
        Ok(list) => Json(json!({ "app_passwords": list })).into_response(),
        Err(response) => response,
    }
}

/// App passwords of `address` (id, name, created, last used); never the
/// hash. Shared with the webmail's own-mailbox list.
#[allow(clippy::result_large_err)] // the error is the finished HTTP refusal
pub(crate) async fn app_password_list(
    pool: &PgPool,
    address: &str,
) -> Result<Vec<serde_json::Value>, Response> {
    let rows = sqlx::query_as::<_, (i64, String, i64, Option<i64>)>(
        "SELECT id, name, extract(epoch FROM created_at)::bigint,
            extract(epoch FROM last_used_at)::bigint
         FROM rmail.mailbox_app_passwords WHERE address = $1 ORDER BY id",
    )
    .bind(address)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    Ok(rows
        .into_iter()
        .map(|(id, name, created, last_used)| {
            json!({ "id": id, "name": name, "created": created, "last_used": last_used })
        })
        .collect())
}

#[derive(Deserialize)]
struct AppPasswordRequest {
    name: String,
}

/// Create an app password; the plaintext is in this reply only.
async fn add_app_password(
    State(state): State<Arc<MailboxAdminState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<AppPasswordRequest>,
) -> Response {
    authorize!(state, headers);
    let address = match target(&headers, &address) {
        Ok(address) => address,
        Err(response) => return response,
    };
    let (id, name, password) = match app_password_add(&state.pool, &address, &request.name).await {
        Ok(created) => created,
        Err(response) => return response,
    };
    let _ = crate::admin_audit::spawn_record(
        &state.pool,
        &headers,
        client_ip(client),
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
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

/// App passwords one mailbox may create per [`APP_PASSWORD_WINDOW`]: the
/// stored count is capped, but create-and-revoke churn is not.
const APP_PASSWORDS_PER_WINDOW: usize = 20;
const APP_PASSWORD_WINDOW: std::time::Duration = std::time::Duration::from_secs(3600);

/// Record one creation for `address`; false when the window is full.
/// shortcut: per process; several web instances each allow the full rate.
static APP_PASSWORDS_RECENT: std::sync::LazyLock<
    std::sync::Mutex<
        std::collections::HashMap<String, std::collections::VecDeque<std::time::Instant>>,
    >,
> = std::sync::LazyLock::new(Default::default);

/// Undo the last [`app_password_rate_ok`] of `address` (creation failed).
fn app_password_rate_release(address: &str) {
    if let Ok(mut recent) = APP_PASSWORDS_RECENT.lock()
        && let Some(times) = recent.get_mut(address)
    {
        times.pop_back();
    }
}

fn app_password_rate_ok(address: &str, now: std::time::Instant) -> bool {
    let Ok(mut recent) = APP_PASSWORDS_RECENT.lock() else {
        return false;
    };
    recent.retain(|_, times| {
        times.retain(|at| now.duration_since(*at) < APP_PASSWORD_WINDOW);
        !times.is_empty()
    });
    let times = recent.entry(address.to_owned()).or_default();
    if times.len() >= APP_PASSWORDS_PER_WINDOW {
        return false;
    }
    times.push_back(now);
    true
}

/// Create an app password for the mailbox `address` (lowercase, checked):
/// `(id, trimmed name, plaintext)`. 404 without such a mailbox, 409 at the
/// limit (migration 50). The caller audits and shows the plaintext once.
#[allow(clippy::result_large_err)] // the error is the finished HTTP refusal
pub(crate) async fn app_password_add(
    pool: &PgPool,
    address: &str,
    name: &str,
) -> Result<(i64, String, Zeroizing<String>), Response> {
    let name = name.trim().to_owned();
    if name.is_empty() || name.len() > 100 || name.chars().any(char::is_control) {
        return Err(reply(
            StatusCode::BAD_REQUEST,
            "give the app password a name",
        ));
    }
    let key = address.to_ascii_lowercase();
    if !app_password_rate_ok(&key, std::time::Instant::now()) {
        return Err(reply(
            StatusCode::TOO_MANY_REQUESTS,
            "too many app passwords created for this mailbox; try again in an hour",
        ));
    }
    let created = app_password_create(pool, address, name).await;
    if created.is_err() {
        // Only created passwords count against the rate.
        app_password_rate_release(&key);
    }
    created
}

#[allow(clippy::result_large_err)] // the error is the finished HTTP refusal
async fn app_password_create(
    pool: &PgPool,
    address: &str,
    name: String,
) -> Result<(i64, String, Zeroizing<String>), Response> {
    let domain = address
        .rsplit_once('@')
        .map(|(_, domain)| domain.to_owned());
    // 80 random bits, grouped for typing on a phone.
    let Some(raw) = crate::util::random_hex(10) else {
        return Err(reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "password generation failed",
        ));
    };
    let password = Zeroizing::new(
        raw.as_bytes()
            .chunks(4)
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
            .collect::<Vec<_>>()
            .join("-"),
    );
    let secret = Zeroizing::new(password.as_bytes().to_vec());
    let hash = match tokio::task::spawn_blocking(move || {
        crate::admin_users::hash_with_rounds(&secret, APP_PASSWORD_ROUNDS)
    })
    .await
    {
        Ok(Ok(hash)) => hash,
        _ => {
            return Err(reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "password hashing failed",
            ));
        }
    };
    // Under the mailbox delete's address lock: the mailbox exists when the
    // row is added, and a delete committing meanwhile removes it with the rest.
    let added = async {
        let mut tx = pool.begin().await?;
        lock_address(&mut tx, address).await?;
        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM rmail.admin_mailbox_list($1)
                WHERE lower(address) = $2 AND NOT redirect_only)",
        )
        .bind(&domain)
        .bind(address)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            return Ok(None);
        }
        let id = sqlx::query_scalar::<_, Option<i64>>(
            "SELECT rmail.mailbox_app_password_add($1, $2, $3)",
        )
        .bind(address)
        .bind(&name)
        .bind(&hash)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(Some(id))
    }
    .await;
    match added {
        Ok(None) => Err(reply(StatusCode::NOT_FOUND, "no such mailbox")),
        Ok(Some(Some(id))) => Ok((id, name, password)),
        Ok(Some(None)) => Err(reply(
            StatusCode::CONFLICT,
            "this mailbox already has the most app passwords; revoke one first",
        )),
        Err(error) => Err(db_error(error)),
    }
}

/// Revoke an app password: clients using it are refused from their next
/// sign-in (SMTP and DAV proofs bound to it end as well).
async fn revoke_app_password(
    State(state): State<Arc<MailboxAdminState>>,
    Path((address, id)): Path<(String, i64)>,
    headers: HeaderMap,
    client: Client,
) -> Response {
    authorize!(state, headers);
    let address = match target(&headers, &address) {
        Ok(address) => address,
        Err(response) => return response,
    };
    if let Err(response) = app_password_revoke(&state.pool, &address, id).await {
        return response;
    }
    let _ = crate::admin_audit::spawn_record(
        &state.pool,
        &headers,
        client_ip(client),
        "mailbox.app_password.revoke",
        &address,
        json!({ "id": id }),
    )
    .await;
    StatusCode::NO_CONTENT.into_response()
}

/// Delete app password `id` of `address`; 404 when it belongs to another.
#[allow(clippy::result_large_err)] // the error is the finished HTTP refusal
pub(crate) async fn app_password_revoke(
    pool: &PgPool,
    address: &str,
    id: i64,
) -> Result<(), Response> {
    match sqlx::query("DELETE FROM rmail.mailbox_app_passwords WHERE address = $1 AND id = $2")
        .bind(address)
        .bind(id)
        .execute(pool)
        .await
    {
        Ok(done) if done.rows_affected() == 1 => Ok(()),
        Ok(_) => Err(reply(StatusCode::NOT_FOUND, "no such app password")),
        Err(error) => Err(db_error(error)),
    }
}

/// A one-time configuration profile link (and QR codes) for a phone. The
/// profile carries no password unless `app_password` asks for a new one in
/// it; creating one is audited (without the link or the password).
async fn device_setup(
    State(state): State<Arc<MailboxAdminState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
    client: Client,
    body: axum::body::Bytes,
) -> Response {
    authorize!(state, headers);
    let address = match target(&headers, &address) {
        Ok(address) => address,
        Err(response) => return response,
    };
    let request = match crate::device_setup::SetupRequest::parse(&body) {
        Ok(request) => request,
        Err(response) => return response,
    };
    let Some(setup) = state.device_setup.as_ref() else {
        return reply(StatusCode::NOT_FOUND, "device setup is not available");
    };
    let domain = address
        .rsplit_once('@')
        .map(|(_, domain)| domain.to_owned());
    let rows = match sqlx::query(MAILBOX_COLUMNS)
        .bind(domain)
        .fetch_all(&state.pool)
        .await
    {
        Ok(rows) => rows,
        Err(error) => return db_error(error),
    };
    let Some(mailbox) = rows
        .iter()
        .map(mailbox_row)
        .find(|mailbox| mailbox.address.eq_ignore_ascii_case(&address))
    else {
        return reply(StatusCode::NOT_FOUND, "no such mailbox");
    };
    if mailbox.disabled {
        return reply(
            StatusCode::CONFLICT,
            "disabled mailboxes cannot create device setup links",
        );
    }
    if mailbox.redirect_only {
        return reply(
            StatusCode::CONFLICT,
            "forward-only addresses have no mailbox",
        );
    }
    let ip = client_ip(client);
    let created = if request.app_password {
        setup
            .create_with_app_password(
                &state.pool,
                &address,
                mailbox.name.as_deref(),
                request.exchange,
            )
            .await
    } else {
        setup
            .create(&address, mailbox.name.as_deref(), request.exchange)
            .await
    };
    match created {
        Ok(value) => {
            let app_password = value.get("app_password").cloned();
            // Both entries are started before awaiting either (see spawn_record).
            let added = app_password.as_ref().map(|added| {
                crate::admin_audit::spawn_record(
                    &state.pool,
                    &headers,
                    ip,
                    "mailbox.app_password.add",
                    &address,
                    json!({ "id": added["id"], "name": added["name"], "device_setup": true }),
                )
            });
            let setup = crate::admin_audit::spawn_record(
                &state.pool,
                &headers,
                ip,
                "mailbox.device_setup",
                &address,
                json!({ "exchange": request.exchange, "app_password": app_password.map(|added| added["id"].clone()) }),
            );
            if let Some(added) = added {
                let _ = added.await;
            }
            let _ = setup.await;
            let mut response = Json(value).into_response();
            response.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            response
        }
        Err(response) => response,
    }
}

#[derive(Deserialize)]
struct ShareRequest {
    member: String,
}

async fn list_shares(
    State(state): State<Arc<MailboxAdminState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
) -> Response {
    authorize!(state, headers);
    let address = match target(&headers, &address) {
        Ok(address) => address,
        Err(response) => return response,
    };
    match sqlx::query_scalar::<_, String>(
        "SELECT member FROM rmail.mailbox_shares WHERE mailbox = $1 ORDER BY member",
    )
    .bind(&address)
    .fetch_all(&state.pool)
    .await
    {
        Ok(members) => Json(json!({ "members": members })).into_response(),
        Err(error) => db_error(error),
    }
}

/// Let `member` open this mailbox (read-only) in its webmail. Both must be
/// mailboxes with storage; a domain admin grants only within its domains.
async fn add_share(
    State(state): State<Arc<MailboxAdminState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<ShareRequest>,
) -> Response {
    authorize!(state, headers);
    let address = match target(&headers, &address) {
        Ok(address) => address,
        Err(response) => return response,
    };
    let member = match target(&headers, &request.member) {
        Ok(member) => member,
        Err(response) => return response,
    };
    if member == address {
        return reply(
            StatusCode::BAD_REQUEST,
            "a mailbox cannot be shared with itself",
        );
    }
    let ip = client_ip(client);
    // Check both mailboxes and insert under their delete locks (taken in a
    // fixed order), so a concurrent delete either sees the grant and removes
    // it or finishes first and the check fails. The audit entry commits with
    // the grant.
    let granted = async {
        let mut tx = state.pool.begin().await?;
        let mut locks = [&address, &member];
        locks.sort();
        for candidate in locks {
            lock_address(&mut tx, candidate).await?;
        }
        for candidate in [&address, &member] {
            match find_mailbox(&mut *tx, candidate).await? {
                Some(mailbox) if !mailbox.redirect_only => {}
                Some(_) => return Ok(Err(StatusCode::BAD_REQUEST)),
                None => return Ok(Err(StatusCode::NOT_FOUND)),
            }
        }
        sqlx::query(
            "INSERT INTO rmail.mailbox_shares(mailbox, member) VALUES($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(&address)
        .bind(&member)
        .execute(&mut *tx)
        .await?;
        crate::admin_audit::record_in(
            &mut *tx,
            &headers,
            ip,
            "mailbox.share",
            &address,
            json!({ "member": member }),
        )
        .await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(Ok(()))
    }
    .await;
    match granted {
        Ok(Ok(())) => {}
        Ok(Err(StatusCode::BAD_REQUEST)) => {
            return reply(
                StatusCode::BAD_REQUEST,
                "forward-only addresses have no mailbox to share",
            );
        }
        Ok(Err(_)) => return reply(StatusCode::NOT_FOUND, "no such mailbox"),
        Err(error) => return db_error(error),
    }
    Json(json!({ "mailbox": address, "member": member })).into_response()
}

async fn remove_share(
    State(state): State<Arc<MailboxAdminState>>,
    Path((address, member)): Path<(String, String)>,
    headers: HeaderMap,
    client: Client,
) -> Response {
    authorize!(state, headers);
    let address = match target(&headers, &address) {
        Ok(address) => address,
        Err(response) => return response,
    };
    // Revoking only narrows access: the member may be outside the scope.
    let member = member.trim().to_ascii_lowercase();
    let ip = client_ip(client);
    // The audit entry commits with the revocation.
    let removed = async {
        let mut tx = state.pool.begin().await?;
        let done =
            sqlx::query("DELETE FROM rmail.mailbox_shares WHERE mailbox = $1 AND member = $2")
                .bind(&address)
                .bind(&member)
                .execute(&mut *tx)
                .await?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        crate::admin_audit::record_in(
            &mut *tx,
            &headers,
            ip,
            "mailbox.unshare",
            &address,
            json!({ "member": member }),
        )
        .await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(true)
    }
    .await;
    match removed {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => reply(StatusCode::NOT_FOUND, "no such share"),
        Err(error) => db_error(error),
    }
}

#[derive(Deserialize)]
struct NotifyRequest {
    enabled: bool,
}

async fn get_quota_notify(
    State(state): State<Arc<MailboxAdminState>>,
    headers: HeaderMap,
) -> Response {
    authorize!(state, headers);
    match crate::quota_cli::notices_enabled(&state.pool).await {
        Ok(enabled) => Json(json!({ "enabled": enabled })).into_response(),
        Err(error) => db_error(error),
    }
}

async fn put_quota_notify(
    State(state): State<Arc<MailboxAdminState>>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<NotifyRequest>,
) -> Response {
    authorize!(state, headers);
    if let Err(error) = sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(crate::quota_cli::NOTIFY_KEY)
    .bind(json!({ "enabled": request.enabled }))
    .execute(&state.pool)
    .await
    {
        return db_error(error);
    }
    crate::admin_audit::record(
        &state.pool,
        &headers,
        client_ip(client),
        "quota.notify",
        "",
        json!({ "enabled": request.enabled }),
    )
    .await;
    Json(json!({ "enabled": request.enabled })).into_response()
}

#[derive(Deserialize)]
struct EmptyRequest {
    #[serde(default)]
    confirm: bool,
}

/// Empty a mailbox: every message of every folder moves to the
/// `deleted-mail/` archive (purged after [`DELETED_MAIL_RETENTION`]). The
/// account, its folders, settings and data outside the Maildir stay.
async fn empty_mailbox(
    State(state): State<Arc<MailboxAdminState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<EmptyRequest>,
) -> Response {
    authorize!(state, headers);
    if !request.confirm {
        return reply(StatusCode::BAD_REQUEST, "confirm must be true");
    }
    let address = address.trim().to_ascii_lowercase();
    // A domain-scoped admin may only empty mailboxes of its own domains,
    // like delete/create/list.
    if let Some(scope) = domain_scope(&headers)
        && !address_allowed(&scope, &address)
    {
        return outside();
    }
    let Some((_, domain)) = address.rsplit_once('@') else {
        return reply(StatusCode::BAD_REQUEST, "invalid address");
    };
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM rmail.admin_mailbox_list($1) WHERE lower(address) = $2)",
    )
    .bind(domain)
    .bind(&address)
    .fetch_one(&state.pool)
    .await;
    match exists {
        Ok(true) => {}
        Ok(false) => return reply(StatusCode::NOT_FOUND, "no such mailbox"),
        Err(error) => return db_error(error),
    }
    // shortcut: home-override Maildirs (legacy layout) are not emptied here;
    // resolve them like delivery does if that layout needs this action.
    if !state.home_roots.is_empty() {
        return reply(
            StatusCode::CONFLICT,
            "emptying is not available with HOME_OVERRIDE_ROOTS",
        );
    }
    let root = state.mail_root.clone();
    let target = address.clone();
    let moved =
        tokio::task::spawn_blocking(move || empty_maildir(&root, &target, crate::util::unix_now()))
            .await;
    let moved = match moved {
        Ok(Ok(moved)) => moved,
        _ => {
            return reply(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the mailbox could not be emptied completely; try again",
            );
        }
    };
    crate::admin_audit::record(
        &state.pool,
        &headers,
        client_ip(client),
        "mailbox.empty",
        &address,
        json!({ "messages": moved }),
    )
    .await;
    Json(json!({ "moved": moved })).into_response()
}

/// Move the messages (`cur/`, `new/`) of the Maildir at
/// `<root>/<domain>/<user>/Maildir` and of each of its `.Folder` subfolders to
/// `<root>/../deleted-mail/<domain>/<user>-<unix>-emptied/<folder>/`. Folders, `tmp/`
/// (deliveries in progress) and index files stay. Returns the message count.
fn empty_maildir(root: &std::path::Path, address: &str, now: u64) -> std::io::Result<usize> {
    let (user, domain) = address
        .rsplit_once('@')
        .ok_or(std::io::ErrorKind::InvalidInput)?;
    if [user, domain]
        .iter()
        .any(|part| part.is_empty() || part.starts_with('.') || part.contains(['/', '\\']))
    {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let maildir = root.join(domain).join(user).join("Maildir");
    if !maildir.is_dir() {
        return Ok(0);
    }
    let mut folders = vec![(String::from("INBOX"), maildir.clone())];
    for entry in std::fs::read_dir(&maildir)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') && name.len() > 1 && entry.file_type()?.is_dir() {
            folders.push((name, entry.path()));
        }
    }
    let suffix = crate::util::random_hex(4).unwrap_or_default();
    let archive = root
        .parent()
        .ok_or(std::io::ErrorKind::InvalidInput)?
        .join("deleted-mail")
        .join(domain)
        .join(format!("{user}-{now}-{suffix}-emptied"));
    let mut moved = 0;
    for (name, folder) in folders {
        for part in ["cur", "new"] {
            let source = folder.join(part);
            let Ok(entries) = std::fs::read_dir(&source) else {
                continue;
            };
            for entry in entries.flatten() {
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let destination = archive.join(&name).join(part);
                std::fs::create_dir_all(&destination)?;
                std::fs::rename(entry.path(), destination.join(entry.file_name()))?;
                moved += 1;
            }
        }
    }
    Ok(moved)
}

/// Move `<root>/<domain>/<user>` to `<root>/../deleted-mail/<domain>/<user>-<unix>`.
fn archive_maildir(root: &std::path::Path, address: &str) -> std::io::Result<()> {
    let (user, domain) = address
        .rsplit_once('@')
        .ok_or(std::io::ErrorKind::InvalidInput)?;
    if [user, domain]
        .iter()
        .any(|part| part.is_empty() || part.starts_with('.') || part.contains(['/', '\\']))
    {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let source = root.join(domain).join(user);
    // Only a real directory is a mailbox: DKIM keeps its key files beside the
    // mailboxes (`<domain>/private`, `selector`), and those must stay.
    if !std::fs::symlink_metadata(&source).is_ok_and(|meta| meta.is_dir()) {
        return Ok(());
    }
    let archive = root
        .parent()
        .ok_or(std::io::ErrorKind::InvalidInput)?
        .join("deleted-mail")
        .join(domain);
    std::fs::create_dir_all(&archive)?;
    std::fs::rename(
        &source,
        archive.join(format!("{user}-{}", crate::util::unix_now())),
    )
}

/// With home overrides on, delivery uses `<home>/Maildir` (inside an allowed
/// root); move that home into the archive too. Same resolver as delivery, so a
/// home outside the allowed roots is never touched.
fn archive_home_override(
    root: &std::path::Path,
    home_roots: &[std::path::PathBuf],
    address: &str,
    home: &str,
) -> std::io::Result<()> {
    if home_roots.is_empty() {
        return Ok(());
    }
    let (user, domain) = address
        .rsplit_once('@')
        .ok_or(std::io::ErrorKind::InvalidInput)?;
    let identity = crate::imap::AuthenticatedUser {
        username: user.to_owned(),
        domain: Some(domain.to_owned()),
    };
    let Ok(maildir) = crate::mail_home::resolve_user_maildir(
        root,
        &identity,
        Some(std::path::Path::new(home)),
        home_roots,
    ) else {
        return Ok(());
    };
    // Never move an allowed root (or the mail root) itself: other users live
    // there. Only a real directory is a home (a DKIM key file is not).
    let Some(home_dir) = maildir.parent().filter(|dir| {
        std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir())
            && *dir != root
            && !home_roots.iter().any(|allowed| allowed.as_path() == *dir)
    }) else {
        return Ok(());
    };
    let archive = root
        .parent()
        .ok_or(std::io::ErrorKind::InvalidInput)?
        .join("deleted-mail")
        .join(domain);
    std::fs::create_dir_all(&archive)?;
    std::fs::rename(
        home_dir,
        archive.join(format!("{user}-{}-home", crate::util::unix_now())),
    )
}

/// DAV collections, share grants to the address, its Sieve script, its
/// ActiveSync device partnerships and its share of held quarantine messages.
fn remove_address_data(cleanup: &Cleanup, address: &str) -> std::io::Result<()> {
    if !crate::dav_server::valid_segment(address) || !address.contains('@') {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    if let Some(dav_root) = &cleanup.dav_root {
        let own = dav_root.join(address);
        if own.exists() {
            std::fs::remove_dir_all(own)?;
        }
        for (owner, kind, collection, shares) in crate::dav_server::all_shares(dav_root) {
            if shares
                .iter()
                .any(|share| share.address.eq_ignore_ascii_case(address))
            {
                // Re-read under the share lock so a concurrent grant is kept.
                crate::dav_server::update_shares(dav_root, &owner, kind, &collection, |list| {
                    list.retain(|share| !share.address.eq_ignore_ascii_case(address));
                })?;
            }
        }
    }
    if let Some(sieve_dir) = &cleanup.sieve_dir {
        // Every case variant: the store treats names case-insensitively.
        let wanted = format!("{address}.sieve").to_ascii_lowercase();
        let entries = match std::fs::read_dir(sieve_dir) {
            Ok(entries) => entries.collect::<Result<Vec<_>, _>>()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        for entry in entries {
            if entry.file_name().to_string_lossy().to_ascii_lowercase() == wanted {
                match std::fs::remove_file(entry.path()) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                        return Err(error);
                    }
                    _ => {}
                }
            }
        }
        // ManageSieve's inactive scripts of this mailbox go too, so a new
        // mailbox with the same address does not inherit them.
        let state = sieve_dir
            .join("managesieve")
            .join(format!("{}.json", address.to_ascii_lowercase()));
        match std::fs::remove_file(state) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        // Delivery uses the shared, cached scripts: drop the deleted one now.
        if crate::sieve_store::SieveLibrary::reload_shared(sieve_dir).is_err() {
            eprintln!(
                "sieve: reload after mailbox delete failed; the previous scripts stay active"
            );
        }
    }
    if let Some(root) = &cleanup.activesync_root {
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries.collect::<Result<Vec<_>, _>>()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        for entry in entries {
            if entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case(address)
                && entry.file_type()?.is_dir()
            {
                std::fs::remove_dir_all(entry.path())?;
            }
        }
    }
    if let Some(store) = &cleanup.quarantine {
        let held = store
            .list(Some(address))
            .map_err(|_| std::io::Error::other("quarantine unavailable"))?;
        // Drops only this address's share; a message held for others stays.
        for message in held {
            store
                .delete(&message.id, Some(address))
                .map_err(|_| std::io::Error::other("quarantine unavailable"))?;
        }
    }
    Ok(())
}

/// Remove archives under `archive_root` (`deleted-mail/<domain>/<entry>`)
/// older than `max_age`, by the archive time in the entry name
/// (`<user>-<unix>`, `<user>-<unix>-home` or `<user>-<unix>-emptied`).
/// Returns how many went.
pub fn purge_deleted_mail(
    archive_root: &std::path::Path,
    max_age: std::time::Duration,
    now: u64,
) -> std::io::Result<usize> {
    let cutoff = now.saturating_sub(max_age.as_secs());
    let mut removed = 0;
    let domains = match std::fs::read_dir(archive_root) {
        Ok(domains) => domains,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    for domain in domains.flatten() {
        if !domain.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        for entry in std::fs::read_dir(domain.path())?.flatten() {
            let Some(at) = entry.file_name().to_str().and_then(archived_at) else {
                continue;
            };
            if at < cutoff && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                std::fs::remove_dir_all(entry.path())?;
                removed += 1;
            }
        }
    }
    Ok(removed)
}

fn archived_at(name: &str) -> Option<u64> {
    let name = name
        .strip_suffix("-home")
        .or_else(|| name.strip_suffix("-emptied"))
        .unwrap_or(name);
    let (rest, tail) = name.rsplit_once('-')?;
    // New emptied archives carry an 8-hex-char suffix before `-emptied`. Check
    // it first: an all-digit suffix would otherwise parse as a 1970 time and
    // the archive would be swept at once (timestamps are 10 digits).
    (tail.len() == 8 && tail.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| rest.rsplit_once('-')?.1.parse().ok())
        .flatten()
        .or_else(|| tail.parse().ok())
}

/// Daily sweep of `deleted-mail/` beside `mail_root` (see [`purge_deleted_mail`]).
pub async fn purge_deleted_mail_loop(
    mail_root: std::path::PathBuf,
    mut lock: Option<crate::instance_lock::InstanceLock>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    let archive_root = mail_root
        .parent()
        .ok_or("mail root has no parent directory")?
        .join("deleted-mail");
    loop {
        if crate::instance_lock::try_acquire(&mut lock).await {
            let root = archive_root.clone();
            let swept = tokio::task::spawn_blocking(move || {
                purge_deleted_mail(&root, DELETED_MAIL_RETENTION, crate::util::unix_now())
            })
            .await;
            if !matches!(swept, Ok(Ok(_))) {
                eprintln!("rmail: deleted-mail purge failed");
            }
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(86_400)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    mod routes {
        use std::sync::Arc;

        use axum::body::Body;
        use axum::http::{Request, StatusCode, header};
        use tower::ServiceExt;

        use crate::admin_auth::{AdminAuthorizer, StaticToken};
        use crate::admin_session::{AdminRecord, Role, SessionAuthorizer, SessionStore};

        const TOKEN: &str = "rmail-admin-token-0123456789";

        struct Lookup(AdminRecord);

        impl crate::admin_session::AdminUserLookup for Lookup {
            fn lookup(&self, _username: &str) -> crate::admin_session::LookupFuture<'_> {
                let record = self.0.clone();
                Box::pin(async move { Ok(Some(record)) })
            }
            fn record_login(&self, _id: i64) -> crate::admin_session::RecordFuture<'_> {
                Box::pin(async {})
            }
        }

        fn device_setup() -> Arc<crate::device_setup::DeviceSetup> {
            Arc::new(crate::device_setup::DeviceSetup::new(
                crate::HttpSettings::default(),
                "https://mail.own.test",
            ))
        }

        fn unreachable_pool() -> sqlx::PgPool {
            sqlx::postgres::PgPoolOptions::new()
                .acquire_timeout(std::time::Duration::from_millis(500))
                .connect_lazy("postgres://rmail_app:unused@127.0.0.1:1/rmail")
                .unwrap()
        }

        fn users(dir: &std::path::Path) -> Arc<crate::user_quarantine::UserQuarantineState> {
            let queue = Arc::new(
                crate::alias_forward::QueueForwarder::new(
                    crate::queue_spool::QueueSpool::create(dir.join("queue")).unwrap(),
                    crate::queue_spool::QueuePolicy::default(),
                )
                .unwrap(),
            );
            Arc::new(crate::user_quarantine::UserQuarantineState::new(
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

        async fn status(
            app: &axum::Router,
            method: &str,
            uri: &str,
            token: Option<&str>,
            body: &str,
        ) -> StatusCode {
            let mut builder = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(token) = token {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            let request = builder.body(Body::from(body.to_owned())).unwrap();
            app.clone().oneshot(request).await.unwrap().status()
        }

        const ROUTES: [(&str, &str, &str); 11] = [
            (
                "GET",
                "/api/v1/admin/mailboxes/zed@other.test/app-passwords",
                "",
            ),
            (
                "POST",
                "/api/v1/admin/mailboxes/zed@other.test/app-passwords",
                r#"{"name":"phone"}"#,
            ),
            (
                "DELETE",
                "/api/v1/admin/mailboxes/zed@other.test/app-passwords/1",
                "",
            ),
            ("GET", "/api/v1/admin/mailboxes/zed@other.test/detail", ""),
            ("POST", "/api/v1/admin/mailboxes/zed@other.test/signout", ""),
            (
                "POST",
                "/api/v1/admin/mailboxes/zed@other.test/device-setup",
                r#"{"exchange":false}"#,
            ),
            ("GET", "/api/v1/admin/mailboxes/zed@other.test/shares", ""),
            (
                "POST",
                "/api/v1/admin/mailboxes/zed@other.test/shares",
                r#"{"member":"ann@own.test"}"#,
            ),
            (
                "DELETE",
                "/api/v1/admin/mailboxes/zed@other.test/shares/ann@own.test",
                "",
            ),
            ("GET", "/api/v1/admin/quota/notify", ""),
            ("PUT", "/api/v1/admin/quota/notify", r#"{"enabled":true}"#),
        ];

        #[tokio::test]
        async fn new_routes_need_auth_and_a_valid_address() {
            let dir = tempfile::tempdir().unwrap();
            let users = users(dir.path());
            let app = Arc::new(
                super::super::MailboxAdminState::new(
                    unreachable_pool(),
                    Arc::new(StaticToken::new(TOKEN).unwrap()),
                    dir.path().join("mail"),
                    Vec::new(),
                )
                .with_sessions(users.clone())
                .with_device_setup(device_setup()),
            )
            .router();
            for (method, uri, body) in ROUTES {
                assert_eq!(
                    status(&app, method, uri, None, body).await,
                    StatusCode::UNAUTHORIZED,
                    "{method} {uri}"
                );
            }
            for uri in [
                "/api/v1/admin/mailboxes/no-at-sign/detail",
                "/api/v1/admin/mailboxes/.hidden@own.test/detail",
                "/api/v1/admin/mailboxes/ann@nodot/signout",
            ] {
                let method = if uri.ends_with("signout") {
                    "POST"
                } else {
                    "GET"
                };
                assert_eq!(
                    status(&app, method, uri, Some(TOKEN), "").await,
                    StatusCode::BAD_REQUEST,
                    "{uri}"
                );
            }
            // Device setup: bad address or body 400; a valid one reaches the
            // mailbox lookup (the test database is down).
            let setup = "/api/v1/admin/mailboxes/ann@own.test/device-setup";
            for (uri, body, expected) in [
                (
                    "/api/v1/admin/mailboxes/ann@nodot/device-setup",
                    "",
                    StatusCode::BAD_REQUEST,
                ),
                (setup, "not json", StatusCode::BAD_REQUEST),
                (setup, "", StatusCode::SERVICE_UNAVAILABLE),
                (
                    setup,
                    r#"{"exchange":true}"#,
                    StatusCode::SERVICE_UNAVAILABLE,
                ),
                (
                    setup,
                    r#"{"app_password":true}"#,
                    StatusCode::SERVICE_UNAVAILABLE,
                ),
            ] {
                assert_eq!(
                    status(&app, "POST", uri, Some(TOKEN), body).await,
                    expected,
                    "{uri} {body}"
                );
            }
            let share = "/api/v1/admin/mailboxes/ann@own.test/shares";
            assert_eq!(
                status(
                    &app,
                    "POST",
                    share,
                    Some(TOKEN),
                    r#"{"member":"ann@own.test"}"#
                )
                .await,
                StatusCode::BAD_REQUEST
            );
            for name in [r#"{"name":"  "}"#, r#"{"name":"a\nb"}"#] {
                assert_eq!(
                    status(
                        &app,
                        "POST",
                        "/api/v1/admin/mailboxes/ann@own.test/app-passwords",
                        Some(TOKEN),
                        name
                    )
                    .await,
                    StatusCode::BAD_REQUEST,
                    "{name}"
                );
            }
            // An out-of-range expiry is refused before anything is written.
            assert_eq!(
                status(
                    &app,
                    "POST",
                    "/api/v1/admin/mailboxes",
                    Some(TOKEN),
                    r#"{"address":"a@own.test","expires_at":-5}"#
                )
                .await,
                StatusCode::BAD_REQUEST
            );
            // Sign out ends the webmail sessions at once, even while the
            // database (imported session passwords) is unavailable.
            let session = users.session_for_test("ann@own.test");
            let other = users.session_for_test("bob@own.test");
            let mut bearer = axum::http::HeaderMap::new();
            bearer.insert(
                header::AUTHORIZATION,
                format!("Bearer {session}").parse().unwrap(),
            );
            assert!(users.signed_in(&bearer).is_some());
            let uri = "/api/v1/admin/mailboxes/Ann@own.test/signout";
            assert_eq!(
                status(&app, "POST", uri, Some(TOKEN), "").await,
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert!(users.signed_in(&bearer).is_none());
            bearer.insert(
                header::AUTHORIZATION,
                format!("Bearer {other}").parse().unwrap(),
            );
            assert!(
                users.signed_in(&bearer).is_some(),
                "other mailboxes keep theirs"
            );
        }

        #[tokio::test]
        async fn domain_admins_reach_only_their_own_mailboxes() {
            let dir = tempfile::tempdir().unwrap();
            let sessions = Arc::new(SessionStore::new(Default::default()).unwrap());
            let password = b"domain admin password";
            let record = AdminRecord {
                id: 1,
                password_hash: crate::admin_users::hash_with_rounds(password, 1_000).unwrap(),
                disabled: false,
                role: Role::Domain,
                domains: vec!["own.test".into()],
            };
            let (token, _, _) = sessions
                .login_with_code(
                    &Lookup(record),
                    "dom",
                    password,
                    None,
                    crate::failure_throttle::now_ms(),
                    None,
                )
                .await
                .unwrap();
            let gate: Arc<dyn AdminAuthorizer + Send + Sync> =
                Arc::new(SessionAuthorizer::new(sessions.clone(), Role::Admin));
            let app = crate::admin_api::with_auth_scoped(
                Arc::new(
                    super::super::MailboxAdminState::new(
                        unreachable_pool(),
                        gate.clone(),
                        dir.path().join("mail"),
                        Vec::new(),
                    )
                    .with_sessions(users(dir.path()))
                    .with_device_setup(device_setup()),
                )
                .router(),
                gate,
                Some(sessions),
            );
            for (method, uri, body) in ROUTES {
                assert_eq!(
                    status(&app, method, uri, Some(&token), body).await,
                    StatusCode::FORBIDDEN,
                    "{method} {uri}"
                );
            }
            // "Sign in as" is closed to domain admins, even for their own mailboxes.
            assert_eq!(
                status(
                    &app,
                    "POST",
                    "/api/v1/admin/mailboxes/ann@own.test/impersonate",
                    Some(&token),
                    ""
                )
                .await,
                StatusCode::FORBIDDEN
            );
            // Own mailbox, but the member is outside the domains.
            let share = "/api/v1/admin/mailboxes/ann@own.test/shares";
            assert_eq!(
                status(
                    &app,
                    "POST",
                    share,
                    Some(&token),
                    r#"{"member":"zed@other.test"}"#
                )
                .await,
                StatusCode::FORBIDDEN
            );
            // Own mailbox: past the scope checks (the test database is down).
            for (method, uri) in [
                ("GET", "/api/v1/admin/mailboxes/ann@own.test/detail"),
                ("POST", "/api/v1/admin/mailboxes/ann@own.test/signout"),
                ("POST", "/api/v1/admin/mailboxes/ann@own.test/device-setup"),
                ("GET", share),
                ("GET", "/api/v1/admin/mailboxes/ann@own.test/app-passwords"),
                (
                    "DELETE",
                    "/api/v1/admin/mailboxes/ann@own.test/app-passwords/1",
                ),
            ] {
                assert_eq!(
                    status(&app, method, uri, Some(&token), "").await,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{method} {uri}"
                );
            }
        }

        #[tokio::test]
        async fn only_a_freshly_verified_admin_session_may_sign_in_as_a_user() {
            let dir = tempfile::tempdir().unwrap();
            let sessions = Arc::new(SessionStore::new(Default::default()).unwrap());
            let password = crate::util::random_hex(16).unwrap();
            let password = password.as_bytes();
            let record = AdminRecord {
                id: 2,
                password_hash: crate::admin_users::hash_with_rounds(password, 1_000).unwrap(),
                disabled: false,
                role: Role::Admin,
                domains: Vec::new(),
            };
            let now = crate::failure_throttle::now_ms();
            let mailbox_users = users(dir.path());
            let mut tokens = Vec::new();
            // Now, and 6 minutes ago: past the step-up window, still live.
            for at in [now, now - 6 * 60 * 1000] {
                let (token, _, _) = sessions
                    .login_with_code(&Lookup(record.clone()), "ops", password, None, at, None)
                    .await
                    .unwrap();
                tokens.push(token);
            }
            let gate: Arc<dyn AdminAuthorizer + Send + Sync> =
                Arc::new(crate::admin_auth::AnyAuthorizer::new(vec![
                    Arc::new(SessionAuthorizer::new(sessions.clone(), Role::Admin)),
                    Arc::new(StaticToken::new(TOKEN).unwrap()),
                ]));
            let app = crate::admin_api::with_auth_scoped(
                Arc::new(
                    super::super::MailboxAdminState::new(
                        unreachable_pool(),
                        gate.clone(),
                        dir.path().join("mail"),
                        Vec::new(),
                    )
                    .with_sessions(mailbox_users.clone())
                    .with_admin_sessions(sessions.clone()),
                )
                .router(),
                gate,
                Some(sessions),
            );
            let uri = "/api/v1/admin/mailboxes/ann@own.test/impersonate";
            assert_eq!(
                status(&app, "POST", uri, None, "").await,
                StatusCode::UNAUTHORIZED
            );
            // An API token is not an admin account.
            assert_eq!(
                status(&app, "POST", uri, Some(TOKEN), "").await,
                StatusCode::FORBIDDEN
            );
            // A session without a recent step-up: the UI re-asks the password.
            let request = Request::post(uri)
                .header(header::AUTHORIZATION, format!("Bearer {}", tokens[1]))
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            assert!(String::from_utf8_lossy(&body).contains("reauth_required"));
            // Past every gate: the mailbox lookup (the test database is down).
            assert_eq!(
                status(&app, "POST", uri, Some(&tokens[0]), "").await,
                StatusCode::SERVICE_UNAVAILABLE
            );
            // Nothing was recorded, so no code exists.
            assert_eq!(mailbox_users.pending_codes(), 0);
        }
    }

    #[test]
    fn deleted_mail_older_than_the_retention_is_purged() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("deleted-mail");
        let day = 86_400;
        let now = 100 * day;
        let fresh = format!("new-{}", now - 2 * day);
        for name in [
            format!("old-{}", now - 31 * day),
            format!("oldhome-{}-home", now - 40 * day),
            fresh.clone(),
            "unparsable".to_owned(),
        ] {
            std::fs::create_dir_all(root.join("example.test").join(name).join("cur")).unwrap();
        }
        let removed = super::purge_deleted_mail(&root, super::DELETED_MAIL_RETENTION, now).unwrap();
        assert_eq!(removed, 2);
        let mut left: Vec<String> = std::fs::read_dir(root.join("example.test"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, [fresh, "unparsable".to_owned()]);
        let missing = dir.path().join("none");
        assert_eq!(
            super::purge_deleted_mail(&missing, super::DELETED_MAIL_RETENTION, now).unwrap(),
            0
        );
    }

    #[test]
    fn delete_removes_dav_sieve_and_share_grants() {
        use crate::dav_server::{Kind, Share, read_shares};
        let dir = tempfile::tempdir().unwrap();
        let dav = dir.path().join("dav");
        let sieve = dir.path().join("sieve");
        std::fs::create_dir_all(dav.join("bob@example.test/calendars/default")).unwrap();
        std::fs::create_dir_all(dav.join("ann@example.test/calendars/team")).unwrap();
        std::fs::create_dir_all(&sieve).unwrap();
        std::fs::write(sieve.join("bob@example.test.sieve"), "keep;").unwrap();
        std::fs::write(sieve.join("ann@example.test.sieve"), "keep;").unwrap();
        let grants = [
            Share {
                address: "bob@example.test".into(),
                write: true,
            },
            Share {
                address: "cat@example.test".into(),
                write: false,
            },
        ];
        crate::dav_server::set_shares(&dav, "ann@example.test", Kind::Calendar, "team", &grants)
            .unwrap();
        let eas = dir.path().join("activesync");
        std::fs::create_dir_all(eas.join("Bob@example.test/Phone1")).unwrap();
        std::fs::create_dir_all(eas.join("ann@example.test/Phone2")).unwrap();
        std::fs::write(eas.join("policy.json"), "{}").unwrap();
        let cleanup = super::Cleanup {
            dav_root: Some(dav.clone()),
            sieve_dir: Some(sieve.clone()),
            quarantine: None,
            activesync_root: Some(eas.clone()),
        };
        super::remove_address_data(&cleanup, "bob@example.test").unwrap();
        // The device partnerships go (any case); other mailboxes' stay.
        assert!(!eas.join("Bob@example.test").exists());
        assert!(eas.join("ann@example.test/Phone2").is_dir());
        assert!(eas.join("policy.json").is_file());
        assert!(!dav.join("bob@example.test").exists());
        assert!(!sieve.join("bob@example.test.sieve").exists());
        assert!(sieve.join("ann@example.test.sieve").exists());
        let left = read_shares(&dav, "ann@example.test", Kind::Calendar, "team");
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].address, "cat@example.test");
        // Missing data is fine; path tricks are refused.
        super::remove_address_data(&cleanup, "bob@example.test").unwrap();
        assert!(super::remove_address_data(&cleanup, "../x@example.test").is_err());
    }

    #[test]
    fn delete_removes_every_case_variant_and_reloads_the_shared_scripts() {
        let dir = tempfile::tempdir().unwrap();
        let sieve = dir.path().join("sieve");
        std::fs::create_dir_all(&sieve).unwrap();
        std::fs::write(sieve.join("bob@example.test.sieve"), "keep;").unwrap();
        std::fs::write(sieve.join("ann@example.test.sieve"), "keep;").unwrap();
        let library = crate::sieve_store::SieveLibrary::shared(&sieve).unwrap();
        assert!(library.current().get("bob@example.test").is_some());
        // A differently cased copy written later (same file on a
        // case-insensitive file system).
        std::fs::write(sieve.join("Bob@Example.TEST.sieve"), "keep;").unwrap();
        let cleanup = super::Cleanup {
            sieve_dir: Some(sieve.clone()),
            ..super::Cleanup::default()
        };
        super::remove_address_data(&cleanup, "bob@example.test").unwrap();
        assert!(!sieve.join("bob@example.test.sieve").exists());
        assert!(!sieve.join("Bob@Example.TEST.sieve").exists());
        assert!(sieve.join("ann@example.test.sieve").exists());
        assert!(library.current().get("bob@example.test").is_none());
        assert!(library.current().get("ann@example.test").is_some());
        assert!(super::remove_address_data(&cleanup, "../x@example.test").is_err());
    }

    #[test]
    fn archive_moves_the_user_folder_out_of_the_mail_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("mail");
        std::fs::create_dir_all(root.join("example.test/bob/Maildir/new")).unwrap();
        std::fs::write(root.join("example.test/bob/Maildir/new/1"), b"x").unwrap();
        super::archive_maildir(&root, "bob@example.test").unwrap();
        assert!(!root.join("example.test/bob").exists());
        let archived: Vec<_> = std::fs::read_dir(dir.path().join("deleted-mail/example.test"))
            .unwrap()
            .collect();
        assert_eq!(archived.len(), 1);
        // Missing folders are fine; path tricks are refused.
        super::archive_maildir(&root, "nobody@example.test").unwrap();
        assert!(super::archive_maildir(&root, "../x@example.test").is_err());
        // A file of that name (the domain's DKIM key) is not a mailbox.
        std::fs::write(root.join("example.test/private"), b"key").unwrap();
        super::archive_maildir(&root, "private@example.test").unwrap();
        assert!(root.join("example.test/private").is_file());
    }

    #[test]
    fn empty_moves_every_message_but_keeps_folders_and_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("mail");
        let maildir = root.join("example.test/bob/Maildir");
        for (path, body) in [
            ("cur/1", "a"),
            ("new/2", "b"),
            ("tmp/3", "in progress"),
            (".Sent/cur/4", "c"),
            (".Sent/new/5", "d"),
            ("dovecot-uidlist", "3 V1 N6"),
        ] {
            let file = maildir.join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, body).unwrap();
        }
        assert_eq!(
            super::empty_maildir(&root, "bob@example.test", 1000).unwrap(),
            4
        );
        for kept in ["tmp/3", "dovecot-uidlist"] {
            assert!(maildir.join(kept).exists(), "{kept}");
        }
        for folder in ["cur", "new", ".Sent/cur", ".Sent/new"] {
            assert_eq!(
                std::fs::read_dir(maildir.join(folder)).unwrap().count(),
                0,
                "{folder}"
            );
        }
        let archived: Vec<_> = std::fs::read_dir(dir.path().join("deleted-mail/example.test"))
            .unwrap()
            .map(|e| e.unwrap())
            .collect();
        assert_eq!(archived.len(), 1);
        let archive_name = archived[0].file_name().to_string_lossy().into_owned();
        assert!(archive_name.starts_with("bob-1000-") && archive_name.ends_with("-emptied"));
        let archive = archived[0].path();
        assert_eq!(std::fs::read(archive.join("INBOX/new/2")).unwrap(), b"b");
        assert_eq!(std::fs::read(archive.join(".Sent/cur/4")).unwrap(), b"c");
        // Both legacy and random-suffix emptied archives are swept like deleted mailboxes.
        assert_eq!(super::archived_at(&archive_name), Some(1000));
        assert_eq!(super::archived_at("bob-1000-emptied"), Some(1000));
        // An all-digit random suffix is still the suffix, not the time.
        assert_eq!(super::archived_at("bob-1000-12345639-emptied"), Some(1000));
        assert_eq!(super::archived_at("bob-1000-0000abcd-emptied"), Some(1000));
        // Missing mailbox: nothing to do; path tricks are refused.
        assert_eq!(
            super::empty_maildir(&root, "nobody@example.test", 1000).unwrap(),
            0
        );
        assert!(super::empty_maildir(&root, "../x@example.test", 1000).is_err());
    }

    #[test]
    fn home_override_maildir_is_archived_only_inside_allowed_roots() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("mail");
        let homes = dir.path().join("homes");
        std::fs::create_dir_all(homes.join("bob/Maildir/cur")).unwrap();
        let home = homes.join("bob");
        let home_text = home.to_str().unwrap();
        // Overrides off: nothing moves.
        super::archive_home_override(&root, &[], "bob@example.test", home_text).unwrap();
        assert!(home.exists());
        // Outside the allowed roots: nothing moves.
        super::archive_home_override(
            &root,
            &[dir.path().join("other")],
            "bob@example.test",
            home_text,
        )
        .unwrap();
        assert!(home.exists());
        super::archive_home_override(
            &root,
            std::slice::from_ref(&homes),
            "bob@example.test",
            home_text,
        )
        .unwrap();
        assert!(!home.exists());
        let archived: Vec<_> = std::fs::read_dir(dir.path().join("deleted-mail/example.test"))
            .unwrap()
            .collect();
        assert_eq!(archived.len(), 1);
        // A home that is a file (a DKIM key beside the homes) stays put.
        std::fs::write(homes.join("private"), b"key").unwrap();
        super::archive_home_override(
            &root,
            std::slice::from_ref(&homes),
            "private@example.test",
            homes.join("private").to_str().unwrap(),
        )
        .unwrap();
        assert!(homes.join("private").is_file());
    }

    #[test]
    fn app_password_creation_is_rate_limited_per_mailbox() {
        let start = std::time::Instant::now();
        let address = "rate-limit-test@example.test";
        for _ in 0..super::APP_PASSWORDS_PER_WINDOW {
            assert!(super::app_password_rate_ok(address, start));
        }
        assert!(!super::app_password_rate_ok(address, start));
        // A failed creation gives its slot back.
        super::app_password_rate_release(address);
        assert!(super::app_password_rate_ok(address, start));
        // Other mailboxes are not affected, and the window frees up.
        assert!(super::app_password_rate_ok(
            "other-rate-test@example.test",
            start
        ));
        assert!(super::app_password_rate_ok(
            address,
            start + super::APP_PASSWORD_WINDOW
        ));
    }

    #[test]
    fn import_row_handles_rfc4180_quoted_commas() {
        let (addr, name, pass, fwd) =
            super::import_row("Alice@Example.test,\"Doe, Alice\",\"p,a\"\"ss\",a@b;c@d").unwrap();
        assert_eq!(addr, "alice@example.test");
        assert_eq!(name, "Doe, Alice");
        assert_eq!(pass, "p,a\"ss");
        assert_eq!(fwd.as_deref(), Some("a@b,c@d"));
        assert!(super::import_row("alice@example.test,Alice,\"unterminated").is_none());
    }
}
