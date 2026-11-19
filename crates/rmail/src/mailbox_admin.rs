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
//! ```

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

#[derive(Serialize)]
struct MailboxRow {
    address: String,
    name: Option<String>,
    disabled: bool,
    redirect_to: Option<String>,
    redirect_only: bool,
    domain_admin: bool,
    super_admin: bool,
    has_password: bool,
}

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
}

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
}

/// Per-address data outside the Maildir that a mailbox delete removes.
#[derive(Clone, Default)]
struct Cleanup {
    dav_root: Option<std::path::PathBuf>,
    sieve_dir: Option<std::path::PathBuf>,
    quarantine: Option<Arc<crate::quarantine_store::QuarantineStore>>,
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
        }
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
        };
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
    match sqlx::query(
        "SELECT address, name, disabled, redirect_to, redirect_only, domain_admin, \
         super_admin, has_password FROM rmail.admin_mailbox_list($1)",
    )
    .bind(query.domain.map(|d| d.to_ascii_lowercase()))
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => {
            let mailboxes: Vec<MailboxRow> = rows
                .iter()
                .filter(|row| {
                    scope
                        .as_ref()
                        .is_none_or(|scope| address_allowed(scope, row.get("address")))
                })
                .map(|row| MailboxRow {
                    address: row.get("address"),
                    name: row.get("name"),
                    disabled: row.get("disabled"),
                    redirect_to: row.get("redirect_to"),
                    redirect_only: row.get("redirect_only"),
                    domain_admin: row.get("domain_admin"),
                    super_admin: row.get("super_admin"),
                    has_password: row.get("has_password"),
                })
                .collect();
            Json(json!({ "mailboxes": mailboxes })).into_response()
        }
        Err(error) => db_error(error),
    }
}

async fn upsert_mailbox(
    State(state): State<Arc<MailboxAdminState>>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<MailboxRequest>,
) -> Response {
    authorize!(state, headers);
    let address = request.address.trim().to_ascii_lowercase();
    // A domain admin cannot hand out the legacy mailbox admin flag either.
    if let Some(scope) = domain_scope(&headers)
        && (!address_allowed(&scope, &address) || request.domain_admin == Some(true))
    {
        return outside();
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
    match sqlx::query_scalar::<_, bool>("SELECT rmail.admin_mailbox_upsert($1,$2,$3,$4,$5,$6,$7)")
        .bind(&address)
        .bind(request.name.as_deref().map(str::trim))
        .bind(hash)
        .bind(request.disabled)
        .bind(redirect)
        .bind(request.redirect_only)
        .bind(request.domain_admin)
        .fetch_one(&state.pool)
        .await
    {
        Ok(created) => {
            crate::admin_audit::record(
                &state.pool,
                &headers,
                client_ip(client),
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
                }),
            )
            .await;
            (
                if created {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                },
                Json(json!({ "address": address, "created": created })),
            )
                .into_response()
        }
        Err(error) => db_error(error),
    }
}

/// One CSV row: `address,name,password[,forward]` (forward: `;`-separated).
fn import_row(line: &str) -> Option<(String, String, String, Option<String>)> {
    let fields: Vec<&str> = line.split(',').map(str::trim).collect();
    if fields.len() < 3 || fields[0].is_empty() {
        return None;
    }
    let forward = fields
        .get(3)
        .filter(|f| !f.is_empty())
        .map(|f| f.replace(';', ","));
    Some((
        fields[0].to_ascii_lowercase(),
        fields[1].to_owned(),
        fields[2].to_owned(),
        forward,
    ))
}

/// Create or update many mailboxes from CSV; returns per-line results.
async fn import_mailboxes(
    State(state): State<Arc<MailboxAdminState>>,
    headers: HeaderMap,
    client: Client,
    body: String,
) -> Response {
    authorize!(state, headers);
    let mut results = Vec::new();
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
        } else if crate::admin_users::check_new_password(&password).is_err() {
            results.push(json!({ "line": number + 1, "address": address, "ok": false, "error": "password must be 12 to 1024 bytes" }));
            continue;
        } else {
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
        let outcome = sqlx::query_scalar::<_, bool>(
            "SELECT rmail.admin_mailbox_upsert($1,$2,$3,NULL,$4,NULL,NULL)",
        )
        .bind(&address)
        .bind(Some(name).filter(|n| !n.is_empty()))
        .bind(hash)
        .bind(forward)
        .fetch_one(&state.pool)
        .await;
        results.push(match outcome {
            Ok(created) => {
                json!({ "line": number + 1, "address": address, "ok": true, "created": created })
            }
            Err(error) => {
                let message = match &error {
                    sqlx::Error::Database(db) => db.message().to_owned(),
                    _ => "database unavailable".to_owned(),
                };
                json!({ "line": number + 1, "address": address, "ok": false, "error": message })
            }
        });
    }
    let ok = results.iter().filter(|r| r["ok"] == true).count();
    crate::admin_audit::record(
        &state.pool,
        &headers,
        client_ip(client),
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
    let home =
        match sqlx::query_scalar::<_, Option<String>>("SELECT rmail.admin_mailbox_delete($1)")
            .bind(&address)
            .fetch_one(&state.pool)
            .await
        {
            Ok(Some(home)) => home,
            Ok(None) => return reply(StatusCode::NOT_FOUND, "no such mailbox"),
            Err(error) => return db_error(error),
        };
    crate::admin_audit::record(
        &state.pool,
        &headers,
        client_ip(client),
        "mailbox.delete",
        &address,
        json!({}),
    )
    .await;
    // The row is gone, so nothing delivers here any more; move the stored
    // mail away so a later mailbox with the same address starts empty.
    let root = state.mail_root.clone();
    let home_roots = state.home_roots.clone();
    let cleanup = state.cleanup.clone();
    let archived = tokio::task::spawn_blocking(move || {
        archive_maildir(&root, &address)?;
        archive_home_override(&root, &home_roots, &address, &home)?;
        remove_address_data(&cleanup, &address)
    })
    .await;
    match archived {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        _ => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "mailbox deleted, but its stored mail, DAV data, Sieve script or quarantine share could not be removed; clean up before reusing the address",
        ),
    }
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
        "SELECT EXISTS (SELECT 1 FROM rmail.admin_mailbox_list($1) WHERE address = $2)",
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
        tokio::task::spawn_blocking(move || empty_maildir(&root, &target, unix_now())).await;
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
    let archive = root
        .parent()
        .ok_or(std::io::ErrorKind::InvalidInput)?
        .join("deleted-mail")
        .join(domain)
        .join(format!("{user}-{now}-emptied"));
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
    if !source.exists() {
        return Ok(());
    }
    let archive = root
        .parent()
        .ok_or(std::io::ErrorKind::InvalidInput)?
        .join("deleted-mail")
        .join(domain);
    std::fs::create_dir_all(&archive)?;
    std::fs::rename(&source, archive.join(format!("{user}-{}", unix_now())))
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
    // Never move an allowed root (or the mail root) itself: other users live there.
    let Some(home_dir) = maildir.parent().filter(|dir| {
        dir.exists() && *dir != root && !home_roots.iter().any(|allowed| allowed.as_path() == *dir)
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
        archive.join(format!("{user}-{}-home", unix_now())),
    )
}

/// DAV collections, share grants to the address, its Sieve script and its
/// share of held quarantine messages.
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
    name.rsplit_once('-')?.1.parse().ok()
}

/// Daily sweep of `deleted-mail/` beside `mail_root` (see [`purge_deleted_mail`]).
pub async fn purge_deleted_mail_loop(
    mail_root: std::path::PathBuf,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    let archive_root = mail_root
        .parent()
        .ok_or("mail root has no parent directory")?
        .join("deleted-mail");
    loop {
        let root = archive_root.clone();
        let swept = tokio::task::spawn_blocking(move || {
            purge_deleted_mail(&root, DELETED_MAIL_RETENTION, unix_now())
        })
        .await;
        if !matches!(swept, Ok(Ok(_))) {
            eprintln!("rmail: deleted-mail purge failed");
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

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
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
        let cleanup = super::Cleanup {
            dav_root: Some(dav.clone()),
            sieve_dir: Some(sieve.clone()),
            quarantine: None,
        };
        super::remove_address_data(&cleanup, "bob@example.test").unwrap();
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
        let archive = dir
            .path()
            .join("deleted-mail/example.test/bob-1000-emptied");
        assert_eq!(std::fs::read(archive.join("INBOX/new/2")).unwrap(), b"b");
        assert_eq!(std::fs::read(archive.join(".Sent/cur/4")).unwrap(), b"c");
        // The archive is swept like a deleted mailbox.
        assert_eq!(super::archived_at("bob-1000-emptied"), Some(1000));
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
    }
}
