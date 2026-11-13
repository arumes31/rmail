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
}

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
        }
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

macro_rules! authorize {
    ($state:expr, $headers:expr) => {
        if !$state.authorizer.authorize(&$headers) {
            return reply(StatusCode::UNAUTHORIZED, "unauthorized");
        }
    };
}

async fn list_domains(State(state): State<Arc<MailboxAdminState>>, headers: HeaderMap) -> Response {
    authorize!(state, headers);
    match sqlx::query("SELECT name, disabled, mailboxes, catch_all FROM rmail.admin_domain_list()")
        .fetch_all(&state.pool)
        .await
    {
        Ok(rows) => {
            let domains: Vec<DomainRow> = rows
                .iter()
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
        Ok(_) => Json(json!({ "name": name, "disabled": request.disabled })).into_response(),
        Err(error) => db_error(error),
    }
}

async fn update_domain(
    State(state): State<Arc<MailboxAdminState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(request): Json<DomainSettings>,
) -> Response {
    authorize!(state, headers);
    let catch_all = request.catch_all.unwrap_or_default();
    match sqlx::query_scalar::<_, bool>("SELECT rmail.admin_domain_catch_all($1,$2)")
        .bind(name.to_ascii_lowercase())
        .bind(catch_all.trim())
        .fetch_one(&state.pool)
        .await
    {
        Ok(true) => Json(json!({ "name": name, "catch_all": catch_all.trim() })).into_response(),
        Ok(false) => reply(StatusCode::NOT_FOUND, "no such domain"),
        Err(error) => db_error(error),
    }
}

async fn delete_domain(
    State(state): State<Arc<MailboxAdminState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    authorize!(state, headers);
    match sqlx::query_scalar::<_, bool>("SELECT rmail.admin_domain_delete($1)")
        .bind(name.to_ascii_lowercase())
        .fetch_one(&state.pool)
        .await
    {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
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
    Json(request): Json<MailboxRequest>,
) -> Response {
    authorize!(state, headers);
    let address = request.address.trim().to_ascii_lowercase();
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
    Json(json!({ "results": results })).into_response()
}

async fn delete_mailbox(
    State(state): State<Arc<MailboxAdminState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
) -> Response {
    authorize!(state, headers);
    let address = address.to_ascii_lowercase();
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
    // The row is gone, so nothing delivers here any more; move the stored
    // mail away so a later mailbox with the same address starts empty.
    let root = state.mail_root.clone();
    let home_roots = state.home_roots.clone();
    let archived = tokio::task::spawn_blocking(move || {
        archive_maildir(&root, &address)?;
        archive_home_override(&root, &home_roots, &address, &home)
    })
    .await;
    match archived {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        _ => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "mailbox deleted, but its stored mail could not be archived; move it before reusing the address",
        ),
    }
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

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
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
