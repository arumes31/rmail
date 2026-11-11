//! Admin API for domains and mailboxes in the active identity generation,
//! through the narrow migration-23 functions (the app role cannot write the
//! identity tables directly). Passwords are hashed here (SHA512-crypt).
//!
//! ```text
//! GET    /api/v1/admin/domains
//! POST   /api/v1/admin/domains            {"name":"example.com","disabled":false}
//! DELETE /api/v1/admin/domains/{name}
//! GET    /api/v1/admin/mailboxes[?domain=example.com]
//! POST   /api/v1/admin/mailboxes          {"address":..,"name":..,"password":..,
//!                                          "disabled":false,"redirect_to":..,
//!                                          "redirect_only":false,"domain_admin":false}
//! DELETE /api/v1/admin/mailboxes/{address}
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
}

impl MailboxAdminState {
    /// `mail_root` is the Maildir root (`/data/mail`); deleted mailboxes are
    /// archived beside it under `deleted-mail/`.
    pub fn new(
        pool: PgPool,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
        mail_root: std::path::PathBuf,
    ) -> Self {
        Self {
            pool,
            authorizer,
            mail_root,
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
                axum::routing::delete(delete_domain),
            )
            .route(
                "/api/v1/admin/mailboxes",
                get(list_mailboxes).post(upsert_mailbox),
            )
            .route(
                "/api/v1/admin/mailboxes/{address}",
                axum::routing::delete(delete_mailbox),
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
    match sqlx::query("SELECT name, disabled, mailboxes FROM rmail.admin_domain_list()")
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

async fn delete_mailbox(
    State(state): State<Arc<MailboxAdminState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
) -> Response {
    authorize!(state, headers);
    let address = address.to_ascii_lowercase();
    match sqlx::query_scalar::<_, bool>("SELECT rmail.admin_mailbox_delete($1)")
        .bind(&address)
        .fetch_one(&state.pool)
        .await
    {
        Ok(true) => {}
        Ok(false) => return reply(StatusCode::NOT_FOUND, "no such mailbox"),
        Err(error) => return db_error(error),
    }
    // The row is gone, so nothing delivers here any more; move the stored
    // mail away so a later mailbox with the same address starts empty.
    let root = state.mail_root.clone();
    match tokio::task::spawn_blocking(move || archive_maildir(&root, &address)).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        _ => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "mailbox deleted, but its stored mail could not be archived; move it before reusing the address",
        ),
    }
}

/// Move `<root>/<domain>/<user>` to `<root>/../deleted-mail/<domain>/<user>-<unix>`.
// shortcut: only the default Maildir location; mailboxes with a home override keep their data in place.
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
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    std::fs::rename(&source, archive.join(format!("{user}-{stamp}")))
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
}
