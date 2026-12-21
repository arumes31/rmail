//! Dedicated admin accounts (`rmail.admin_users`), separate from mailboxes.
//!
//! ```text
//! rmail admin add <username>      # password from stdin
//! rmail admin passwd <username>   # password from stdin
//! rmail admin disable <username>
//! rmail admin enable <username>
//! rmail admin delete <username>
//! rmail admin totp-reset <username>   # turn two-factor sign-in off
//! rmail admin role <username> admin|viewer
//! rmail admin role <username> domain <domain>[,<domain>...]
//! rmail admin notify <username> <address>|off   # certificate notices, critical alerts
//! rmail admin list
//! ```
//!
//! The CLI runs as the schema owner through `MIGRATION_DATABASE_URL`. The
//! serving process only reaches the table through the `admin_user_lookup` and
//! `admin_user_record_login` functions granted to `rmail_app`.

use std::ffi::OsString;
use std::io::{BufRead, Read, Write};
use std::time::Duration;

use sha_crypt::password_hash::CustomizedPasswordHasher;
use sha_crypt::{Params, ShaCrypt};
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions, Connection, PgConnection, PgPool};
use zeroize::Zeroizing;

use crate::admin_session::{AdminRecord, AdminUserLookup, LookupFuture, RecordFuture};

pub const USAGE: &str = "usage: rmail admin add <username> | passwd <username> | role <username> admin|viewer|domain <domain>[,<domain>...] | disable <username> | enable <username> | delete <username> | totp-reset <username> | notify <username> <address>|off | list";
/// SHA512-CRYPT rounds for new admin hashes; also the verification cap.
pub const HASH_ROUNDS: u32 = 100_000;
pub const MAX_USERNAME_BYTES: usize = 64;
pub const MIN_PASSWORD_BYTES: usize = 12;
pub const MAX_PASSWORD_BYTES: usize = 1024;
const SALT_BYTES: usize = 12;
const DB_TIMEOUT: Duration = Duration::from_secs(5);
const HASH_FAILED: &str = "cannot hash the admin password";
/// Secret box context of the two-factor seeds.
const TOTP_CONTEXT: &str = "admin-totp";

/// How many admin two-factor seeds are stored as plaintext (written before a
/// secret key was configured); with `key` they are sealed in place
/// (migration 63). See [`crate::secret_box::legacy_plaintext`].
pub(crate) async fn legacy_totp(
    pool: &PgPool,
    key: Option<&crate::secret_box::SecretBox>,
) -> Result<usize, &'static str> {
    let database = |_| "the database is unavailable";
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT username, secret FROM rmail.admin_totp_unsealed()",
    )
    .fetch_all(pool)
    .await
    .map_err(database)?;
    let found = rows.len();
    for (username, secret) in rows {
        let secret = Zeroizing::new(secret);
        let Some(key) = key else { continue };
        let sealed = key
            .seal(TOTP_CONTEXT, &secret)
            .map_err(|_| "a secret could not be sealed")?;
        // Swaps only the value read: a seed enrolled since then is sealed already.
        sqlx::query("SELECT rmail.admin_totp_reseal($1, $2, $3)")
            .bind(&username)
            .bind(secret.as_str())
            .bind(sealed)
            .execute(pool)
            .await
            .map_err(database)?;
    }
    Ok(found)
}

/// Lower-case and validate an admin username: 1-64 bytes of `[a-z0-9._-]`.
/// '@' is never allowed, so a username can never be a mailbox address.
pub fn normalize_username(username: &str) -> Option<String> {
    let username = username.to_ascii_lowercase();
    let valid = (1..=MAX_USERNAME_BYTES).contains(&username.len())
        && username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        });
    valid.then_some(username)
}

/// Normalize an admin notice address: trimmed, domain lowercased; `""` and
/// `off` remove it. Same rule as the alert addresses (nothing that could
/// break a mail header).
pub fn normalize_notify_email(raw: &str) -> Result<Option<String>, &'static str> {
    let raw = raw.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    let address = match raw.rsplit_once('@') {
        Some((local, domain)) => format!("{local}@{}", domain.to_ascii_lowercase()),
        None => raw.to_owned(),
    };
    if crate::alerting::valid_address(&address) {
        Ok(Some(address))
    } else {
        Err("the notice address must be one valid mail address")
    }
}

/// Policy for new or changed admin passwords.
pub fn check_new_password(password: &[u8]) -> Result<(), &'static str> {
    if (MIN_PASSWORD_BYTES..=MAX_PASSWORD_BYTES).contains(&password.len()) {
        Ok(())
    } else {
        Err("admin password must be 12 to 1024 bytes")
    }
}

/// SHA512-CRYPT hash with [`HASH_ROUNDS`] and a random salt.
pub fn hash_password(password: &[u8]) -> Result<String, &'static str> {
    hash_with_rounds(password, HASH_ROUNDS)
}

pub(crate) fn hash_with_rounds(password: &[u8], rounds: u32) -> Result<String, &'static str> {
    let mut salt = [0u8; SALT_BYTES];
    rmail_tls::crypto_provider()
        .secure_random
        .fill(&mut salt)
        .map_err(|_| HASH_FAILED)?;
    let params = Params::new(rounds).map_err(|_| HASH_FAILED)?;
    ShaCrypt::SHA512
        .hash_password_customized(password, &salt, None, None, params)
        .map(|hash| hash.to_string())
        .map_err(|_| HASH_FAILED)
}

/// Production lookup through the `rmail_app`-only SQL functions.
pub struct PgAdminUsers {
    pool: PgPool,
}

impl PgAdminUsers {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl AdminUserLookup for PgAdminUsers {
    fn lookup(&self, username: &str) -> LookupFuture<'_> {
        let username = username.to_owned();
        Box::pin(async move {
            type LookupRow = (i64, String, bool, String, Vec<String>);
            let row: Option<LookupRow> = tokio::time::timeout(
                DB_TIMEOUT,
                sqlx::query_as(
                    "SELECT id,password_hash,disabled,role,domains FROM rmail.admin_user_lookup($1)",
                )
                .bind(&username)
                .fetch_optional(&self.pool),
            )
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
            Ok(
                row.map(|(id, password_hash, disabled, role, domains)| AdminRecord {
                    id,
                    password_hash,
                    disabled,
                    role: crate::admin_session::Role::from_stored(&role),
                    domains,
                }),
            )
        })
    }

    fn has_passkey(&self, username: &str) -> crate::admin_session::SetTotpFuture<'_> {
        let username = username.to_owned();
        Box::pin(async move {
            tokio::time::timeout(
                DB_TIMEOUT,
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM rmail.admin_passkey_list($1))",
                )
                .bind(&username)
                .fetch_one(&self.pool),
            )
            .await
            .map_err(|_| ())?
            .map_err(|_| ())
        })
    }

    fn totp(&self, username: &str) -> crate::admin_session::TotpFuture<'_> {
        let username = username.to_owned();
        Box::pin(async move {
            tokio::time::timeout(
                DB_TIMEOUT,
                sqlx::query_scalar::<_, Option<String>>("SELECT rmail.admin_user_totp($1)")
                    .bind(&username)
                    .fetch_one(&self.pool),
            )
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?
            // Sealed with RMAIL_SECRET_KEY_FILE when configured; legacy plain seeds pass through.
            .map(|stored| crate::secret_box::open(TOTP_CONTEXT, &stored))
            .transpose()
            .map_err(|_| ())
        })
    }

    fn set_totp(
        &self,
        username: &str,
        secret: Option<String>,
    ) -> crate::admin_session::SetTotpFuture<'_> {
        let username = username.to_owned();
        Box::pin(async move {
            let secret = secret
                .map(|plain| crate::secret_box::seal(TOTP_CONTEXT, &plain))
                .transpose()
                .map_err(|_| ())?;
            tokio::time::timeout(
                DB_TIMEOUT,
                // Enabling never replaces a secret set meanwhile (false then).
                sqlx::query_scalar::<_, bool>(if secret.is_some() {
                    "SELECT rmail.admin_user_enable_totp($1,$2)"
                } else {
                    "SELECT rmail.admin_user_set_totp($1,$2)"
                })
                .bind(&username)
                .bind(secret)
                .fetch_one(&self.pool),
            )
            .await
            .map_err(|_| ())?
            .map_err(|_| ())
        })
    }

    fn totp_accept(&self, username: &str, step: u64) -> crate::admin_session::SetTotpFuture<'_> {
        let username = username.to_owned();
        Box::pin(async move {
            let step = i64::try_from(step).map_err(|_| ())?;
            tokio::time::timeout(
                DB_TIMEOUT,
                sqlx::query_scalar::<_, bool>("SELECT rmail.admin_user_totp_accept($1,$2)")
                    .bind(&username)
                    .bind(step)
                    .fetch_one(&self.pool),
            )
            .await
            .map_err(|_| ())?
            .map_err(|_| ())
        })
    }

    fn record_login(&self, id: i64) -> RecordFuture<'_> {
        Box::pin(async move {
            // Best effort: a failed timestamp update never blocks a verified login.
            let _ = tokio::time::timeout(
                DB_TIMEOUT,
                sqlx::query("SELECT rmail.admin_user_record_login($1)")
                    .bind(id)
                    .execute(&self.pool),
            )
            .await;
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminCommand {
    Add(String),
    Passwd(String),
    Disable(String),
    Enable(String),
    Delete(String),
    /// Clear the account's two-factor secret (lost authenticator).
    TotpReset(String),
    /// `admin` (full rights) or `viewer` (read-only admin API).
    Role(String, &'static str),
    /// Domain admin: mailboxes and aliases of these domains only.
    DomainRole(String, Vec<String>),
    /// Notice address for certificate notices and critical alerts; `None` removes it.
    Notify(String, Option<String>),
    List,
}

/// Parse a domain-admin domain list (`a.example,b.example`): normalized,
/// validated, duplicate-free, 1 to 100 entries.
pub fn parse_domains<'a>(raw: impl IntoIterator<Item = &'a str>) -> Result<Vec<String>, String> {
    let mut domains: Vec<String> = Vec::new();
    for domain in raw {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }
        if !crate::admin_scope::valid_domain(&domain) {
            return Err(format!("invalid domain: {domain}"));
        }
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    if domains.is_empty() || domains.len() > 100 {
        return Err("a domain admin needs 1 to 100 domains".to_owned());
    }
    Ok(domains)
}

/// Parse the arguments after `admin` (including the literal `admin`).
pub fn parse(args: &[OsString]) -> Result<AdminCommand, String> {
    let words: Vec<&str> = args
        .iter()
        .map(|value| value.to_str().ok_or(USAGE))
        .collect::<Result<_, _>>()?;
    let name = |raw: &str| {
        normalize_username(raw).ok_or_else(|| {
            "invalid admin username: use 1-64 characters a-z 0-9 . _ - (no @)".to_owned()
        })
    };
    Ok(match words.as_slice() {
        ["admin", "list"] => AdminCommand::List,
        ["admin", "add", user] => AdminCommand::Add(name(user)?),
        ["admin", "passwd", user] => AdminCommand::Passwd(name(user)?),
        ["admin", "disable", user] => AdminCommand::Disable(name(user)?),
        ["admin", "enable", user] => AdminCommand::Enable(name(user)?),
        ["admin", "delete", user] => AdminCommand::Delete(name(user)?),
        ["admin", "totp-reset", user] => AdminCommand::TotpReset(name(user)?),
        ["admin", "role", user, "admin"] => AdminCommand::Role(name(user)?, "admin"),
        ["admin", "role", user, "viewer"] => AdminCommand::Role(name(user)?, "viewer"),
        ["admin", "role", user, "domain", domains] => {
            AdminCommand::DomainRole(name(user)?, parse_domains(domains.split(','))?)
        }
        ["admin", "notify", user, address] => {
            AdminCommand::Notify(name(user)?, normalize_notify_email(address)?)
        }
        _ => return Err(USAGE.to_owned()),
    })
}

pub async fn run(args: &[OsString]) -> Result<(), String> {
    let command = parse(args)?;
    // Read and hash before connecting; the password never touches argv or env.
    let hash = match &command {
        AdminCommand::Add(_) | AdminCommand::Passwd(_) => {
            let password = read_password()?;
            check_new_password(&password)?;
            Some(hash_password(&password)?)
        }
        _ => None,
    };
    let url = std::env::var("MIGRATION_DATABASE_URL")
        .map_err(|_| "MIGRATION_DATABASE_URL is required and must be valid Unicode")?;
    let options = url
        .parse::<PgConnectOptions>()
        .map_err(|_| "invalid migration database configuration")?
        .options([
            ("search_path", "rmail,pg_catalog"),
            ("statement_timeout", "10000"),
        ])
        .disable_statement_logging();
    let mut db = tokio::time::timeout(DB_TIMEOUT, PgConnection::connect_with(&options))
        .await
        .map_err(|_| "migration database connection timed out")?
        .map_err(|_| "migration database connection failed")?;
    let failed =
        |_| "admin user operation failed; run `rmail migrate` and check MIGRATION_DATABASE_URL";
    let mut out = std::io::stdout().lock();
    let changed = match &command {
        AdminCommand::List => {
            type ListRow = (String, String, bool, String, Option<String>, String, String);
            let rows: Vec<ListRow> = sqlx::query_as(
                "SELECT username,role,disabled,
                    to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                    to_char(last_login_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                    array_to_string(domains,','), coalesce(notify_email,'-')
                 FROM rmail.admin_users ORDER BY username",
            )
            .fetch_all(&mut db)
            .await
            .map_err(failed)?;
            writeln!(
                out,
                "username\trole\tdisabled\tcreated\tlast_login\tdomains\tnotify"
            )
            .map_err(|_| "write failed")?;
            for (username, role, disabled, created, last_login, domains, notify) in rows {
                let last_login = last_login.unwrap_or_else(|| "-".to_owned());
                let domains = if domains.is_empty() {
                    "-".to_owned()
                } else {
                    domains
                };
                writeln!(
                    out,
                    "{username}\t{role}\t{disabled}\t{created}\t{last_login}\t{domains}\t{notify}"
                )
                .map_err(|_| "write failed")?;
            }
            return Ok(());
        }
        AdminCommand::Add(user) => {
            let inserted = sqlx::query(
                "INSERT INTO rmail.admin_users(username,password_hash) VALUES($1,$2)
                 ON CONFLICT (username) DO NOTHING",
            )
            .bind(user)
            .bind(hash.as_deref())
            .execute(&mut db)
            .await
            .map_err(failed)?;
            if inserted.rows_affected() == 0 {
                return Err(format!("admin user {user} already exists"));
            }
            writeln!(out, "added admin user {user}")
        }
        AdminCommand::Passwd(user) => {
            update(&mut db, "UPDATE rmail.admin_users SET password_hash=$2,updated_at=clock_timestamp() WHERE username=$1", user, hash.as_deref()).await?;
            writeln!(out, "changed password of admin user {user}")
        }
        AdminCommand::Disable(user) => {
            update(&mut db, "UPDATE rmail.admin_users SET disabled=true,updated_at=clock_timestamp() WHERE username=$1", user, None).await?;
            writeln!(out, "disabled admin user {user}")
        }
        AdminCommand::Enable(user) => {
            update(&mut db, "UPDATE rmail.admin_users SET disabled=false,updated_at=clock_timestamp() WHERE username=$1", user, None).await?;
            writeln!(out, "enabled admin user {user}")
        }
        AdminCommand::Delete(user) => {
            let deleted = sqlx::query("DELETE FROM rmail.admin_users WHERE username=$1")
                .bind(user)
                .execute(&mut db)
                .await
                .map_err(failed)?;
            if deleted.rows_affected() == 0 {
                return Err(format!("no admin user {user}"));
            }
            writeln!(out, "deleted admin user {user}")
        }
        AdminCommand::TotpReset(user) => {
            update(&mut db, "UPDATE rmail.admin_users SET totp_secret=NULL,totp_last_step=NULL,updated_at=clock_timestamp() WHERE username=$1", user, None).await?;
            writeln!(out, "turned two-factor sign-in off for admin user {user}")
        }
        AdminCommand::Role(user, role) => {
            update(&mut db, "UPDATE rmail.admin_users SET role=$2,domains='{}',updated_at=clock_timestamp() WHERE username=$1", user, Some(role)).await?;
            writeln!(out, "admin user {user} is now {role}")
        }
        AdminCommand::DomainRole(user, domains) => {
            let updated = sqlx::query(
                "UPDATE rmail.admin_users SET role='domain',domains=$2,updated_at=clock_timestamp() WHERE username=$1",
            )
            .bind(user)
            .bind(domains)
            .execute(&mut db)
            .await
            .map_err(failed)?;
            if updated.rows_affected() == 0 {
                return Err(format!("no admin user {user}"));
            }
            writeln!(
                out,
                "admin user {user} is now domain admin of {}",
                domains.join(", ")
            )
        }
        AdminCommand::Notify(user, address) => {
            update(
                &mut db,
                "UPDATE rmail.admin_users SET notify_email=NULLIF($2,''),updated_at=clock_timestamp() WHERE username=$1",
                user,
                Some(address.as_deref().unwrap_or("")),
            )
            .await?;
            match address {
                Some(address) => writeln!(out, "admin user {user} gets notices at {address}"),
                None => writeln!(out, "admin user {user} gets no notices"),
            }
        }
    };
    changed.map_err(|_| "write failed".to_owned())
}

async fn update(
    db: &mut PgConnection,
    sql: &'static str,
    user: &str,
    hash: Option<&str>,
) -> Result<(), String> {
    let mut query = sqlx::query(sql).bind(user);
    if let Some(hash) = hash {
        query = query.bind(hash);
    }
    let updated = query.execute(db).await.map_err(|_| {
        "admin user operation failed; run `rmail migrate` and check MIGRATION_DATABASE_URL"
            .to_owned()
    })?;
    if updated.rows_affected() == 0 {
        return Err(format!("no admin user {user}"));
    }
    Ok(())
}

/// Read one password line from stdin. On a terminal the prompt goes to stderr
/// and echo is switched off with `stty`; the password is never echoed or logged.
fn read_password() -> Result<Zeroizing<Vec<u8>>, String> {
    use std::io::IsTerminal;
    let stdin = std::io::stdin();
    let terminal = stdin.is_terminal();
    if terminal {
        eprint!("Admin password: ");
        if !stty("-echo") {
            return Err("cannot disable terminal echo; pipe the password on stdin".to_owned());
        }
    }
    let mut line = Zeroizing::new(Vec::new());
    let read = stdin
        .lock()
        .take(MAX_PASSWORD_BYTES as u64 + 3)
        .read_until(b'\n', &mut line);
    if terminal {
        stty("echo");
        eprintln!();
    }
    read.map_err(|_| "cannot read the admin password from stdin")?;
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    Ok(line)
}

fn stty(mode: &str) -> bool {
    std::process::Command::new("stty")
        .arg(mode)
        .stdin(std::process::Stdio::inherit())
        .status()
        .is_ok_and(|status| status.success())
}

/// `/api/v1/admin/admins`: manage admin accounts from the admin center.
///
/// ```text
/// GET    /api/v1/admin/admins
/// POST   /api/v1/admin/admins              {"username","password"?,"disabled"?,"role"?}
/// DELETE /api/v1/admin/admins/{username}
/// ```
pub struct AdminAccountsState {
    pool: PgPool,
    authorizer: std::sync::Arc<dyn crate::admin_auth::AdminAuthorizer + Send + Sync>,
    /// Creating, changing and deleting admins needs a signed-in admin
    /// session (never a machine token); without it those calls are refused.
    gate: Option<(
        std::sync::Arc<crate::admin_session::SessionStore>,
        std::sync::Arc<ApiTokens>,
    )>,
}

impl AdminAccountsState {
    pub fn new(
        pool: PgPool,
        authorizer: std::sync::Arc<dyn crate::admin_auth::AdminAuthorizer + Send + Sync>,
    ) -> Self {
        Self {
            pool,
            authorizer,
            gate: None,
        }
    }

    /// Allow admin changes from admin sessions in `sessions`; `tokens` is
    /// reloaded after a change so a disabled or deleted owner's API tokens
    /// stop working at once.
    pub fn with_session_gate(
        mut self,
        sessions: std::sync::Arc<crate::admin_session::SessionStore>,
        tokens: std::sync::Arc<ApiTokens>,
    ) -> Self {
        self.gate = Some((sessions, tokens));
        self
    }

    /// End `username`'s sessions on this instance now (see
    /// [`crate::admin_session::SessionStore::drop_account`]).
    fn drop_sessions(
        &self,
        username: &str,
        headers: &axum::http::HeaderMap,
        keep_caller: Option<&str>,
    ) {
        if let Some((sessions, _)) = &self.gate {
            sessions.drop_account(username, headers, keep_caller);
        }
    }

    fn session_admin(&self, headers: &axum::http::HeaderMap) -> Option<String> {
        let (sessions, _) = self.gate.as_ref()?;
        sessions.session_admin(headers, crate::failure_throttle::now_ms())
    }

    async fn reload_tokens(&self) {
        if let Some((_, tokens)) = &self.gate {
            tokens.reload().await;
        }
    }

    pub fn router(self: std::sync::Arc<Self>) -> axum::Router {
        axum::Router::new()
            .route(
                "/api/v1/admin/admins",
                axum::routing::get(list_admins).post(save_admin),
            )
            .route(
                "/api/v1/admin/admins/{username}",
                axum::routing::delete(delete_admin),
            )
            .layer(axum::extract::DefaultBodyLimit::max(8 * 1024))
            .with_state(self)
    }
}

type Web = axum::response::Response;
const SESSION_REQUIRED: &str = "sign in as an admin; API tokens cannot manage admins or tokens";
/// username, disabled, created, last sign-in, role, domains.
type AdminRow = (String, bool, String, Option<String>, String, Vec<String>);

fn web_reply(status: axum::http::StatusCode, message: &str) -> Web {
    use axum::response::IntoResponse;
    (status, axum::Json(serde_json::json!({ "error": message }))).into_response()
}

fn web_db_error(error: sqlx::Error) -> Web {
    use axum::http::StatusCode;
    if let sqlx::Error::Database(db) = &error {
        match db.code().as_deref() {
            Some("22023") => return web_reply(StatusCode::BAD_REQUEST, db.message()),
            Some("23514") => return web_reply(StatusCode::CONFLICT, db.message()),
            _ => {}
        }
    }
    web_reply(
        StatusCode::SERVICE_UNAVAILABLE,
        "admin accounts unavailable",
    )
}

async fn list_admins(
    axum::extract::State(state): axum::extract::State<std::sync::Arc<AdminAccountsState>>,
    headers: axum::http::HeaderMap,
) -> Web {
    use axum::response::IntoResponse;
    if !state.authorizer.authorize(&headers) {
        return web_reply(axum::http::StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let rows: Result<Vec<AdminRow>, _> = sqlx::query_as(
        "SELECT username, disabled,
            to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
            to_char(last_login_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
            role, domains
         FROM rmail.admin_users_list()",
    )
    .fetch_all(&state.pool)
    .await;
    // Before migration 0056 the function is missing (undefined_function):
    // list without notice addresses. Any other error is an error.
    let notify: std::collections::HashMap<String, Option<String>> =
        match sqlx::query_as("SELECT username, notify_email FROM rmail.admin_notify_list()")
            .fetch_all(&state.pool)
            .await
        {
            Ok(rows) => {
                let rows: Vec<(String, Option<String>)> = rows;
                rows.into_iter().collect()
            }
            Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42883") => {
                Default::default()
            }
            Err(error) => return web_db_error(error),
        };
    match rows {
        Ok(rows) => {
            let admins: Vec<serde_json::Value> = rows
                .into_iter()
                .map(|(username, disabled, created, last_login, role, domains)| {
                    serde_json::json!({
                        "notify_email": notify.get(&username).cloned().flatten(),
                        "username": username,
                        "disabled": disabled,
                        "created_at": created,
                        "last_login_at": last_login,
                        "role": role,
                        "domains": domains,
                    })
                })
                .collect();
            axum::Json(serde_json::json!({ "admins": admins })).into_response()
        }
        Err(error) => web_db_error(error),
    }
}

#[derive(serde::Deserialize)]
struct SaveAdmin {
    username: String,
    password: Option<String>,
    disabled: Option<bool>,
    /// `admin` (full rights), `viewer` (read-only) or `domain` (needs `domains`).
    role: Option<String>,
    /// The domains a `domain` admin manages.
    #[serde(default)]
    domains: Option<Vec<String>>,
    /// Notice address; absent keeps it, `""` removes it.
    #[serde(default)]
    notify_email: Option<String>,
}

async fn save_admin(
    axum::extract::State(state): axum::extract::State<std::sync::Arc<AdminAccountsState>>,
    headers: axum::http::HeaderMap,
    client: ClientExt,
    axum::Json(request): axum::Json<SaveAdmin>,
) -> Web {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    if !state.authorizer.authorize(&headers) {
        return web_reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(signed_in) = state.session_admin(&headers) else {
        return web_reply(StatusCode::FORBIDDEN, SESSION_REQUIRED);
    };
    let Some(username) = normalize_username(&request.username) else {
        return web_reply(StatusCode::BAD_REQUEST, "invalid admin username");
    };
    let mut domains: Vec<String> = Vec::new();
    if let Some(role) = request.role.as_deref() {
        match role {
            "admin" | "viewer" if request.domains.as_ref().is_none_or(Vec::is_empty) => {}
            "domain" => {
                let raw = request.domains.as_deref().unwrap_or_default();
                match parse_domains(raw.iter().map(String::as_str)) {
                    Ok(parsed) => domains = parsed,
                    Err(problem) => return web_reply(StatusCode::BAD_REQUEST, &problem),
                }
            }
            _ => {
                return web_reply(
                    StatusCode::BAD_REQUEST,
                    "role must be admin, viewer or domain (with domains)",
                );
            }
        }
        // Nobody locks themselves out by demoting their own account.
        if signed_in == username {
            return web_reply(StatusCode::BAD_REQUEST, "you cannot change your own role");
        }
    } else if request.domains.is_some() {
        return web_reply(StatusCode::BAD_REQUEST, "domains need role domain");
    }
    let notify_email = match request.notify_email.as_deref().map(normalize_notify_email) {
        Some(Ok(address)) => Some(address),
        Some(Err(problem)) => return web_reply(StatusCode::BAD_REQUEST, problem),
        None => None,
    };
    let password_changed = request.password.is_some();
    let hash = match request.password.map(|p| Zeroizing::new(p.into_bytes())) {
        Some(password) => {
            if let Err(problem) = check_new_password(&password) {
                return web_reply(StatusCode::BAD_REQUEST, problem);
            }
            match tokio::task::spawn_blocking(move || hash_password(&password)).await {
                Ok(Ok(hash)) => Some(hash),
                _ => return web_reply(StatusCode::SERVICE_UNAVAILABLE, HASH_FAILED),
            }
        }
        None => None,
    };
    // One transaction: a new account never exists with a broader role than asked.
    let saved = async {
        let mut tx = state.pool.begin().await?;
        let created = sqlx::query_scalar::<_, bool>("SELECT rmail.admin_users_upsert($1,$2,$3)")
            .bind(&username)
            .bind(hash.as_deref())
            .bind(request.disabled)
            .fetch_one(&mut *tx)
            .await?;
        if let Some(role) = request.role.as_deref() {
            sqlx::query("SELECT rmail.admin_users_set_role($1,$2,$3)")
                .bind(&username)
                .bind(role)
                .bind(&domains)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(address) = &notify_email {
            sqlx::query("SELECT rmail.admin_users_set_notify_email($1,$2)")
                .bind(&username)
                .bind(address.as_deref())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok::<bool, sqlx::Error>(created)
    }
    .await;
    match saved {
        Ok(created) => {
            state.reload_tokens().await;
            // Audit first: the actor comes from the session dropped below.
            let audit_domains = if domains.iter().map(String::len).sum::<usize>() > 2048 {
                serde_json::json!({ "count": domains.len(), "sample": &domains[..domains.len().min(10)] })
            } else {
                serde_json::json!(domains)
            };
            crate::admin_audit::spawn_record_global(
                &headers,
                client_addr(client),
                if created {
                    "admin.create"
                } else {
                    "admin.update"
                },
                &username,
                serde_json::json!({ "disabled": request.disabled, "password_changed": password_changed, "role": request.role, "domains": audit_domains, "notify_email": notify_email }),
            );
            // Not at the next sweep: a removed or re-keyed admin stops now. Only
            // a password change keeps the caller's own session, on the new hash.
            let cut = request.disabled == Some(true) || request.role.is_some();
            if password_changed || cut {
                state.drop_sessions(&username, &headers, hash.as_deref().filter(|_| !cut));
            }
            (
                if created {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                },
                axum::Json(serde_json::json!({ "username": username })),
            )
                .into_response()
        }
        Err(error) => web_db_error(error),
    }
}

async fn delete_admin(
    axum::extract::State(state): axum::extract::State<std::sync::Arc<AdminAccountsState>>,
    axum::extract::Path(username): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    client: ClientExt,
) -> Web {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    if !state.authorizer.authorize(&headers) {
        return web_reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if state.session_admin(&headers).is_none() {
        return web_reply(StatusCode::FORBIDDEN, SESSION_REQUIRED);
    }
    match sqlx::query_scalar::<_, bool>("SELECT rmail.admin_users_delete($1)")
        .bind(username.to_ascii_lowercase())
        .fetch_one(&state.pool)
        .await
    {
        Ok(true) => {
            state.reload_tokens().await;
            crate::admin_audit::record_global(
                &headers,
                client_addr(client),
                "admin.delete",
                &username.to_ascii_lowercase(),
                serde_json::json!({}),
            )
            .await;
            state.drop_sessions(&username.to_ascii_lowercase(), &headers, None);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => web_reply(StatusCode::NOT_FOUND, "no such admin"),
        Err(error) => web_db_error(error),
    }
}

/// API tokens for automation (`rmail.admin_api_tokens`, migration 34). A
/// token is shown once; only its SHA-256 is stored. `authorize` checks a
/// bearer against an in-memory set reloaded every 30 seconds and after any
/// change, so admin API calls never wait on the database.
///
/// ```text
/// GET    /api/v1/admin/tokens
/// POST   /api/v1/admin/tokens          {"name","days"?} -> {"token"} (shown once)
/// DELETE /api/v1/admin/tokens/{id}
/// ```
///
/// Each token belongs to the admin who created it (migration 37) and expires
/// (default [`TOKEN_DEFAULT_DAYS`] days). The reload keeps only unexpired
/// tokens of enabled owners; deleting an owner deletes its tokens. Creating
/// and deleting tokens needs an admin session, never a token.
pub struct ApiTokens {
    pool: PgPool,
    sessions: std::sync::Arc<crate::admin_session::SessionStore>,
    /// Token hash -> (expiry in Unix seconds, read-only scope).
    hashes: std::sync::RwLock<std::collections::HashMap<String, (i64, bool)>>,
    /// Hashes used since the last `last_used_at` write (flushed by the
    /// refresh loop, so a request never waits on the database).
    used: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Serializes reloads so an older snapshot never overwrites a newer one.
    reload_lock: tokio::sync::Mutex<()>,
    /// Bumped by `forget` so an in-flight reload discards stale rows.
    revoked_gen: std::sync::atomic::AtomicU64,
}

pub const TOKEN_DEFAULT_DAYS: i32 = 90;
pub const TOKEN_MAX_DAYS: i32 = 366;

const TOKEN_PREFIX: &str = "rmail_";

fn token_hash(token: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl ApiTokens {
    /// `sessions` identifies the admin who creates or deletes a token.
    pub fn new(
        pool: PgPool,
        sessions: std::sync::Arc<crate::admin_session::SessionStore>,
    ) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            pool,
            sessions,
            hashes: Default::default(),
            used: Default::default(),
            reload_lock: tokio::sync::Mutex::new(()),
            revoked_gen: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Write the last use of the tokens used since the previous call; at
    /// most one row update per token every five minutes.
    async fn flush_used(&self) {
        let used: Vec<String> = match self.used.lock() {
            Ok(mut used) => used.drain().collect(),
            Err(_) => return,
        };
        if used.is_empty() {
            return;
        }
        let _ = sqlx::query(
            "UPDATE rmail.admin_api_tokens SET last_used_at = clock_timestamp()
             WHERE token_hash = ANY($1)
               AND (last_used_at IS NULL OR last_used_at < clock_timestamp() - interval '5 minutes')",
        )
        .bind(used)
        .execute(&self.pool)
        .await;
    }

    pub async fn reload(&self) {
        let _guard = self.reload_lock.lock().await;
        let before = self.revoked_gen.load(std::sync::atomic::Ordering::Acquire);
        let rows = match tokio::time::timeout(
            DB_TIMEOUT,
            sqlx::query_as::<_, (String, i64, String)>(
                "SELECT token_hash, expires_unix, scope FROM rmail.admin_api_tokens_valid()",
            )
            .fetch_all(&self.pool),
        )
        .await
        {
            Ok(Ok(rows)) => rows,
            _ => {
                eprintln!(
                    "rmail: WARNING: admin API token reload failed; keeping the previous set"
                );
                return;
            }
        };
        if self.revoked_gen.load(std::sync::atomic::Ordering::Acquire) != before {
            return;
        }
        if let Ok(mut set) = self.hashes.write() {
            *set = rows
                .into_iter()
                .map(|(hash, expires, scope)| (hash, (expires, scope != "full")))
                .collect();
        }
    }

    /// Forget one token at once (the database row is already gone).
    fn forget(&self, hash: &str) {
        self.revoked_gen
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        if let Ok(mut set) = self.hashes.write() {
            set.remove(hash);
        }
    }

    fn authorize_at(&self, headers: &axum::http::HeaderMap, now_unix: i64) -> bool {
        let Some(token) = crate::util::bearer_token(headers)
            .filter(|t| t.starts_with(TOKEN_PREFIX) && t.len() <= 100)
        else {
            return false;
        };
        let hash = token_hash(token);
        let Some((expires, read_only)) = self
            .hashes
            .read()
            .ok()
            .and_then(|set| set.get(&hash).copied())
        else {
            return false;
        };
        // A read-only token passes only where the admin layer marked the
        // request as a GET/HEAD.
        if expires <= now_unix || (read_only && !crate::admin_session::safe_method_request(headers))
        {
            return false;
        }
        if let Ok(mut used) = self.used.lock() {
            used.insert(hash);
        }
        true
    }

    /// Keep the token set fresh until `stop`.
    pub async fn refresh_loop(
        self: std::sync::Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        loop {
            self.reload().await;
            self.flush_used().await;
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {}
            }
        }
    }

    pub fn router(
        self: std::sync::Arc<Self>,
        authorizer: std::sync::Arc<dyn crate::admin_auth::AdminAuthorizer + Send + Sync>,
    ) -> axum::Router {
        axum::Router::new()
            .route(
                "/api/v1/admin/tokens",
                axum::routing::get(list_tokens).post(create_token),
            )
            .route(
                "/api/v1/admin/tokens/{id}",
                axum::routing::delete(delete_token),
            )
            .layer(axum::extract::DefaultBodyLimit::max(4096))
            .with_state((self, authorizer))
    }
}

impl crate::admin_auth::AdminAuthorizer for ApiTokens {
    fn authorize(&self, headers: &axum::http::HeaderMap) -> bool {
        self.authorize_at(headers, (crate::failure_throttle::now_ms() / 1000) as i64)
    }
}

type TokenState = (
    std::sync::Arc<ApiTokens>,
    std::sync::Arc<dyn crate::admin_auth::AdminAuthorizer + Send + Sync>,
);

async fn list_tokens(
    axum::extract::State((tokens, authorizer)): axum::extract::State<TokenState>,
    headers: axum::http::HeaderMap,
) -> Web {
    use axum::response::IntoResponse;
    if !authorizer.authorize(&headers) {
        return web_reply(axum::http::StatusCode::UNAUTHORIZED, "unauthorized");
    }
    type TokenRow = (
        i64,
        String,
        String,
        Option<String>,
        String,
        String,
        Option<String>,
    );
    let rows: Result<Vec<TokenRow>, _> = sqlx::query_as(
        "SELECT id, name, to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
            owner, to_char(expires_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
            scope, to_char(last_used_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
         FROM rmail.admin_api_tokens ORDER BY id LIMIT 1000",
    )
    .fetch_all(&tokens.pool)
    .await;
    match rows {
        Ok(rows) => {
            let list: Vec<serde_json::Value> = rows
                .into_iter()
                .map(|(id, name, created, owner, expires, scope, last_used)| {
                    serde_json::json!({
                        "id": id,
                        "name": name,
                        "created_at": created,
                        "owner": owner,
                        "expires_at": expires,
                        "scope": scope,
                        "last_used_at": last_used,
                    })
                })
                .collect();
            axum::Json(serde_json::json!({ "tokens": list })).into_response()
        }
        Err(error) => web_db_error(error),
    }
}

#[derive(serde::Deserialize)]
struct NewToken {
    name: String,
    /// Lifetime in days (1 to [`TOKEN_MAX_DAYS`], default [`TOKEN_DEFAULT_DAYS`]).
    #[serde(default)]
    days: Option<i32>,
    /// `full` (default) or `read` (GET requests only).
    #[serde(default)]
    scope: Option<String>,
}

type ClientExt = Option<axum::Extension<crate::http_guard::ClientAddr>>;

fn client_addr(client: ClientExt) -> Option<std::net::IpAddr> {
    client.map(|axum::Extension(crate::http_guard::ClientAddr(ip))| ip)
}

/// The signed-in admin session's username, or the response refusing the call.
// The error is the finished HTTP reply, as in webmail.rs.
#[allow(clippy::result_large_err)]
fn require_session(
    tokens: &ApiTokens,
    authorizer: &(dyn crate::admin_auth::AdminAuthorizer + Send + Sync),
    headers: &axum::http::HeaderMap,
) -> Result<String, Web> {
    if !authorizer.authorize(headers) {
        return Err(web_reply(
            axum::http::StatusCode::UNAUTHORIZED,
            "unauthorized",
        ));
    }
    tokens
        .sessions
        .session_admin(headers, crate::failure_throttle::now_ms())
        .ok_or_else(|| web_reply(axum::http::StatusCode::FORBIDDEN, SESSION_REQUIRED))
}

async fn create_token(
    axum::extract::State((tokens, authorizer)): axum::extract::State<TokenState>,
    headers: axum::http::HeaderMap,
    client: ClientExt,
    axum::Json(request): axum::Json<NewToken>,
) -> Web {
    use axum::response::IntoResponse;
    let owner = match require_session(&tokens, authorizer.as_ref(), &headers) {
        Ok(owner) => owner,
        Err(refused) => return refused,
    };
    let scope = request.scope.as_deref().unwrap_or("full");
    if !matches!(scope, "full" | "read") {
        return web_reply(
            axum::http::StatusCode::BAD_REQUEST,
            "the scope is full or read",
        );
    }
    let name = request.name.trim();
    if name.is_empty() || name.len() > 100 || name.chars().any(char::is_control) {
        return web_reply(axum::http::StatusCode::BAD_REQUEST, "give the token a name");
    }
    let days = request.days.unwrap_or(TOKEN_DEFAULT_DAYS);
    if !(1..=TOKEN_MAX_DAYS).contains(&days) {
        return web_reply(
            axum::http::StatusCode::BAD_REQUEST,
            "a token lives 1 to 366 days",
        );
    }
    let Some(raw) = crate::util::random_hex(24) else {
        return web_reply(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "token generation failed",
        );
    };
    let token = format!("{TOKEN_PREFIX}{raw}");
    match sqlx::query(
        "INSERT INTO rmail.admin_api_tokens(name, token_hash, owner, expires_at, scope)
         VALUES($1, $2, $3, clock_timestamp() + make_interval(days => $4), $5)",
    )
    .bind(name)
    .bind(token_hash(&token))
    .bind(&owner)
    .bind(days)
    .bind(scope)
    .execute(&tokens.pool)
    .await
    {
        Ok(_) => {
            tokens.reload().await;
            crate::admin_audit::record_global(
                &headers,
                client_addr(client),
                "token.create",
                name,
                serde_json::json!({ "owner": owner, "days": days, "scope": scope }),
            )
            .await;
            (
                axum::http::StatusCode::CREATED,
                axum::Json(serde_json::json!({ "token": token })),
            )
                .into_response()
        }
        Err(error) => web_db_error(error),
    }
}

async fn delete_token(
    axum::extract::State((tokens, authorizer)): axum::extract::State<TokenState>,
    axum::extract::Path(id): axum::extract::Path<i64>,
    headers: axum::http::HeaderMap,
    client: ClientExt,
) -> Web {
    use axum::response::IntoResponse;
    if let Err(refused) = require_session(&tokens, authorizer.as_ref(), &headers) {
        return refused;
    }
    match sqlx::query_scalar::<_, String>(
        "DELETE FROM rmail.admin_api_tokens WHERE id = $1 RETURNING token_hash",
    )
    .bind(id)
    .fetch_optional(&tokens.pool)
    .await
    {
        Ok(Some(hash)) => {
            // Effective now, even if the reload below fails.
            tokens.forget(&hash);
            tokens.reload().await;
            crate::admin_audit::record_global(
                &headers,
                client_addr(client),
                "token.delete",
                &id.to_string(),
                serde_json::json!({}),
            )
            .await;
            axum::http::StatusCode::NO_CONTENT.into_response()
        }
        Ok(None) => web_reply(axum::http::StatusCode::NOT_FOUND, "no such token"),
        Err(error) => web_db_error(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn api_tokens_accept_only_known_bearer_hashes() {
        use crate::admin_auth::AdminAuthorizer as _;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let sessions = std::sync::Arc::new(
            crate::admin_session::SessionStore::new(Default::default()).unwrap(),
        );
        let tokens = ApiTokens::new(pool, sessions);
        let good = "rmail_00112233445566778899aabbccddeeff0011223344556677";
        tokens
            .hashes
            .write()
            .unwrap()
            .insert(token_hash(good), (i64::MAX, false));
        let bearer = |value: &str| {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {value}").parse().unwrap(),
            );
            headers
        };
        assert!(tokens.authorize(&bearer(good)));
        assert!(!tokens.authorize(&bearer("rmail_0000")));
        assert!(!tokens.authorize(&bearer(&good[6..])), "prefix required");
        assert!(!tokens.authorize(&axum::http::HeaderMap::new()));

        // Expired tokens are refused; a deleted one is forgotten at once.
        let old = "rmail_ffeeddccbbaa99887766554433221100ffeeddccbbaa9988";
        tokens
            .hashes
            .write()
            .unwrap()
            .insert(token_hash(old), (1_000, false));
        assert!(tokens.authorize_at(&bearer(old), 999));
        assert!(!tokens.authorize_at(&bearer(old), 1_000));
        tokens.forget(&token_hash(good));
        assert!(!tokens.authorize(&bearer(good)));
        assert!(tokens.used.lock().unwrap().contains(&token_hash(old)));

        // A read-only token passes only on requests the admin layer marked
        // as GET/HEAD, never on writes (own-passkey writes included).
        let reader = "rmail_aaaabbbbccccddddeeeeffff00001111222233334444";
        tokens
            .hashes
            .write()
            .unwrap()
            .insert(token_hash(reader), (i64::MAX, true));
        assert!(!tokens.authorize(&bearer(reader)));
        let layered = crate::admin_api::with_auth_scoped(
            axum::Router::new().route(
                "/api/v1/admin/{*rest}",
                axum::routing::any(|| async { "ok" }),
            ),
            tokens.clone(),
            None,
        );
        for (method, uri, expected) in [
            ("GET", "/api/v1/admin/queue", axum::http::StatusCode::OK),
            ("HEAD", "/api/v1/admin/queue", axum::http::StatusCode::OK),
            (
                "POST",
                "/api/v1/admin/queue/flush",
                axum::http::StatusCode::UNAUTHORIZED,
            ),
            (
                "POST",
                "/api/v1/admin/session/passkeys",
                axum::http::StatusCode::UNAUTHORIZED,
            ),
            (
                "DELETE",
                "/api/v1/admin/session/passkeys/1",
                axum::http::StatusCode::UNAUTHORIZED,
            ),
        ] {
            use tower::ServiceExt;
            let request = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {reader}"),
                )
                // A client cannot forge the marker.
                .header(crate::admin_session::SAFE_METHOD_MARKER, "1")
                .body(axum::body::Body::empty())
                .unwrap();
            let response = layered.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected, "{method} {uri}");
        }
    }

    #[tokio::test]
    async fn only_admin_sessions_create_or_delete_tokens_and_admins() {
        use axum::body::Body;
        use tower::ServiceExt;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let sessions = std::sync::Arc::new(
            crate::admin_session::SessionStore::new(Default::default()).unwrap(),
        );
        let tokens = ApiTokens::new(pool.clone(), sessions.clone());
        let machine = "rmail_00112233445566778899aabbccddeeff0011223344556677";
        tokens
            .hashes
            .write()
            .unwrap()
            .insert(token_hash(machine), (i64::MAX, false));
        // The authorizer accepts the machine token, like the live gate does.
        let gate: std::sync::Arc<dyn crate::admin_auth::AdminAuthorizer + Send + Sync> =
            tokens.clone();
        let app = tokens.clone().router(gate.clone()).merge(
            std::sync::Arc::new(
                AdminAccountsState::new(pool, gate).with_session_gate(sessions, tokens),
            )
            .router(),
        );
        for (method, uri, body) in [
            ("POST", "/api/v1/admin/tokens", r#"{"name":"ci"}"#),
            ("DELETE", "/api/v1/admin/tokens/1", ""),
            (
                "POST",
                "/api/v1/admin/admins",
                r#"{"username":"evil","password":"long enough password"}"#,
            ),
            ("DELETE", "/api/v1/admin/admins/ops", ""),
        ] {
            let request = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {machine}"),
                )
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                axum::http::StatusCode::FORBIDDEN,
                "{method} {uri}"
            );
        }
    }

    #[test]
    fn usernames_are_lowercase_bounded_and_never_addresses() {
        assert_eq!(
            normalize_username("Ops.Admin_1-x").as_deref(),
            Some("ops.admin_1-x")
        );
        assert_eq!(
            normalize_username(&"a".repeat(64)).as_deref(),
            Some(&*"a".repeat(64))
        );
        for bad in [
            "",
            "admin@example.test",
            "@",
            "a b",
            " admin",
            "admin\n",
            "ädmin",
            "admin+x",
            &"a".repeat(65),
        ] {
            assert_eq!(normalize_username(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn new_password_policy_is_12_to_1024_bytes() {
        assert!(check_new_password(&[b'x'; 11]).is_err());
        assert!(check_new_password(&[b'x'; 12]).is_ok());
        assert!(check_new_password(&[b'x'; 1024]).is_ok());
        assert!(check_new_password(&[b'x'; 1025]).is_err());
    }

    #[test]
    fn created_hashes_round_trip_through_password_verify() {
        let hash = hash_password(b"correct horse battery").unwrap();
        assert!(hash.starts_with("$6$rounds=100000$"), "{hash}");
        let prepared = crate::password_verify::prepare_sha512(&hash, HASH_ROUNDS).unwrap();
        assert_eq!(prepared.rounds(), HASH_ROUNDS);
        assert_eq!(prepared.verify(b"correct horse battery"), Ok(true));
        assert_eq!(prepared.verify(b"correct horse batter"), Ok(false));
        // Salts are random.
        assert_ne!(
            hash_with_rounds(b"x", 1_000).unwrap(),
            hash_with_rounds(b"x", 1_000).unwrap()
        );
    }

    #[test]
    fn cli_parses_commands_and_rejects_mailbox_names() {
        let args = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(parse(&args(&["admin", "list"])), Ok(AdminCommand::List));
        assert_eq!(
            parse(&args(&["admin", "add", "Root"])),
            Ok(AdminCommand::Add("root".into()))
        );
        assert_eq!(
            parse(&args(&["admin", "delete", "ops"])),
            Ok(AdminCommand::Delete("ops".into()))
        );
        assert_eq!(
            parse(&args(&["admin", "totp-reset", "Ops"])),
            Ok(AdminCommand::TotpReset("ops".into()))
        );
        assert!(parse(&args(&["admin", "totp-reset"])).is_err());
        assert!(parse(&args(&["admin", "add", "root@example.test"])).is_err());
        assert!(parse(&args(&["admin", "add", "root", "password"])).is_err());
        assert_eq!(
            parse(&args(&["admin", "role", "Root", "viewer"])),
            Ok(AdminCommand::Role("root".into(), "viewer"))
        );
        assert!(parse(&args(&["admin", "role", "root", "owner"])).is_err());
        assert_eq!(
            parse(&args(&[
                "admin",
                "role",
                "Ops",
                "domain",
                "Example.TEST.,b.example,example.test"
            ])),
            Ok(AdminCommand::DomainRole(
                "ops".into(),
                vec!["example.test".into(), "b.example".into()]
            ))
        );
        for bad in [
            "",
            ",",
            "nodot",
            "a_b.example",
            "bad,dom ain.example",
            "-x.example",
        ] {
            assert!(
                parse(&args(&["admin", "role", "ops", "domain", bad])).is_err(),
                "{bad:?}"
            );
        }
        assert!(parse(&args(&["admin", "role", "ops", "domain"])).is_err());
        let many: Vec<String> = (0..101).map(|n| format!("d{n}.example")).collect();
        assert!(parse_domains(many.iter().map(String::as_str)).is_err());
        assert!(parse(&args(&["admin"])).is_err());
        assert_eq!(
            parse(&args(&["admin", "notify", "Ops", " Ops@Example.TEST "])),
            Ok(AdminCommand::Notify(
                "ops".into(),
                Some("Ops@example.test".into())
            ))
        );
        // The web form uses the same normalization.
        assert_eq!(
            normalize_notify_email("first-last@example.test"),
            Ok(Some("first-last@example.test".into()))
        );
        assert_eq!(
            parse(&args(&[
                "admin",
                "notify",
                "ops",
                "first-last@example.test"
            ])),
            Ok(AdminCommand::Notify(
                "ops".into(),
                Some("first-last@example.test".into())
            ))
        );
        assert_eq!(
            parse(&args(&["admin", "notify", "ops", "off"])),
            Ok(AdminCommand::Notify("ops".into(), None))
        );
        for bad in [
            "ops",
            "a b@x.test",
            "a@x.test\r\nBcc: c@x.test",
            "a@b@x.test",
        ] {
            assert!(
                parse(&args(&["admin", "notify", "ops", bad])).is_err(),
                "{bad:?}"
            );
        }
    }
}
