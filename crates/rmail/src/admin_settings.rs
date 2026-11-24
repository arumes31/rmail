//! Admin settings overview and the karma (bad connections) page.
//!
//! ```text
//! GET    /api/v1/admin/settings          running configuration, secret-free
//! GET    /api/v1/admin/karma             {"defer_at":-10,"entries":[{"ip","score"}]}
//! PUT    /api/v1/admin/karma/settings    {"defer_at":-10}
//! DELETE /api/v1/admin/karma/{ip}
//! ```
//!
//! Most server settings are environment variables read once at startup, so
//! the overview shows each effective value with the variable that changes it.
//! Only an allowlist of plain settings is shown: passwords, tokens, keys,
//! secrets and connection URLs (which may carry credentials) never are; for
//! SRS only whether a secret is configured. The karma defer threshold is the
//! one runtime setting here (`rmail.server_settings`, key `karma-defer`).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use rmail_config::Config;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::admin_auth::AdminAuthorizer;
use crate::connection_checks::ConnectionChecks;

const KARMA_KEY: &str = "karma-defer";
const MAX_KARMA_ROWS: usize = 500;
/// Accepted defer thresholds: at least one bad event, at most a very low score.
const DEFER_RANGE: std::ops::RangeInclusive<i64> = -1000..=-1;

fn bind(value: Option<std::net::SocketAddr>) -> String {
    value.map_or_else(|| "off".to_owned(), |address| address.to_string())
}

fn on_off(value: bool) -> String {
    if value { "on" } else { "off" }.to_owned()
}

fn row(label: &str, value: impl Into<String>, env: &str) -> Value {
    json!({ "label": label, "value": value.into(), "env": env })
}

/// The running configuration grouped by settings page. `lookup` reads the
/// process environment; only the variables named below are ever read.
pub fn summary(
    config: &Config,
    checks: &ConnectionChecks,
    lookup: impl Fn(&str) -> Option<String>,
) -> Value {
    let env = |key: &str, default: &str| lookup(key).unwrap_or_else(|| default.to_owned());
    let cleaning = config.cleaning;
    let days = |value: Option<u64>| value.map_or_else(|| "-".to_owned(), |d| format!("{d} days"));
    let srs_secret = lookup("SRS_SECRETS")
        .or_else(|| lookup("SRS_SECRET"))
        .is_some();
    let sections = [
        (
            "server",
            vec![
                row("Mail host name", &config.mail_hostname, "MAIL_HOSTNAME"),
                row(
                    "HTTPS (admin, webmail, DAV)",
                    config.http_bind.to_string(),
                    "HTTP_BIND",
                ),
                row(
                    "Health endpoint",
                    config.health_bind.to_string(),
                    "HEALTH_BIND",
                ),
                row("SMTP (MX, port 25)", bind(config.smtp_bind), "SMTP_BIND"),
                row(
                    "Submission (STARTTLS)",
                    bind(config.submission_bind),
                    "SUBMISSION_BIND",
                ),
                row(
                    "Submission (implicit TLS)",
                    bind(config.smtps_bind),
                    "SMTPS_BIND",
                ),
                row("IMAP", bind(config.imap_bind), "IMAP_BIND"),
                row("IMAPS", bind(config.imaps_bind), "IMAPS_BIND"),
                row("POP3", bind(config.pop3_bind), "POP3_BIND"),
                row("POP3S", bind(config.pop3s_bind), "POP3S_BIND"),
                row("ManageSieve", bind(config.sieve_bind), "SIEVE_BIND"),
                row("LMTP", bind(config.lmtp_bind), "LMTP_BIND"),
                row(
                    "Relay networks",
                    env("RELAY_NETWORKS", "loopback only"),
                    "RELAY_NETWORKS",
                ),
                row(
                    "Trusted HTTP proxies",
                    env("HTTP_TRUSTED_PROXIES", "none"),
                    "HTTP_TRUSTED_PROXIES",
                ),
                row(
                    "Sign-in requires TLS",
                    on_off(config.auth_require_tls),
                    "AUTH_REQUIRE_TLS",
                ),
                row(
                    "Default sign-in domain",
                    config
                        .auth_default_domain
                        .clone()
                        .unwrap_or_else(|| "-".into()),
                    "AUTH_DEFAULT_DOMAIN",
                ),
                row(
                    "DNS resolver",
                    env("OUTBOUND_DNS_SERVER", "not set"),
                    "OUTBOUND_DNS_SERVER",
                ),
                row(
                    "Outbound delivery",
                    env("OUTBOUND_QUEUE_ENABLED", "false"),
                    "OUTBOUND_QUEUE_ENABLED",
                ),
                row(
                    "Outbound TLS",
                    env("OUTBOUND_TLS", "opportunistic"),
                    "OUTBOUND_TLS",
                ),
            ],
        ),
        (
            "dnsbl",
            vec![row(
                "DNSBL zones checked at MAIL",
                if checks.dnsbl_zones().is_empty() {
                    "none".to_owned()
                } else {
                    checks.dnsbl_zones().join(", ")
                },
                "MX_DNSBL_ZONES",
            )],
        ),
        (
            "srs",
            vec![
                row(
                    "Sender rewriting for forwards",
                    if srs_secret {
                        "on"
                    } else {
                        "off (no secret set)"
                    },
                    "SRS_SECRET",
                ),
                row(
                    "SRS domain",
                    env("SRS_DOMAIN", &config.mail_hostname),
                    "SRS_DOMAIN",
                ),
            ],
        ),
        (
            "strictfrom",
            vec![
                row(
                    "Authenticated senders may only use their own addresses",
                    "always on",
                    "",
                ),
                row(
                    "Per-mailbox exception",
                    "strict_from_disabled flag (kept from imported accounts)",
                    "",
                ),
            ],
        ),
        (
            "cleaning",
            vec![
                row(
                    "Log cleaning",
                    on_off(cleaning.is_some()),
                    "CLEANING_ENABLED",
                ),
                row(
                    "Cleaning interval",
                    cleaning.map_or_else(|| "-".to_owned(), |c| format!("{} s", c.interval_secs)),
                    "CLEANING_INTERVAL",
                ),
                row(
                    "Log retention",
                    days(cleaning.map(|c| c.log_retention_days)),
                    "CLEANING_LOG_RETENTION_DAYS",
                ),
                row(
                    "Rotated log retention",
                    days(cleaning.map(|c| c.rotated_retention_days)),
                    "CLEANING_ROTATED_RETENTION_DAYS",
                ),
                row("Message trace retention", "30 days", ""),
                row(
                    "Deleted and emptied mailboxes kept",
                    format!(
                        "{} days",
                        crate::mailbox_admin::DELETED_MAIL_RETENTION.as_secs() / 86_400
                    ),
                    "",
                ),
                row("Backups kept", env("BACKUP_KEEP", "default"), "BACKUP_KEEP"),
            ],
        ),
        (
            "limits",
            vec![
                row(
                    "Largest message (SMTP SIZE)",
                    format!("{} MiB", crate::lmtp::DEFAULT_MAX_MESSAGE_BYTES >> 20),
                    "",
                ),
                row(
                    "Largest outbound message",
                    format!("{} MiB", crate::outbound_smtp::MAX_MESSAGE_BYTES >> 20),
                    "",
                ),
                row(
                    "Default mailbox quota (bytes)",
                    env("USER_QUOTA_BYTES", "not set"),
                    "USER_QUOTA_BYTES",
                ),
            ],
        ),
        (
            "privacy",
            vec![
                row(
                    "Message trace keeps subjects",
                    env("MESSAGE_TRACE_SUBJECTS", "true"),
                    "MESSAGE_TRACE_SUBJECTS",
                ),
                row(
                    "Hide the client name and IP in Received for authenticated senders",
                    env("SUBMISSION_HIDE_CLIENT_IP", "true"),
                    "SUBMISSION_HIDE_CLIENT_IP",
                ),
                row(
                    "Message trace keeps the SMTP client address of inbound mail",
                    "yes",
                    "",
                ),
                row("Message bodies in the trace", "never", ""),
            ],
        ),
        (
            "badconnections",
            vec![
                row(
                    "Early talker pause",
                    format!("{} ms", checks.early_talker().as_millis()),
                    "MX_EARLY_TALKER_MS",
                ),
                row(
                    "Karma defer threshold (startup value; edit on the karma page)",
                    env("MX_KARMA_DEFER", "-10"),
                    "MX_KARMA_DEFER",
                ),
                row(
                    "Karma memory",
                    "24 h, score halves every 6 h; kept across restarts in karma.state",
                    "",
                ),
            ],
        ),
        (
            "sieve",
            vec![
                row(
                    "Script store",
                    env("SIEVE_STORE_DIR", "not set (filters off)"),
                    "SIEVE_STORE_DIR",
                ),
                row(
                    "Largest script",
                    format!("{} KiB", crate::managesieve::DEFAULT_MAX_SCRIPT_BYTES >> 10),
                    "",
                ),
                row(
                    "Scripts per mailbox",
                    crate::managesieve::DEFAULT_MAX_SCRIPTS.to_string(),
                    "",
                ),
                row(
                    "All scripts of a mailbox",
                    format!(
                        "{} KiB",
                        crate::managesieve::DEFAULT_MAX_TOTAL_SCRIPT_BYTES >> 10
                    ),
                    "",
                ),
            ],
        ),
        (
            "performance",
            vec![
                row(
                    "Parallel outbound deliveries",
                    env("OUTBOUND_MAX_JOBS", "32"),
                    "OUTBOUND_MAX_JOBS",
                ),
                row(
                    "Queue poll interval (s)",
                    env("QUEUE_POLL_SECS", "30"),
                    "QUEUE_POLL_SECS",
                ),
                row(
                    "Outbound connect timeout (s)",
                    env("OUTBOUND_CONNECT_TIMEOUT_SECS", "10"),
                    "OUTBOUND_CONNECT_TIMEOUT_SECS",
                ),
                row(
                    "Outbound I/O timeout (s)",
                    env("OUTBOUND_IO_TIMEOUT_SECS", "30"),
                    "OUTBOUND_IO_TIMEOUT_SECS",
                ),
                row(
                    "Connection reuse",
                    env("OUTBOUND_POOL", "on"),
                    "OUTBOUND_POOL",
                ),
                row(
                    "IMAP high-performance mode",
                    env("DOVECOT_PERFORMANCE_MODE", "not set"),
                    "DOVECOT_PERFORMANCE_MODE",
                ),
            ],
        ),
    ];
    let sections: serde_json::Map<String, Value> = sections
        .into_iter()
        .map(|(id, rows)| (id.to_owned(), Value::Array(rows)))
        .collect();
    json!({ "sections": sections })
}

pub struct SettingsAdminState {
    summary: Value,
    pool: PgPool,
    checks: Arc<ConnectionChecks>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl SettingsAdminState {
    pub fn new(
        summary: Value,
        pool: PgPool,
        checks: Arc<ConnectionChecks>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Self {
        Self {
            summary,
            pool,
            checks,
            authorizer,
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/settings", get(settings))
            .route("/api/v1/admin/karma", get(karma))
            .route("/api/v1/admin/karma/settings", put(save_karma_settings))
            .route("/api/v1/admin/karma/{ip}", delete(clear_karma))
            .layer(axum::extract::DefaultBodyLimit::max(4096))
            .with_state(self)
    }
}

/// A stored server setting for a startup loader (run in the background). A
/// database that is still starting is retried for about 30 seconds, so a
/// transient error does not leave the defaults in force until the next save.
pub async fn startup_setting(pool: &PgPool, key: &str) -> Option<Value> {
    startup_setting_result(pool, key).await.ok().flatten()
}

/// [`startup_setting`], but `Err` when the database stayed unreadable, so a
/// caller can tell "not stored" from "unknown".
pub(crate) async fn startup_setting_result(pool: &PgPool, key: &str) -> Result<Option<Value>, ()> {
    const ATTEMPTS: u32 = 10;
    // A query that hangs (a lock, a stalled connection) counts as a failed
    // attempt, so the retries and the caller's fallback still run.
    const ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    for attempt in 1..=ATTEMPTS {
        match tokio::time::timeout(
            ATTEMPT_TIMEOUT,
            sqlx::query_scalar("SELECT value FROM rmail.server_settings WHERE key = $1")
                .bind(key)
                .fetch_optional(pool),
        )
        .await
        {
            Ok(Ok(value)) => return Ok(value),
            Ok(Err(error)) => {
                eprintln!("rmail: setting {key} could not be read ({attempt}/{ATTEMPTS}): {error}");
            }
            Err(_) => {
                eprintln!(
                    "rmail: setting {key} could not be read ({attempt}/{ATTEMPTS}): timed out"
                );
            }
        }
        if attempt < ATTEMPTS {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }
    }
    eprintln!("rmail: setting {key} unavailable; using defaults until it is saved again");
    Err(())
}

/// Apply a stored karma defer threshold over the environment default.
pub async fn load_karma(pool: &PgPool, checks: &ConnectionChecks) {
    if let Some(value) = startup_setting(pool, KARMA_KEY)
        .await
        .and_then(|v| v.get("defer_at").and_then(Value::as_i64))
        .filter(|v| DEFER_RANGE.contains(v))
    {
        checks.set_defer_at(value);
    }
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

type Client = Option<axum::Extension<crate::http_guard::ClientAddr>>;

fn client_ip(client: Client) -> Option<std::net::IpAddr> {
    client.map(|axum::Extension(crate::http_guard::ClientAddr(ip))| ip)
}

async fn settings(State(state): State<Arc<SettingsAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    Json(state.summary.clone()).into_response()
}

async fn karma(State(state): State<Arc<SettingsAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let entries: Vec<Value> = state
        .checks
        .karma_entries(MAX_KARMA_ROWS)
        .into_iter()
        .map(|(ip, score)| json!({ "ip": ip, "score": score }))
        .collect();
    Json(json!({
        "defer_at": state.checks.defer_at(),
        "limit": MAX_KARMA_ROWS,
        "entries": entries,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct KarmaSettings {
    defer_at: i64,
}

async fn save_karma_settings(
    State(state): State<Arc<SettingsAdminState>>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<KarmaSettings>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !DEFER_RANGE.contains(&request.defer_at) {
        return reply(
            StatusCode::BAD_REQUEST,
            "the defer threshold must be between -1000 and -1",
        );
    }
    let saved = sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(KARMA_KEY)
    .bind(json!({ "defer_at": request.defer_at }))
    .execute(&state.pool)
    .await;
    if saved.is_err() {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable");
    }
    state.checks.set_defer_at(request.defer_at);
    crate::admin_audit::record_global(
        &headers,
        client_ip(client),
        "karma.settings",
        "",
        json!({ "defer_at": request.defer_at }),
    )
    .await;
    Json(json!({ "defer_at": request.defer_at })).into_response()
}

async fn clear_karma(
    State(state): State<Arc<SettingsAdminState>>,
    Path(ip): Path<String>,
    headers: HeaderMap,
    client: Client,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Ok(ip) = ip.trim().parse::<std::net::IpAddr>() else {
        return reply(StatusCode::BAD_REQUEST, "invalid IP address");
    };
    if !state.checks.clear_karma(ip) {
        return reply(StatusCode::NOT_FOUND, "no karma entry for this address");
    }
    crate::admin_audit::record_global(
        &headers,
        client_ip(client),
        "karma.clear",
        &ip.to_string(),
        json!({}),
    )
    .await;
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_auth::StaticToken;
    use tower::ServiceExt;

    const TOKEN: &str = "rmail-admin-token-0123456789";

    fn env(key: &str) -> Option<String> {
        match key {
            "DATABASE_URL" => Some("postgres://rmail_app:db-password-42@db/rmail".into()),
            "SRS_SECRET" => Some("srs-secret-value-43".into()),
            "RSPAMD_PASSWORD" => Some("rspamd-password-44".into()),
            "ADMIN_API_TOKEN" => Some("admin-token-value-45".into()),
            "MONITORING_TOKEN" => Some("monitoring-token-46".into()),
            "MAIL_HOSTNAME" => Some("mail.example.test".into()),
            "MX_DNSBL_ZONES" => Some("zen.example.org".into()),
            "OUTBOUND_MAX_JOBS" => Some("8".into()),
            _ => None,
        }
    }

    fn checks() -> Arc<ConnectionChecks> {
        ConnectionChecks::from_lookup(env).unwrap()
    }

    #[test]
    fn summary_shows_effective_values_and_never_secrets() {
        let config = Config::from_lookup(env).unwrap();
        let summary = summary(&config, &checks(), env);
        let text = summary.to_string();
        for secret in [
            "db-password-42",
            "srs-secret-value-43",
            "rspamd-password-44",
            "admin-token-value-45",
            "monitoring-token-46",
            "postgres://",
        ] {
            assert!(!text.contains(secret), "{secret} leaked");
        }
        for section in [
            "server",
            "dnsbl",
            "srs",
            "strictfrom",
            "cleaning",
            "limits",
            "privacy",
            "badconnections",
            "sieve",
            "performance",
        ] {
            assert!(summary["sections"][section].is_array(), "{section}");
        }
        assert!(text.contains("mail.example.test"));
        assert!(text.contains("zen.example.org"));
        let srs = &summary["sections"]["srs"][0]["value"];
        assert_eq!(srs, "on");
        let jobs = summary["sections"]["performance"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["env"] == "OUTBOUND_MAX_JOBS")
            .unwrap();
        assert_eq!(jobs["value"], "8");
        // No row names a secret-bearing variable.
        for rows in summary["sections"].as_object().unwrap().values() {
            for row in rows.as_array().unwrap() {
                let env = row["env"].as_str().unwrap();
                assert!(
                    !["PASSWORD", "TOKEN", "KEY", "URL"]
                        .iter()
                        .any(|word| env.contains(word)),
                    "{env}"
                );
            }
        }
    }

    fn app(checks: Arc<ConnectionChecks>) -> Router {
        Arc::new(SettingsAdminState::new(
            json!({ "sections": {} }),
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://rmail_app:unused@127.0.0.1:1/rmail")
                .unwrap(),
            checks,
            Arc::new(StaticToken::new(TOKEN).unwrap()),
        ))
        .router()
    }

    fn request(
        method: &str,
        uri: &str,
        token: bool,
        body: &str,
    ) -> axum::http::Request<axum::body::Body> {
        let mut builder = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header(axum::http::header::CONTENT_TYPE, "application/json");
        if token {
            builder = builder.header(axum::http::header::AUTHORIZATION, format!("Bearer {TOKEN}"));
        }
        builder
            .body(axum::body::Body::from(body.to_owned()))
            .unwrap()
    }

    #[tokio::test]
    async fn karma_routes_are_authorized_and_validate_input() {
        let checks = checks();
        let ip: std::net::IpAddr = "192.0.2.50".parse().unwrap();
        checks.record(ip, -5);
        let app = app(checks.clone());
        for (method, uri, body) in [
            ("GET", "/api/v1/admin/settings", ""),
            ("GET", "/api/v1/admin/karma", ""),
            ("PUT", "/api/v1/admin/karma/settings", r#"{"defer_at":-5}"#),
            ("DELETE", "/api/v1/admin/karma/192.0.2.50", ""),
        ] {
            let response = app
                .clone()
                .oneshot(request(method, uri, false, body))
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {uri}"
            );
        }
        let listed = app
            .clone()
            .oneshot(request("GET", "/api/v1/admin/karma", true, ""))
            .await
            .unwrap();
        assert_eq!(listed.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(listed.into_body(), 1 << 16)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["entries"][0]["ip"], "192.0.2.50");
        assert_eq!(body["entries"][0]["score"], -5);
        assert_eq!(body["defer_at"], -10);

        let bad = app
            .clone()
            .oneshot(request("DELETE", "/api/v1/admin/karma/not-an-ip", true, ""))
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        let range = app
            .clone()
            .oneshot(request(
                "PUT",
                "/api/v1/admin/karma/settings",
                true,
                r#"{"defer_at":5}"#,
            ))
            .await
            .unwrap();
        assert_eq!(range.status(), StatusCode::BAD_REQUEST);
        assert_eq!(checks.defer_at(), -10);

        let cleared = app
            .clone()
            .oneshot(request(
                "DELETE",
                "/api/v1/admin/karma/192.0.2.50",
                true,
                "",
            ))
            .await
            .unwrap();
        assert_eq!(cleared.status(), StatusCode::NO_CONTENT);
        assert!(checks.karma_entries(10).is_empty());
        let again = app
            .oneshot(request(
                "DELETE",
                "/api/v1/admin/karma/192.0.2.50",
                true,
                "",
            ))
            .await
            .unwrap();
        assert_eq!(again.status(), StatusCode::NOT_FOUND);
    }
}
