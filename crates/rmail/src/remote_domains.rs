//! Remote domains: per external domain, whether automatic
//! replies (Sieve vacation) and automatic forwarding (Sieve redirect) may go
//! there. `*` is the default for every other domain; the most specific
//! listed domain (a subdomain matches its parent) wins. Without settings
//! both are allowed.
//!
//! ```text
//! GET/PUT /api/v1/admin/remote-domains   {"domains":[{"domain":"*","auto_reply":true,"auto_forward":true}]}
//! ```
//!
//! Stored in `rmail.server_settings` (key `remote-domains`).
//! shortcut: the active policy is process-wide state read by local
//! delivery; pass it through the sinks if several policies are ever needed.

use std::sync::{Arc, RwLock};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;

use crate::admin_audit::{Client, client_ip};
use crate::admin_auth::AdminAuthorizer;

const KEY: &str = "remote-domains";
const MAX_DOMAINS: usize = 500;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct RemoteDomain {
    pub domain: String,
    #[serde(default = "yes")]
    pub auto_reply: bool,
    #[serde(default = "yes")]
    pub auto_forward: bool,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RemoteDomains {
    #[serde(default)]
    pub domains: Vec<RemoteDomain>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Automatic {
    Reply,
    Forward,
}

static ACTIVE: RwLock<Option<RemoteDomains>> = RwLock::new(None);

impl RemoteDomains {
    /// Whether `kind` may go to the domain of `address`.
    pub fn allows(&self, kind: Automatic, address: &str) -> bool {
        let domain = address
            .rsplit_once('@')
            .map_or(address, |(_, d)| d)
            .trim_end_matches(['.', '>'])
            .to_ascii_lowercase();
        let entry = self
            .domains
            .iter()
            .filter(|e| {
                e.domain == domain
                    || (e.domain != "*" && domain.ends_with(&format!(".{}", e.domain)))
            })
            .max_by_key(|e| e.domain.len())
            .or_else(|| self.domains.iter().find(|e| e.domain == "*"));
        entry.is_none_or(|e| match kind {
            Automatic::Reply => e.auto_reply,
            Automatic::Forward => e.auto_forward,
        })
    }
}

/// The active policy's verdict (allowed when none is set).
pub fn allows(kind: Automatic, address: &str) -> bool {
    ACTIVE
        .read()
        .ok()
        .and_then(|active| active.as_ref().map(|p| p.allows(kind, address)))
        .unwrap_or(true)
}

fn activate(policy: RemoteDomains) {
    if let Ok(mut active) = ACTIVE.write() {
        *active = Some(policy);
    }
}

pub struct RemoteDomainsAdmin {
    pool: PgPool,
}

impl RemoteDomainsAdmin {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }

    async fn stored(&self) -> Result<RemoteDomains, sqlx::Error> {
        let value: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM rmail.server_settings WHERE key = $1")
                .bind(KEY)
                .fetch_optional(&self.pool)
                .await?;
        Ok(value
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default())
    }

    /// Activate the stored policy (startup).
    pub async fn load(&self) {
        let value = crate::admin_settings::startup_setting(&self.pool, KEY).await;
        if let Some(policy) = value.and_then(|v| serde_json::from_value(v).ok()) {
            activate(policy);
        }
    }

    pub fn router(self: Arc<Self>, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Router {
        Router::new()
            .route("/api/v1/admin/remote-domains", get(show).put(update))
            .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
            .with_state((self, authorizer))
    }
}

type AdminState = (
    Arc<RemoteDomainsAdmin>,
    Arc<dyn AdminAuthorizer + Send + Sync>,
);

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn show(State((admin, authorizer)): State<AdminState>, headers: HeaderMap) -> Response {
    if !authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    match admin.stored().await {
        Ok(policy) => Json(policy).into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable"),
    }
}

async fn update(
    State((admin, authorizer)): State<AdminState>,
    client: Client,
    headers: HeaderMap,
    Json(mut policy): Json<RemoteDomains>,
) -> Response {
    if !authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if policy.domains.len() > MAX_DOMAINS {
        return reply(StatusCode::BAD_REQUEST, "at most 500 remote domains");
    }
    let mut seen: Vec<String> = Vec::new();
    for entry in &mut policy.domains {
        entry.domain = entry
            .domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let ok = entry.domain == "*"
            || (entry.domain.len() <= 253
                && entry.domain.contains('.')
                && entry
                    .domain
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'));
        if !ok || seen.contains(&entry.domain) {
            return reply(
                StatusCode::BAD_REQUEST,
                &format!("invalid or repeated domain: {}", entry.domain),
            );
        }
        seen.push(entry.domain.clone());
    }
    let Ok(value) = serde_json::to_value(&policy) else {
        return reply(StatusCode::BAD_REQUEST, "invalid remote domains");
    };
    let saved = sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(KEY)
    .bind(value)
    .execute(&admin.pool)
    .await;
    if saved.is_err() {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable");
    }
    activate(policy.clone());
    crate::admin_audit::record(
        &admin.pool,
        &headers,
        client_ip(client),
        "remote_domains.settings",
        KEY,
        // Bounded: the audit detail holds at most 8 KiB, the policy 500 domains.
        json!({
            "count": policy.domains.len(),
            "first": policy.domains.iter().take(20).map(|d| &d.domain).collect::<Vec<_>>(),
        }),
    )
    .await;
    Json(policy).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn most_specific_domain_wins_and_star_is_the_default() {
        let entry = |domain: &str, auto_reply, auto_forward| RemoteDomain {
            domain: domain.into(),
            auto_reply,
            auto_forward,
        };
        let policy = RemoteDomains {
            domains: vec![
                entry("*", true, false),
                entry("partner.example", true, true),
                entry("noreply.partner.example", false, true),
            ],
        };
        assert!(!policy.allows(Automatic::Forward, "x@gmail.example"));
        assert!(policy.allows(Automatic::Reply, "x@gmail.example"));
        assert!(policy.allows(Automatic::Forward, "x@mail.partner.example"));
        assert!(!policy.allows(Automatic::Reply, "<x@NoReply.Partner.Example>"));
        assert!(RemoteDomains::default().allows(Automatic::Forward, "x@any.example"));
    }
}
