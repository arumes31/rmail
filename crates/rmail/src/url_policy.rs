//! Admin URL block list: inbound mail whose text links to a listed domain
//! (or a subdomain of it) goes to Junk or is refused with 554.
//!
//! ```text
//! GET/PUT /api/v1/admin/url-policy   {"domains":["bad.example"],"action":"junk"|"reject"}
//! ```
//!
//! Stored in `rmail.server_settings` (key `url-policy`); the MX reads the
//! in-memory copy the admin API updates.

use std::sync::{Arc, RwLock};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;

use crate::admin_auth::AdminAuthorizer;

const KEY: &str = "url-policy";
const MAX_DOMAINS: usize = 1000;
/// Decoded text scanned per message and links looked at.
const MAX_TEXT: usize = 2 * 1024 * 1024;
const MAX_LINKS: usize = 1000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UrlAction {
    #[default]
    Junk,
    Reject,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct UrlRules {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub action: UrlAction,
}

pub struct UrlPolicy {
    pool: PgPool,
    rules: RwLock<UrlRules>,
}

/// Host names of the http(s) links in `text`, lowercase.
fn link_hosts(text: &str, out: &mut Vec<String>) {
    let lower = text.to_ascii_lowercase();
    for scheme in ["https://", "http://"] {
        let mut rest = lower.as_str();
        while let Some(at) = rest.find(scheme) {
            rest = &rest[at + scheme.len()..];
            let authority: &str = rest
                .split(|c: char| {
                    matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>' | ')') || c.is_whitespace()
                })
                .next()
                .unwrap_or("");
            let host = authority.rsplit('@').next().unwrap_or("");
            let host = host.split(':').next().unwrap_or("").trim_end_matches('.');
            if !host.is_empty() && out.len() < MAX_LINKS && !out.iter().any(|h| h == host) {
                out.push(host.to_owned());
            }
        }
    }
}

impl UrlPolicy {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self {
            pool,
            rules: RwLock::default(),
        })
    }

    pub async fn load(&self) {
        let value: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM rmail.server_settings WHERE key = $1")
                .bind(KEY)
                .fetch_optional(&self.pool)
                .await
                .ok()
                .flatten();
        if let Some(rules) = value.and_then(|v| serde_json::from_value(v).ok())
            && let Ok(mut current) = self.rules.write()
        {
            *current = rules;
        }
    }

    /// The action and the listed domain a link in `message` matched.
    pub fn verdict(&self, message: &[u8]) -> Option<(UrlAction, String)> {
        let rules = self.rules.read().ok()?.clone();
        if rules.domains.is_empty() {
            return None;
        }
        let mut hosts = Vec::new();
        let mut scanned = 0;
        for part in crate::mime::parts(message) {
            if part.attachment || !part.media_type.starts_with("text/") || scanned >= MAX_TEXT {
                continue;
            }
            let text = part.text();
            let take = text.len().min(MAX_TEXT - scanned);
            let mut end = take;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            scanned += end;
            link_hosts(&text[..end], &mut hosts);
        }
        hosts.iter().find_map(|host| {
            rules
                .domains
                .iter()
                .find(|d| host == *d || host.ends_with(&format!(".{d}")))
                .map(|d| (rules.action, d.clone()))
        })
    }

    pub fn router(self: Arc<Self>, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Router {
        Router::new()
            .route("/api/v1/admin/url-policy", get(show).put(update))
            .layer(axum::extract::DefaultBodyLimit::max(128 * 1024))
            .with_state((self, authorizer))
    }
}

type AdminState = (Arc<UrlPolicy>, Arc<dyn AdminAuthorizer + Send + Sync>);

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn show(State((policy, authorizer)): State<AdminState>, headers: HeaderMap) -> Response {
    if !authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let rules = policy.rules.read().map(|r| r.clone()).unwrap_or_default();
    Json(rules).into_response()
}

async fn update(
    State((policy, authorizer)): State<AdminState>,
    headers: HeaderMap,
    Json(mut rules): Json<UrlRules>,
) -> Response {
    if !authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let mut domains: Vec<String> = Vec::new();
    for domain in &rules.domains {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }
        let ok = domain.len() <= 253
            && domain.contains('.')
            && domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !ok {
            return reply(StatusCode::BAD_REQUEST, &format!("not a domain: {domain}"));
        }
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    if domains.len() > MAX_DOMAINS {
        return reply(StatusCode::BAD_REQUEST, "at most 1000 domains");
    }
    rules.domains = domains;
    let Ok(value) = serde_json::to_value(&rules) else {
        return reply(StatusCode::BAD_REQUEST, "invalid URL policy");
    };
    let saved = sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(KEY)
    .bind(value)
    .execute(&policy.pool)
    .await;
    if saved.is_err() {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable");
    }
    if let Ok(mut current) = policy.rules.write() {
        *current = rules.clone();
    }
    Json(rules).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn links_to_listed_domains_and_subdomains_match() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let policy = UrlPolicy::new(pool);
        let html = b"Content-Type: text/html\r\n\r\n<a href=\"HTTPS://user@Login.Bad.example:8443/x?y\">x</a> http://ok.example/";
        assert_eq!(policy.verdict(html), None, "empty list");
        *policy.rules.write().unwrap() = UrlRules {
            domains: vec!["bad.example".into()],
            action: UrlAction::Reject,
        };
        assert_eq!(
            policy.verdict(html),
            Some((UrlAction::Reject, "bad.example".into()))
        );
        assert_eq!(
            policy.verdict(
                b"Subject: x\r\n\r\nsee https://notbad.example/ and https://bad.example.org/"
            ),
            None
        );
        let mut hosts = Vec::new();
        link_hosts(
            "http://a.example http://a.example/b https://b.example:1",
            &mut hosts,
        );
        assert_eq!(hosts, vec!["b.example", "a.example"]);
    }
}
