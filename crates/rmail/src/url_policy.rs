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

/// `text` with what HTML and URL parsers undo before following a link:
/// numeric and a few named character references, `%XX` escapes, and ASCII
/// tab/newline inside quoted attribute values (WHATWG URL parsers drop them;
/// outside attributes they still end a link).
fn deobfuscate(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quote: Option<char> = None;
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let mut decoded = None;
        if c == '&' {
            let body = &rest[1..];
            let end = body
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '#')
                .unwrap_or(body.len());
            let name = &body[..end];
            let code = match name.strip_prefix('#') {
                Some(n) => match n.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok(),
                    None => n.parse().ok(),
                },
                None => match name.to_ascii_lowercase().as_str() {
                    "colon" => Some(u32::from(':')),
                    "sol" => Some(u32::from('/')),
                    "period" => Some(u32::from('.')),
                    "commat" => Some(u32::from('@')),
                    "amp" => Some(u32::from('&')),
                    _ => None,
                },
            };
            if let Some(ch) = code.and_then(char::from_u32) {
                let used = 1 + end + usize::from(body[end..].starts_with(';'));
                decoded = Some((ch, used));
            }
        } else if c == '%'
            && let Some(byte) = rest
                .get(1..3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .filter(u8::is_ascii)
        {
            decoded = Some((char::from(byte), 3));
        }
        let (ch, used) = decoded.unwrap_or((c, c.len_utf8()));
        if matches!(ch, '"' | '\'') {
            if quote == Some(ch) {
                quote = None;
            } else if quote.is_none()
                && out
                    .trim_end_matches([' ', '\t', '\n', '\r', '\u{c}'])
                    .ends_with('=')
            {
                quote = Some(ch);
            }
        }
        if quote.is_none() || !matches!(ch, '\t' | '\n' | '\r') {
            out.push(ch);
        }
        rest = &rest[used..];
    }
    out
}

/// Link hosts of `text` (plain and deobfuscated) within the `MAX_TEXT` budget.
fn scan(text: &str, scanned: &mut usize, hosts: &mut Vec<String>) {
    let mut end = text.len().min(MAX_TEXT.saturating_sub(*scanned));
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    *scanned += end;
    link_hosts(&text[..end], hosts);
    link_hosts(&deobfuscate(&text[..end]), hosts);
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
        // Both views, each with its own budget: the webmail/ActiveSync one
        // and the deeper IMAP one, so content any client shows is scanned.
        // Named text parts count too: clients show a lone one as the body.
        let mut scanned = 0;
        for part in crate::mime::parts(message) {
            if scanned < MAX_TEXT && part.media_type.starts_with("text/") {
                scan(&part.text(), &mut scanned, &mut hosts);
            }
        }
        let mut scanned = 0;
        crate::mime::deep_leaves(message, &mut |headers, media_type, body| {
            // Decide before decoding, so skipped parts cost nothing.
            if scanned < MAX_TEXT && media_type.starts_with("text/") {
                let text = crate::mime::leaf(headers, media_type, body).text();
                scan(&text, &mut scanned, &mut hosts);
            }
        });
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

    #[tokio::test]
    async fn hidden_and_obfuscated_links_match() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let policy = UrlPolicy::new(pool);
        *policy.rules.write().unwrap() = UrlRules {
            domains: vec!["bad.example".into()],
            action: UrlAction::Junk,
        };
        let hit = Some((UrlAction::Junk, "bad.example".to_owned()));
        for body in [
            "<a href=\"https&#x3a;&#x2f;&#x2f;bad.example&#x2f;\">x</a>",
            "<a href=\"https&colon;&sol;&sol;bad&period;example/\">x</a>",
            "<a href=\"https://%62ad.example/\">x</a>",
            "<a href=\"ht\ttps://bad\t.example/\">x</a>",
            "<a href=\"https://bad\r\n.example/\">x</a>",
            "<a href = \"https://ba\td.example/\">x</a>",
            "<a href=\n\"https://ba\nd.example/\">x</a>",
            "<a href = 'https://ba&#9;d.example/'>x</a>",
        ] {
            let message = format!("Content-Type: text/html\r\n\r\n{body}");
            assert_eq!(policy.verdict(message.as_bytes()), hit, "{body}");
        }
        // Inside a forwarded message/rfc822 part, which the shallow view skips.
        let forwarded = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\
Content-Type: text/plain\r\n\r\nhello\r\n--b\r\nContent-Type: message/rfc822\r\n\r\n\
Subject: in\r\n\r\nhttps://bad.example/\r\n--b--\r\n";
        assert!(
            crate::mime::parts(forwarded)
                .iter()
                .all(|p| p.attachment || !p.text().contains("bad"))
        );
        assert_eq!(policy.verdict(forwarded), hit);
        // Delimiters with trailing text: only the webmail view splits them.
        let loose = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b x\r\n\
Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n\
aHR0cHM6Ly9iYWQuZXhhbXBsZS8=\r\n--b-- x\r\n";
        assert_eq!(policy.verdict(loose), hit);
        // A multipart IMAP shows as text/plain (no boundary).
        assert_eq!(
            policy.verdict(b"Content-Type: multipart/mixed\r\n\r\nhttps://bad.example/\r\n"),
            hit
        );
        // A lone named text part is shown as the body.
        assert_eq!(
            policy.verdict(
                b"Content-Type: text/html; name=\"page.html\"\r\n\r\n<a href=\"https://bad.example/\">x</a>"
            ),
            hit
        );
        // A line break outside an attribute still ends a link.
        *policy.rules.write().unwrap() = UrlRules {
            domains: vec!["partner.example".into()],
            action: UrlAction::Junk,
        };
        assert_eq!(
            policy
                .verdict(b"Subject: x\r\n\r\nhttps://www.acme.example\r\ninfo@partner.example\r\n"),
            None
        );
        assert_eq!(
            policy.verdict(b"Subject: x\r\n\r\n100% fine &amp; https://ok.example/"),
            None
        );
    }
}
