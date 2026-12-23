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

use crate::admin_audit::reply;
use crate::admin_auth::AdminAuthorizer;

const KEY: &str = "url-policy";
const MAX_DOMAINS: usize = 1000;
/// Text is scanned in windows of this size (overlapping by
/// [`WINDOW_OVERLAP`]), so every byte of every text part is looked at while
/// memory stays bounded; no budget can be used up by filler first.
const WINDOW: usize = 1024 * 1024;
const WINDOW_OVERLAP: usize = 8 * 1024;
/// Longest authority (`user@host:port`) host slice kept after stripping userinfo.
const MAX_AUTHORITY: usize = 2048;
/// Hosts [`link_hosts`] collects (a listing helper; the verdict checks every
/// host as it is found).
#[cfg(test)]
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

/// Host names of the http(s) links in `text`, normalized (see
/// [`for_each_host`]), deduplicated, at most [`MAX_LINKS`].
#[cfg(test)]
fn link_hosts(text: &str, out: &mut Vec<String>) {
    for_each_host(text, |host| {
        if out.len() < MAX_LINKS && !out.iter().any(|h| h == host) {
            out.push(host.to_owned());
        }
        false
    });
}

/// Call `visit` with the host of every http(s) link in `text` as a browser
/// resolves it (WHATWG URL parsing for special schemes): any run of `/` and
/// `\` after `http:` / `https:`, `\` ending the authority like `/`,
/// userinfo up to the last `@` and the port dropped, UTS-46 mapping
/// (fullwidth letters, `。`) and lowercase. Stops when `visit` returns true,
/// and returns whether it did. Linear: the scan resumes after each authority.
fn for_each_host(text: &str, mut visit: impl FnMut(&str) -> bool) -> bool {
    // ASCII lowercasing keeps byte offsets.
    let lower = text.to_ascii_lowercase();
    for scheme in ["https:", "http:"] {
        let mut from = 0;
        while let Some(found) = lower[from..].find(scheme) {
            let start = from + found + scheme.len();
            let after = &lower[start..];
            let slashes = after.len() - after.trim_start_matches(['/', '\\']).len();
            let rest = &after[slashes..];
            let length = rest
                .find(|c: char| {
                    matches!(
                        c,
                        '/' | '\\' | '?' | '#' | '"' | '\'' | '<' | '>' | ')' | ',' | ';'
                    ) || c.is_whitespace()
                })
                .unwrap_or(rest.len());
            let authority = &rest[..length];
            from = start + slashes + length;
            let host = authority.rsplit('@').next().unwrap_or("");
            let mut host_len = host.len().min(MAX_AUTHORITY);
            while !host.is_char_boundary(host_len) {
                host_len -= 1;
            }
            let host = &host[..host_len];
            let host = host.split(':').next().unwrap_or("");
            // A browser percent-decodes the host once it is split off;
            // decoding before the split would move the `/` or `@`.
            let decoded = percent_decoded(host);
            let host = decoded.as_deref().unwrap_or(host);
            // Plain ASCII hosts (no punycode labels) are already lowercase and
            // IDNA returns them unchanged (or fails and falls back to them);
            // skipping it keeps link floods cheap.
            let host = if host.is_ascii() && !host.contains("xn--") {
                std::borrow::Cow::Borrowed(host)
            } else {
                std::borrow::Cow::Owned(
                    idna::domain_to_ascii(host).unwrap_or_else(|_| host.to_owned()),
                )
            };
            let host = host.trim_end_matches('.');
            let numeric = dotted_ipv4(host);
            let host = numeric.as_deref().unwrap_or(host);
            if !host.is_empty() && visit(host) {
                return true;
            }
        }
    }
    false
}

/// `host` with `%XX` escapes decoded (ASCII lowercased), or `None` when it
/// has none.
fn percent_decoded(host: &str) -> Option<String> {
    if !host.contains('%') {
        return None;
    }
    let bytes = host.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match host
            .get(at + 1..at + 3)
            .filter(|_| bytes[at] == b'%')
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    Some(String::from_utf8_lossy(&out).to_ascii_lowercase())
}

/// A host a browser reads as an IPv4 address (WHATWG: one to four numbers,
/// decimal, `0x` hex or `0` octal, the last one filling the remaining bytes),
/// dotted: `16909060`, `0x1020304` and `1.2.772` are all `1.2.3.4`.
fn dotted_ipv4(host: &str) -> Option<String> {
    if !host
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b'x'))
    {
        return None;
    }
    let mut numbers = Vec::new();
    for part in host.split('.') {
        let (digits, radix) = match part.strip_prefix("0x") {
            Some(hex) => (hex, 16),
            None if part.len() > 1 && part.starts_with('0') => (&part[1..], 8),
            None => (part, 10),
        };
        numbers.push(u64::from_str_radix(digits, radix).ok()?);
    }
    let last = numbers.pop()?;
    if numbers.len() > 3
        || numbers.iter().any(|n| *n > 255)
        || last >> (8 * (4 - numbers.len())) > 0
    {
        return None;
    }
    let mut address = last;
    for (index, number) in numbers.iter().enumerate() {
        address |= number << (8 * (3 - index));
    }
    Some(std::net::Ipv4Addr::from(u32::try_from(address).ok()?).to_string())
}

/// `text` with what HTML and URL parsers undo before following a link:
/// numeric and a few named character references, with `percent` also `%XX`
/// escapes (a run decodes together, so multi-byte UTF-8 survives), and the
/// ASCII tab/newline
/// a URL parser drops: inside quoted attribute values, and anywhere when
/// written as a character reference (a literal one outside an attribute
/// still ends a link).
fn deobfuscate(text: &str, percent: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quote: Option<char> = None;
    let mut push = |ch: char, reference: bool| {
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
        if !(matches!(ch, '\t' | '\n' | '\r') && (reference || quote.is_some())) {
            out.push(ch);
        }
    };
    let mut bytes = Vec::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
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
                    "tab" => Some(u32::from('\t')),
                    "newline" => Some(u32::from('\n')),
                    "colon" => Some(u32::from(':')),
                    "sol" => Some(u32::from('/')),
                    "bsol" => Some(u32::from('\\')),
                    "period" => Some(u32::from('.')),
                    "commat" => Some(u32::from('@')),
                    "quest" => Some(u32::from('?')),
                    "num" => Some(u32::from('#')),
                    "percnt" => Some(u32::from('%')),
                    "amp" => Some(u32::from('&')),
                    _ => None,
                },
            };
            if let Some(ch) = code.and_then(char::from_u32) {
                push(ch, true);
                rest = &body[end + usize::from(body[end..].starts_with(';'))..];
                continue;
            }
        } else if c == '%' && percent {
            bytes.clear();
            let mut used = 0;
            while rest[used..].starts_with('%')
                && let Some(byte) = rest
                    .get(used + 1..used + 3)
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            {
                bytes.push(byte);
                used += 3;
            }
            if used > 0 {
                String::from_utf8_lossy(&bytes)
                    .chars()
                    .for_each(|ch| push(ch, false));
                rest = &rest[used..];
                continue;
            }
        }
        push(c, false);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// The first listed domain a link in `text` points to: as written, with
/// character references decoded (twice: `&amp;#46;`), and fully
/// percent-decoded for links escaped into another URL's query. Hosts are
/// percent-decoded after the split ([`for_each_host`]). Scans the whole text
/// in overlapping windows.
fn listed_link(text: &str, listed: &impl Fn(&str) -> Option<String>) -> Option<String> {
    let mut start = 0;
    loop {
        let mut end = (start + WINDOW).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let window = &text[start..end];
        let mut hit = None;
        // Each pass only when it can change something.
        let once = window
            .contains(['&', '\t', '\n', '\r'])
            .then(|| deobfuscate(window, false));
        let twice = once
            .as_deref()
            .filter(|once| once.contains('&') && once != &window)
            .map(|once| deobfuscate(once, false));
        let percent = window.contains('%').then(|| deobfuscate(window, true));
        let candidates = [
            Some(window),
            once.as_deref().filter(|text| *text != window),
            twice
                .as_deref()
                .filter(|text| Some(*text) != once.as_deref()),
            percent.as_deref(),
        ];
        for candidate in candidates.into_iter().flatten() {
            if for_each_host(candidate, |host| {
                hit = listed(host);
                hit.is_some()
            }) {
                return hit;
            }
        }
        if end >= text.len() {
            return None;
        }
        let mut next = end.saturating_sub(WINDOW_OVERLAP).max(start + 1);
        while !text.is_char_boundary(next) {
            next += 1;
        }
        start = next;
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
        let value = crate::admin_settings::startup_setting(&self.pool, KEY).await;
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
        // One set per verdict, then the host's own suffixes: a link flood
        // costs a few lookups per link, not one comparison per listed domain.
        let domains: std::collections::HashSet<&str> =
            rules.domains.iter().map(String::as_str).collect();
        let listed = |host: &str| {
            let mut suffix = host;
            loop {
                if domains.contains(suffix) {
                    return Some(suffix.to_owned());
                }
                suffix = suffix.split_once('.')?.1;
            }
        };
        // Both views, the webmail/ActiveSync one and the deeper IMAP one, so
        // content any client shows is scanned; every text part in full.
        // Named text parts count too: clients show a lone one as the body.
        let (parts, truncated) = crate::mime::parts_checked_text(message);
        for part in &parts {
            if part.media_type.starts_with("text/")
                && let Some(domain) = listed_link(&part.text(), &listed)
            {
                return Some((rules.action, domain));
            }
        }
        let mut hit = None;
        let mut leaves = 0;
        let mut nested = 0;
        crate::mime::deep_leaves(message, &mut |headers, media_type, body| {
            leaves += 1;
            nested += usize::from(media_type == "message/rfc822");
            // Decide before decoding, so skipped parts cost nothing.
            if hit.is_none() && media_type.starts_with("text/") {
                let text = crate::mime::leaf(headers, media_type, body).text();
                hit = listed_link(&text, &listed);
            }
        });
        // A part or depth limit was reached: content past it was not read,
        // yet clients that fetch the raw message show it, so scan the body as
        // text (not the headers: List-Unsubscribe links are not shown as
        // mail). Many nested messages may reach the IMAP view's depth limit.
        // shortcut: finds unencoded links only, fail closed if base64 parts
        // past the limits are abused.
        if hit.is_none() && (truncated || leaves >= crate::mime::MAX_PARTS || nested >= 8) {
            let body = crate::mime::split(message).1;
            hit = listed_link(&String::from_utf8_lossy(body), &listed);
        }
        hit.map(|domain| (rules.action, domain))
    }

    pub fn router(self: Arc<Self>, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Router {
        Router::new()
            .route("/api/v1/admin/url-policy", get(show).put(update))
            .layer(axum::extract::DefaultBodyLimit::max(128 * 1024))
            .with_state((self, authorizer))
    }
}

type AdminState = (Arc<UrlPolicy>, Arc<dyn AdminAuthorizer + Send + Sync>);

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
    client: Option<axum::Extension<crate::http_guard::ClientAddr>>,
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
    crate::admin_audit::record_global(
        &headers,
        client.map(|axum::Extension(crate::http_guard::ClientAddr(ip))| ip),
        "url_policy.settings",
        KEY,
        json!({ "domains": rules.domains.len(), "action": rules.action }),
    )
    .await;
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
        // RFC 2046 §5.1.1: trailing space/tab transport padding splits; trailing text does not.
        let padded = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b   \r\n\
Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n\
aHR0cHM6Ly9iYWQuZXhhbXBsZS8=\r\n--b--  \r\n";
        assert_eq!(policy.verdict(padded), hit);
        let loose = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b x\r\n\
Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n\
aHR0cHM6Ly9iYWQuZXhhbXBsZS8=\r\n--b-- x\r\n";
        let loose_parts = crate::mime::parts(loose);
        assert_eq!(loose_parts.len(), 1);
        assert_eq!(loose_parts[0].media_type, "text/plain");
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

    #[tokio::test]
    async fn browser_url_forms_filler_and_link_floods_do_not_hide_a_listed_host() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let policy = UrlPolicy::new(pool);
        *policy.rules.write().unwrap() = UrlRules {
            domains: vec!["bad.example".into()],
            action: UrlAction::Reject,
        };
        let hit = Some((UrlAction::Reject, "bad.example".to_owned()));
        // Forms a browser still opens as bad.example.
        for body in [
            "<a href=\"https:\\\\bad.example/\">x</a>",
            "<a href=\"https:/bad.example\">x</a>",
            "<a href=\"https:///bad.example\">x</a>",
            "<a href=\"https://bad.example\\@ok.example/\">x</a>",
            "<a href=\"https://\u{ff42}\u{ff41}\u{ff44}\u{3002}example/\">x</a>",
            "<a href=\"https://ba&Tab;d.example/\">x</a>",
            "<a href=\"https://ba&NewLine;d.example/\">x</a>",
        ] {
            let message = format!("Content-Type: text/html\r\n\r\n{body}");
            assert_eq!(policy.verdict(message.as_bytes()), hit, "{body}");
        }
        // Encodings a browser undoes before it resolves the host.
        for body in [
            "<a href=\"http://bad&#37;2Eexample/x\">x</a>",
            "<a href=\"http://bad&percnt;2Eexample/x\">x</a>",
            "<a href=\"http://bad.example&quest;x\">x</a>",
            "<a href=\"http://bad.example&num;x\">x</a>",
            "<a href=\"http://bad.example&bsol;x\">x</a>",
            "<a href=\"http://%EF%BD%82ad.example/x\">x</a>",
            "<a href=\"http://ba%C2%ADd.example/\">x</a>",
            "<a href=http://bad.exa&#9;mple/x>x</a>",
            "<a href=\"https://ok.example%2f@bad&#x2e;example/\">x</a>",
            "<a href=\"https://ok.example%2e@bad.example/\">x</a>",
            "<a href=\"https://ok.example%23@bad.example/\">x</a>",
            "<a href=\"https://ok.example%3f@bad.example/\">x</a>",
            "<a href=\"https://ok.example%5c@bad.example/\">x</a>",
            "<a href=\"https://ok.example%252f@bad.example/\">x</a>",
            "<a href=\"https://ok.example&#37;2f@bad.example/\">x</a>",
            "<a href=\"https://r.example/?u=https%3A%2F%2Fbad.example%2Fx\">x</a>",
        ] {
            let message = format!("Content-Type: text/html\r\n\r\n{body}");
            assert_eq!(policy.verdict(message.as_bytes()), hit, "{body}");
        }
        // A UTF-16 text part, with and without a byte order mark.
        let link: Vec<u16> = "<a href=\"https://bad.example/\">x</a>"
            .encode_utf16()
            .collect();
        for (charset, bom, big) in [
            ("utf-16", &b"\xff\xfe"[..], false),
            ("utf-16", b"\xfe\xff", true),
            ("utf-16le", b"", false),
            ("utf-16be", b"", true),
        ] {
            let mut message =
                format!("Content-Type: text/html; charset={charset}\r\n\r\n").into_bytes();
            message.extend_from_slice(bom);
            message.extend(link.iter().flat_map(|unit| {
                if big {
                    unit.to_be_bytes()
                } else {
                    unit.to_le_bytes()
                }
            }));
            assert_eq!(policy.verdict(&message), hit, "{charset} {big}");
        }
        // A link in a part past the part budget.
        let mut many = String::from("Content-Type: multipart/mixed; boundary=b\r\n\r\n");
        for _ in 0..600 {
            many.push_str("--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n");
        }
        many.push_str("--b\r\nContent-Type: text/plain\r\n\r\nhttps://bad.example/\r\n--b--\r\n");
        assert_eq!(policy.verdict(many.as_bytes()), hit);
        // A link nested deeper than either MIME reader goes.
        let mut deep = String::from("Subject: x\r\n");
        for level in 0..20 {
            deep.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=b{level}\r\n\r\n--b{level}\r\n"
            ));
        }
        deep.push_str("Content-Type: text/plain\r\n\r\nhttps://bad.example/\r\n");
        assert_eq!(policy.verdict(deep.as_bytes()), hit);
        // Not a link a reader sees: a header outside the body.
        let header = format!(
            "List-Unsubscribe: <https://bad.example/u>\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n{}",
            "--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n".repeat(600)
        );
        assert_eq!(policy.verdict(header.as_bytes()), None);
        // 2 MiB of filler in one part, then the link in the next part.
        let filler = "x".repeat(2 * 1024 * 1024 + 10);
        let message = format!(
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n\
{filler}\r\n--b\r\nContent-Type: text/html\r\n\r\n<a href=\"https://bad.example/\">x</a>\r\n--b--\r\n"
        );
        assert_eq!(policy.verdict(message.as_bytes()), hit);
        // The link at the far end of one long part, across a window border.
        let message = format!("Subject: x\r\n\r\n{filler} https://bad.example/\r\n");
        assert_eq!(policy.verdict(message.as_bytes()), hit);
        // A thousand harmless links first.
        let mut links = String::new();
        for n in 0..1200 {
            links.push_str(&format!("https://ok{n}.example/ "));
        }
        let message = format!("Subject: x\r\n\r\n{links}https://bad.example/\r\n");
        assert_eq!(policy.verdict(message.as_bytes()), hit);
        // A listed address in the number forms a browser accepts.
        *policy.rules.write().unwrap() = UrlRules {
            domains: vec!["1.2.3.4".into()],
            action: UrlAction::Reject,
        };
        for url in [
            "http://1.2.3.4/",
            "http://16909060/",
            "http://0x1020304/",
            "http://0x1.2.0x304/",
            "http://0001.02.03.04/",
        ] {
            let message = format!("Subject: x\r\n\r\n{url}\r\n");
            assert_eq!(
                policy.verdict(message.as_bytes()),
                Some((UrlAction::Reject, "1.2.3.4".to_owned())),
                "{url}"
            );
        }
        assert_eq!(dotted_ipv4("deadbeef.cafe"), None);
        assert_eq!(dotted_ipv4("1.2.3.4.5"), None);
        assert_eq!(dotted_ipv4("4294967296"), None);
        // A long run without delimiters stays fast.
        let run = "https://".repeat(200_000);
        let started = std::time::Instant::now();
        assert_eq!(
            policy.verdict(format!("Subject: x\r\n\r\n{run}").as_bytes()),
            None
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        // Long userinfo before `@` must not hide the real host.
        let padded = format!(
            "Subject: x\r\n\r\nhttps://{}@1.2.3.4/phish\r\n",
            "a".repeat(3000)
        );
        assert_eq!(
            policy.verdict(padded.as_bytes()),
            Some((UrlAction::Reject, "1.2.3.4".to_owned()))
        );
    }
}
