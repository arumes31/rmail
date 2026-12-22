//! Allow/block lists (connection filter + safe/blocked senders).
//!
//! Admin-wide entries (owner `""`) act at the MX: a block refuses the
//! sender/IP at `MAIL`, an allow only takes `mx::ALLOW_SCORE_BONUS` off the
//! spam score (senders can be spoofed, so nothing is skipped). Per-mailbox entries act at local delivery: a blocked sender goes to
//! Junk, a safe sender never does. Block wins when both match.
//!
//! ```text
//! GET    /api/v1/admin/lists[?owner=]   {"entries":[{"id","owner","kind","pattern"}]}
//! POST   /api/v1/admin/lists            {"owner":"","kind":"block","pattern":"192.0.2.0/24"}
//! DELETE /api/v1/admin/lists/{id}
//! ```

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row};

use crate::admin_audit::{Client, client_ip, reply};
use crate::admin_auth::AdminAuthorizer;

const CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_ENTRIES: i64 = 50_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListKind {
    Allow,
    Block,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ListEntry {
    pub id: i64,
    pub owner: String,
    pub kind: ListKind,
    pub pattern: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Pattern {
    Net(IpAddr, u8),
    Domain(String),
    Address(String),
}

/// Validate and normalize a pattern; `None` when it is not one of the forms.
fn parse_pattern(raw: &str) -> Option<(String, Pattern)> {
    let value = raw.trim().to_ascii_lowercase();
    if value.is_empty()
        || value.len() > 320
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let (addr, prefix) = match value.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (value.as_str(), None),
    };
    if let Ok(ip) = addr.parse::<IpAddr>() {
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let bits = match prefix {
            Some(prefix) => prefix.parse::<u8>().ok().filter(|b| *b <= max)?,
            None => max,
        };
        return Some((value.clone(), Pattern::Net(ip, bits)));
    }
    if prefix.is_some() {
        return None;
    }
    let domain_ok = |d: &str| {
        d.contains('.')
            && d.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    };
    if let Some(domain) = value.strip_prefix('@') {
        return domain_ok(domain).then(|| (domain.to_owned(), Pattern::Domain(domain.to_owned())));
    }
    match value.rsplit_once('@') {
        Some((local, domain)) if !local.is_empty() && domain_ok(domain) => {
            Some((value.clone(), Pattern::Address(value.clone())))
        }
        Some(_) => None,
        None => domain_ok(&value).then(|| (value.clone(), Pattern::Domain(value.clone()))),
    }
}

fn in_net(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(bits))
            };
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(bits))
            };
            u128::from(ip) & mask == u128::from(net) & mask
        }
        _ => false,
    }
}

fn matches(pattern: &Pattern, ip: Option<IpAddr>, senders: &[String]) -> bool {
    // `user@example.org.` (a trailing root dot is accepted at MAIL) is the
    // same sender as `user@example.org`; `user+tag@` is also `user@`.
    let senders = senders.iter().map(|s| s.trim_end_matches('.'));
    match pattern {
        Pattern::Net(net, bits) => ip.is_some_and(|ip| in_net(ip, *net, *bits)),
        Pattern::Address(address) => senders.into_iter().any(|s| {
            s == address || crate::mx::without_plus_tag(s).is_some_and(|base| base == *address)
        }),
        Pattern::Domain(domain) => senders.into_iter().any(|s| {
            s.rsplit_once('@').is_some_and(|(_, d)| {
                d == domain
                    || d.strip_suffix(domain.as_str())
                        .is_some_and(|rest| rest.ends_with('.'))
            })
        }),
    }
}

/// Parsed entries: owner, kind and pattern.
type Entries = Arc<Vec<(String, ListKind, Pattern)>>;

const ERROR_BACKOFF: Duration = Duration::from_secs(5);

/// Cached view of `rmail.sender_lists`. Blocking lookups (called from the
/// blocking pool) use the runtime handle captured at construction.
pub struct SenderLists {
    pool: PgPool,
    runtime: tokio::runtime::Handle,
    cache: Mutex<(Option<Instant>, Entries)>,
    loader: Mutex<()>,
}

impl SenderLists {
    /// Must be called inside the Tokio runtime that serves lookups.
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self {
            pool,
            runtime: tokio::runtime::Handle::current(),
            cache: Mutex::new((None, Arc::new(Vec::new()))),
            loader: Mutex::new(()),
        })
    }

    fn entries(&self) -> Entries {
        let fresh = || {
            self.cache.lock().ok().and_then(|cache| {
                cache
                    .0
                    .filter(|until| Instant::now() < *until)
                    .map(|_| cache.1.clone())
            })
        };
        if let Some(entries) = fresh() {
            return entries;
        }
        // Single flight with error backoff (matches mail_rules.rs).
        let _loading = match self.loader.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                return self
                    .cache
                    .lock()
                    .map(|cache| cache.1.clone())
                    .unwrap_or_default();
            }
        };
        if let Some(entries) = fresh() {
            return entries;
        }
        let loaded = self.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), load(&self.pool, None)).await
        });
        let mut cache = match self.cache.lock() {
            Ok(cache) => cache,
            Err(poisoned) => poisoned.into_inner(),
        };
        // On a database error keep the last good lists and back off briefly.
        match loaded {
            Ok(Ok(rows)) => {
                let parsed = rows
                    .into_iter()
                    .filter_map(|e| parse_pattern(&e.pattern).map(|(_, p)| (e.owner, e.kind, p)))
                    .collect();
                *cache = (Some(Instant::now() + CACHE_TTL), Arc::new(parsed));
            }
            _ => cache.0 = Some(Instant::now() + ERROR_BACKOFF),
        }
        cache.1.clone()
    }

    /// Add an admin-wide allow entry for one sender address (quarantine
    /// "release and allow"); `false` for a bad address or a database error.
    pub async fn allow_sender(&self, address: &str) -> bool {
        let Some((pattern, Pattern::Address(_))) = parse_pattern(address.trim_end_matches('.'))
        else {
            return false;
        };
        let added = sqlx::query(
            "INSERT INTO rmail.sender_lists (owner, kind, pattern) VALUES ('', 'allow', $1) \
             ON CONFLICT (owner, kind, pattern) DO NOTHING",
        )
        .bind(&pattern)
        .execute(&self.pool)
        .await
        .is_ok();
        self.invalidate();
        added
    }

    pub fn invalidate(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.0 = None;
        }
    }

    /// Admin-wide verdict for a client IP and sender addresses (blocking).
    pub fn global(&self, ip: Option<IpAddr>, senders: &[String]) -> Option<ListKind> {
        verdict(&self.entries(), "", ip, senders)
    }

    /// One mailbox's safe/blocked-sender verdict (blocking). `claimed` are
    /// addresses read leniently from `From:`: they can block, never make safe.
    pub fn for_mailbox(
        &self,
        mailbox: &str,
        senders: &[String],
        claimed: &[String],
    ) -> Option<ListKind> {
        mailbox_verdict(
            &self.entries(),
            &mailbox.to_ascii_lowercase(),
            senders,
            claimed,
        )
    }
}

fn verdict(
    entries: &[(String, ListKind, Pattern)],
    owner: &str,
    ip: Option<IpAddr>,
    senders: &[String],
) -> Option<ListKind> {
    let mut found = None;
    for (entry_owner, kind, pattern) in entries {
        if entry_owner == owner && matches(pattern, ip, senders) {
            if *kind == ListKind::Block {
                return Some(ListKind::Block);
            }
            found = Some(ListKind::Allow);
        }
    }
    found
}

fn mailbox_verdict(
    entries: &[(String, ListKind, Pattern)],
    owner: &str,
    senders: &[String],
    claimed: &[String],
) -> Option<ListKind> {
    match verdict(entries, owner, None, claimed) {
        Some(ListKind::Block) => Some(ListKind::Block),
        _ => verdict(entries, owner, None, senders),
    }
}

async fn load(pool: &PgPool, owner: Option<&str>) -> Result<Vec<ListEntry>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, owner, kind, pattern FROM rmail.sender_lists \
         WHERE $1::text IS NULL OR owner = $1 \
         ORDER BY (kind <> 'block'), owner, kind, pattern LIMIT $2",
    )
    .bind(owner)
    .bind(MAX_ENTRIES)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|row| ListEntry {
            id: row.get("id"),
            owner: row.get("owner"),
            kind: if row.get::<String, _>("kind") == "block" {
                ListKind::Block
            } else {
                ListKind::Allow
            },
            pattern: row.get("pattern"),
        })
        .collect())
}

pub struct ListsAdminState {
    lists: Arc<SenderLists>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl ListsAdminState {
    pub fn new(
        lists: Arc<SenderLists>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Self {
        Self { lists, authorizer }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/lists", get(list).post(add))
            .route("/api/v1/admin/lists/{id}", axum::routing::delete(remove))
            .layer(axum::extract::DefaultBodyLimit::max(4096))
            .with_state(self)
    }
}

#[derive(Deserialize)]
struct OwnerQuery {
    owner: Option<String>,
}

#[derive(Deserialize)]
struct NewEntry {
    #[serde(default)]
    owner: String,
    kind: ListKind,
    pattern: String,
}

macro_rules! authorize {
    ($state:expr, $headers:expr) => {
        if !$state.authorizer.authorize(&$headers) {
            return reply(StatusCode::UNAUTHORIZED, "unauthorized");
        }
    };
}

async fn list(
    State(state): State<Arc<ListsAdminState>>,
    headers: HeaderMap,
    Query(query): Query<OwnerQuery>,
) -> Response {
    authorize!(state, headers);
    let owner = query.owner.map(|o| o.trim().to_ascii_lowercase());
    match load(&state.lists.pool, owner.as_deref()).await {
        Ok(entries) => Json(json!({ "entries": entries })).into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "lists unavailable"),
    }
}

async fn add(
    State(state): State<Arc<ListsAdminState>>,
    client: Client,
    headers: HeaderMap,
    Json(entry): Json<NewEntry>,
) -> Response {
    authorize!(state, headers);
    let owner = entry.owner.trim().to_ascii_lowercase();
    if !owner.is_empty() && (owner.len() > 320 || !owner.contains('@')) {
        return reply(
            StatusCode::BAD_REQUEST,
            "owner must be empty (admin-wide) or a mailbox address",
        );
    }
    let Some((pattern, parsed)) = parse_pattern(&entry.pattern) else {
        return reply(
            StatusCode::BAD_REQUEST,
            "pattern must be an IP, CIDR, domain or address",
        );
    };
    if !owner.is_empty() && matches!(parsed, Pattern::Net(..)) {
        return reply(StatusCode::BAD_REQUEST, "IP entries are admin-wide only");
    }
    let kind = match entry.kind {
        ListKind::Allow => "allow",
        ListKind::Block => "block",
    };
    let result = sqlx::query(
        "INSERT INTO rmail.sender_lists (owner, kind, pattern) VALUES ($1, $2, $3) \
         ON CONFLICT (owner, kind, pattern) DO NOTHING",
    )
    .bind(&owner)
    .bind(kind)
    .bind(&pattern)
    .execute(&state.lists.pool)
    .await;
    match result {
        Ok(_) => {
            state.lists.invalidate();
            crate::admin_audit::record(
                &state.lists.pool,
                &headers,
                client_ip(client),
                "lists.add",
                &pattern,
                json!({ "owner": owner, "kind": kind }),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(json!({ "owner": owner, "kind": kind, "pattern": pattern })),
            )
                .into_response()
        }
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "lists unavailable"),
    }
}

async fn remove(
    State(state): State<Arc<ListsAdminState>>,
    client: Client,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    authorize!(state, headers);
    match sqlx::query_as::<_, (String, String, String)>(
        "DELETE FROM rmail.sender_lists WHERE id = $1 RETURNING owner, kind, pattern",
    )
    .bind(id)
    .fetch_optional(&state.lists.pool)
    .await
    {
        Ok(Some((owner, kind, pattern))) => {
            state.lists.invalidate();
            crate::admin_audit::record(
                &state.lists.pool,
                &headers,
                client_ip(client),
                "lists.remove",
                &pattern,
                json!({ "owner": owner, "kind": kind }),
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(None) => reply(StatusCode::NOT_FOUND, "no such entry"),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "lists unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn senders(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_leniently_read_from_blocks_but_never_makes_safe() {
        let entry = |kind, pattern| {
            (
                "u@here.example".to_owned(),
                kind,
                parse_pattern(pattern).unwrap().1,
            )
        };
        let entries = [
            entry(ListKind::Block, "spam@bad.example"),
            entry(ListKind::Allow, "friend@ok.example"),
        ];
        // `From: friend@ok.example, spam@bad.example` with any envelope sender.
        let envelope = senders(&["bounce@else.example"]);
        let claimed = senders(&["friend@ok.example", "spam@bad.example"]);
        let verdict = |claimed| mailbox_verdict(&entries, "u@here.example", &envelope, claimed);
        assert_eq!(verdict(&claimed), Some(ListKind::Block));
        assert_eq!(verdict(&claimed[..1]), None);
    }

    #[test]
    fn patterns_parse_and_match() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let (_, net) = parse_pattern("192.0.2.0/24").unwrap();
        assert!(matches(&net, ip("192.0.2.77"), &[]));
        assert!(!matches(&net, ip("192.0.3.1"), &[]));
        let (_, v6) = parse_pattern("2001:db8::/32").unwrap();
        assert!(matches(&v6, ip("2001:db8:1::5"), &[]));
        let (stored, domain) = parse_pattern("@Example.COM").unwrap();
        assert_eq!(stored, "example.com");
        assert!(matches(&domain, None, &senders(&["a@example.com"])));
        assert!(matches(&domain, None, &senders(&["a@mail.example.com"])));
        assert!(!matches(&domain, None, &senders(&["a@badexample.com"])));
        let (_, address) = parse_pattern("Boss@Example.com").unwrap();
        assert!(matches(&address, None, &senders(&["boss@example.com"])));
        // A trailing root dot or a subaddress does not slip past the list.
        assert!(matches(&address, None, &senders(&["boss@example.com."])));
        assert!(matches(&address, None, &senders(&["boss+x@example.com"])));
        assert!(matches(&domain, None, &senders(&["a@example.com."])));
        assert!(matches(&domain, None, &senders(&["a@mail.example.com."])));
        assert!(!matches(&address, None, &senders(&["other@example.com"])));
        for bad in ["", "not a pattern", "1.2.3.4/33", "@", "a@b", "x/24"] {
            assert!(parse_pattern(bad).is_none(), "{bad}");
        }
    }
}
