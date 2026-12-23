//! Mail flow (transport) rules.
//!
//! Rules run in priority order (lowest first) on inbound mail at the MX
//! (after the content filter) and/or on submitted mail before it is queued.
//! A rule matches when every condition matches; its actions then apply in
//! order. `stop` ends rule processing after a matching rule. A `reject`
//! action ends processing at once.
//!
//! ```text
//! GET    /api/v1/admin/rules
//! POST   /api/v1/admin/rules        {"name","priority","enabled","applies_to","conditions","actions","stop"}
//! PUT    /api/v1/admin/rules/{id}   same body
//! DELETE /api/v1/admin/rules/{id}
//! POST   /api/v1/admin/rules/test   {"direction","sender","recipients","subject","message"}
//! POST   /api/v1/admin/rules/order  [{"id","priority"}]  priorities only, all or none
//! ```
//!
//! `GET` also returns `hits` (matches per rule id since start or the rule's
//! last change, in memory) and `templates` for the rule editor.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row};

use crate::admin_audit::{client_ip, reply};
use crate::admin_auth::AdminAuthorizer;
use crate::lmtp::Failure;

const CACHE_TTL: Duration = Duration::from_secs(30);
/// Wait before retrying a failed load.
const ERROR_BACKOFF: Duration = Duration::from_secs(5);
const MAX_RULES: i64 = 500;
const MAX_ITEMS: usize = 20;
const MAX_TEXT: usize = 500;

/// One condition; every condition of a rule must match.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Condition {
    /// Envelope sender or From address equals/ends with the value
    /// (`@domain`, `domain` or full address).
    Sender { value: String },
    /// Any recipient matches the value (same forms as `sender`).
    Recipient { value: String },
    /// Subject contains the text (case-insensitive).
    SubjectContains { value: String },
    /// A header field exists whose value contains the text (case-insensitive).
    HeaderContains { name: String, value: String },
    /// An attachment file name ends with one of the extensions.
    AttachmentExtension { extensions: Vec<String> },
    /// The message is larger than this many bytes.
    SizeOver { bytes: u64 },
}

/// One action, applied in order when the rule matches.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    /// Refuse with 550 and this text.
    Reject { message: String },
    /// Prepend `name: value`.
    AddHeader { name: String, value: String },
    /// Deliver to these addresses instead of the original recipients.
    Redirect { to: Vec<String> },
    /// Also deliver a copy to these addresses.
    AddRecipient { to: Vec<String> },
    /// Hold for review.
    Quarantine,
    /// Deliver to the Junk folder.
    Junk,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Inbound,
    Outbound,
    All,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub id: i64,
    pub name: String,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_direction")]
    pub applies_to: Direction,
    pub conditions: Vec<Condition>,
    pub actions: Vec<Action>,
    #[serde(default)]
    pub stop: bool,
}

fn default_priority() -> i32 {
    100
}
fn default_true() -> bool {
    true
}
fn default_direction() -> Direction {
    Direction::Inbound
}

fn text_ok(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_TEXT && !value.chars().any(char::is_control)
}

fn address_ok(value: &str) -> bool {
    let value = value.trim();
    value.len() <= 320
        && value
            .rsplit_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && d.contains('.'))
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn header_name_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= 76 && name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
}

impl Rule {
    /// Reject rules that could not be applied safely.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !text_ok(&self.name) || self.name.len() > 200 {
            return Err("name must be 1 to 200 printable characters");
        }
        if !(0..=100_000).contains(&self.priority) {
            return Err("priority must be between 0 and 100000");
        }
        if self.conditions.is_empty() || self.conditions.len() > MAX_ITEMS {
            return Err("a rule needs 1 to 20 conditions");
        }
        if self.actions.is_empty() || self.actions.len() > MAX_ITEMS {
            return Err("a rule needs 1 to 20 actions");
        }
        for condition in &self.conditions {
            let ok = match condition {
                Condition::Sender { value } | Condition::Recipient { value } => text_ok(value),
                Condition::SubjectContains { value } => text_ok(value),
                Condition::HeaderContains { name, value } => header_name_ok(name) && text_ok(value),
                Condition::AttachmentExtension { extensions } => {
                    !extensions.is_empty()
                        && extensions.len() <= 50
                        && extensions.iter().all(|e| {
                            let e = e.trim_start_matches('.');
                            !e.is_empty()
                                && e.len() <= 16
                                && e.bytes().all(|b| b.is_ascii_alphanumeric())
                        })
                }
                Condition::SizeOver { bytes } => *bytes > 0,
            };
            if !ok {
                return Err("a condition has an empty or invalid value");
            }
        }
        for action in &self.actions {
            let ok = match action {
                Action::Reject { message } => text_ok(message),
                Action::AddHeader { name, value } => header_name_ok(name) && text_ok(value),
                Action::Redirect { to } | Action::AddRecipient { to } => {
                    !to.is_empty() && to.len() <= MAX_ITEMS && to.iter().all(|a| address_ok(a))
                }
                Action::Quarantine | Action::Junk => true,
            };
            if !ok {
                return Err("an action has an empty or invalid value");
            }
        }
        Ok(())
    }
}

/// What the matching rules decided for one message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub reject: Option<Failure>,
    /// Header lines to prepend (already `name: value\r\n`).
    pub headers: String,
    /// Replacement recipients (redirect).
    pub redirect: Option<Vec<String>>,
    pub add_recipients: Vec<String>,
    pub quarantine: bool,
    pub junk: bool,
    /// Ids and names of the rules that matched (hit counters, rule tester).
    pub matched: Vec<(i64, String)>,
}

impl Outcome {
    /// The final recipient list.
    pub fn recipients(&self, original: &[String]) -> Vec<String> {
        let mut out = self.redirect.clone().unwrap_or_else(|| original.to_vec());
        for extra in &self.add_recipients {
            if !out.iter().any(|r| r.eq_ignore_ascii_case(extra)) {
                out.push(extra.clone());
            }
        }
        out
    }
}

/// One message as the rules see it.
pub struct MessageFacts<'a> {
    pub sender: Option<&'a str>,
    pub recipients: &'a [String],
    pub message: &'a [u8],
}

/// Attachment file names, lowercase: the decoded names (RFC 2231 / 2047) of
/// every part in the webmail and the (deeper) IMAP view, bounded by their
/// part budgets, plus up to 200 raw `filename=` / `name=` values from any
/// `Content-*` header line (or its continuation) in the message, so names in
/// MIME too broken for the parsers still count while body text such as
/// "set filename=x.exe" does not (RFC 2231 `name*=` forms come from the
/// decoded names only).
fn attachment_names(message: &[u8]) -> Vec<String> {
    let mut names: Vec<String> = crate::mime::parts_checked_text(message)
        .0
        .into_iter()
        .filter_map(|part| part.filename.map(|name| name.to_lowercase()))
        .collect();
    crate::mime::deep_leaves(message, &mut |headers, _, _| {
        if let Some(name) = crate::mime::filename(headers) {
            names.push(name.to_lowercase());
        }
    });
    let raw_limit = names.len() + 200;
    // Line by line, so the message is never copied whole. Base64 bodies never
    // hold `content-` (`-` is not in the alphabet).
    let mut in_content_header = false;
    'lines: for line in message.split(|&byte| byte == b'\n') {
        if !line.starts_with(b" ") && !line.starts_with(b"\t") {
            in_content_header = line
                .get(..8)
                .is_some_and(|name| name.eq_ignore_ascii_case(b"content-"));
        }
        if !in_content_header {
            continue;
        }
        let line = String::from_utf8_lossy(&line[..line.len().min(4096)]).to_ascii_lowercase();
        for key in ["filename=", "name="] {
            let mut rest = line.as_str();
            while let Some(at) = rest.find(key) {
                let after = &rest[at + key.len()..];
                // Names are at most 255 characters.
                let value: String = if let Some(quoted) = after.strip_prefix('"') {
                    quoted.chars().take_while(|c| *c != '"').take(255).collect()
                } else {
                    after
                        .chars()
                        .take_while(|c| !c.is_whitespace() && *c != ';')
                        .take(255)
                        .collect()
                };
                if !value.is_empty() {
                    names.push(value);
                    if names.len() >= raw_limit {
                        break 'lines;
                    }
                }
                rest = after;
            }
        }
    }
    names
}

fn address_matches(pattern: &str, address: &str) -> bool {
    let pattern = pattern.trim().to_ascii_lowercase();
    let address = address.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(domain) = pattern.strip_prefix('@') {
        return address
            .rsplit_once('@')
            .is_some_and(|(_, d)| d == domain || d.ends_with(&format!(".{domain}")));
    }
    if pattern.contains('@') {
        return address == pattern;
    }
    address
        .rsplit_once('@')
        .is_some_and(|(_, d)| d == pattern || d.ends_with(&format!(".{pattern}")))
}

fn header_values<'a>(
    fields: &'a [(String, String)],
    name: &'a str,
) -> impl Iterator<Item = &'a str> {
    fields
        .iter()
        .filter(move |(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// Views of one message the conditions share, each derived at most once per
/// message however many rules and conditions read it.
struct View<'a> {
    facts: &'a MessageFacts<'a>,
    fields: std::cell::OnceCell<Vec<(String, String)>>,
    from: std::cell::OnceCell<Option<String>>,
    /// Every address-like token of every From field (lenient reading).
    claimed: std::cell::OnceCell<Vec<String>>,
    names: std::cell::OnceCell<Vec<String>>,
}

impl View<'_> {
    /// Header fields with lowercase values.
    fn fields(&self) -> &[(String, String)] {
        self.fields.get_or_init(|| {
            // Conditions see the value as readers show it (RFC 2047 encoded
            // words decoded, so `=?UTF-8?B?...?=` cannot hide a word) and the
            // raw value; unfolded values hold no `\n`, so no match spans both.
            crate::mime::header_fields(crate::mime::split(self.facts.message).0)
                .into_iter()
                .map(|(name, value)| {
                    let decoded = crate::mime::decode_words(&value);
                    let value = if decoded == value {
                        value
                    } else {
                        format!("{value}\n{decoded}")
                    };
                    (name, value.to_lowercase())
                })
                .collect()
        })
    }
}

/// `lenient`: the rule can only restrict, so its sender conditions also
/// match the lenient From reading (a From the strict parser refuses must not
/// slip past a block). Any other rule gets the strict reading: a token in a
/// display name must not earn a redirect, a header or a `stop`.
fn condition_matches(condition: &Condition, view: &View<'_>, lenient: bool) -> bool {
    let facts = view.facts;
    match condition {
        Condition::Sender { value } => {
            let from = view
                .from
                .get_or_init(|| crate::dkim::from_address(facts.message));
            let claimed: &[String] = if lenient {
                view.claimed
                    .get_or_init(|| crate::dkim::from_addresses(facts.message))
            } else {
                &[]
            };
            facts
                .sender
                .into_iter()
                .chain(from.as_deref())
                .chain(claimed.iter().map(String::as_str))
                .any(|s| address_matches(value, s))
        }
        Condition::Recipient { value } => {
            facts.recipients.iter().any(|r| address_matches(value, r))
        }
        Condition::SubjectContains { value } => {
            let value = value.to_lowercase();
            header_values(view.fields(), "subject").any(|s| s.contains(&value))
        }
        Condition::HeaderContains { name, value } => {
            let value = value.to_lowercase();
            header_values(view.fields(), &name.to_ascii_lowercase()).any(|v| v.contains(&value))
        }
        Condition::AttachmentExtension { extensions } => {
            let names = view.names.get_or_init(|| attachment_names(facts.message));
            extensions.iter().any(|ext| {
                let ext = format!(".{}", ext.trim_start_matches('.').to_ascii_lowercase());
                // Windows drops trailing dots and whitespace: `x.exe.\t` saves as `x.exe`.
                names.iter().any(|n| {
                    n.trim_end_matches(|c: char| c == '.' || c.is_whitespace())
                        .ends_with(&ext)
                })
            })
        }
        Condition::SizeOver { bytes } => facts.message.len() as u64 > *bytes,
    }
}

/// Apply rules (already filtered by direction and sorted) to one message.
pub fn evaluate(rules: &[Rule], facts: &MessageFacts<'_>) -> Outcome {
    let view = View {
        facts,
        fields: Default::default(),
        from: Default::default(),
        claimed: Default::default(),
        names: Default::default(),
    };
    let mut outcome = Outcome::default();
    for rule in rules.iter().filter(|r| r.enabled) {
        let restricts = rule.actions.iter().all(|action| {
            matches!(
                action,
                Action::Reject { .. } | Action::Quarantine | Action::Junk
            )
        });
        if !rule
            .conditions
            .iter()
            .all(|c| condition_matches(c, &view, restricts))
        {
            continue;
        }
        outcome.matched.push((rule.id, rule.name.clone()));
        for action in &rule.actions {
            match action {
                Action::Reject { message } => {
                    outcome.reject = Some(Failure::permanent("5.7.1", message.clone()));
                    return outcome;
                }
                Action::AddHeader { name, value } => {
                    outcome.headers.push_str(&format!("{name}: {value}\r\n"));
                }
                Action::Redirect { to } => {
                    outcome.redirect =
                        Some(to.iter().map(|a| a.trim().to_ascii_lowercase()).collect());
                }
                Action::AddRecipient { to } => outcome
                    .add_recipients
                    .extend(to.iter().map(|a| a.trim().to_ascii_lowercase())),
                Action::Quarantine => outcome.quarantine = true,
                Action::Junk => outcome.junk = true,
            }
        }
        if rule.stop {
            break;
        }
    }
    outcome
}

/// Rules from `rmail.mail_rules`, cached briefly; blocking reads for the
/// SMTP sinks use the runtime handle captured at construction.
pub struct MailRules {
    pool: PgPool,
    runtime: tokio::runtime::Handle,
    /// (refresh due at, rules; `None` until the first successful load).
    cache: Mutex<(Option<Instant>, Option<Rules>)>,
    /// Held by the one thread reloading; the others use the stale rules.
    loader: Mutex<()>,
    /// Matches per rule id since start (or since the rule last changed).
    hits: Mutex<HashMap<i64, u64>>,
}

type Rules = Arc<Vec<Rule>>;

impl MailRules {
    /// Must be called inside the Tokio runtime that serves lookups.
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self {
            pool,
            runtime: tokio::runtime::Handle::current(),
            cache: Mutex::new((None, None)),
            loader: Mutex::new(()),
            hits: Mutex::new(HashMap::new()),
        })
    }

    /// Count the rules a delivered message matched (not the rule tester).
    pub fn record_hits(&self, outcome: &Outcome) {
        if outcome.matched.is_empty() {
            return;
        }
        let mut hits = self.hits.lock().unwrap_or_else(|p| p.into_inner());
        for (id, _) in &outcome.matched {
            *hits.entry(*id).or_default() += 1;
        }
    }

    fn hit_counts(&self) -> HashMap<i64, u64> {
        self.hits.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn reset_hits(&self, id: i64) {
        self.hits
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
    }

    /// Enabled rules for one direction, in priority order (blocking).
    /// `None` while the rules have never been loaded (database down).
    pub fn for_direction(&self, inbound: bool) -> Option<Vec<Rule>> {
        let all = self.all()?;
        let rules = all
            .iter()
            .filter(|r| {
                r.enabled
                    && match r.applies_to {
                        Direction::All => true,
                        Direction::Inbound => inbound,
                        Direction::Outbound => !inbound,
                    }
            })
            .cloned()
            .collect();
        Some(rules)
    }

    fn all(&self) -> Option<Rules> {
        let fresh = || {
            let cache = self.cache.lock().ok()?;
            cache
                .0
                .is_some_and(|due| Instant::now() < due)
                .then(|| cache.1.clone())
        };
        if let Some(rules) = fresh() {
            return rules;
        }
        // Single flight: while one thread loads, the others answer from the
        // stale cache (or `None`) instead of piling up on the database.
        let _loading = match self.loader.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                return self.cache.lock().ok().and_then(|cache| cache.1.clone());
            }
        };
        // Another thread may have finished a load meanwhile.
        if let Some(rules) = fresh() {
            return rules;
        }
        let loaded = self.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), load(&self.pool)).await
        });
        let mut cache = match self.cache.lock() {
            Ok(cache) => cache,
            Err(poisoned) => poisoned.into_inner(),
        };
        match loaded {
            Ok(Ok(rules)) => *cache = (Some(Instant::now() + CACHE_TTL), Some(Arc::new(rules))),
            // Keep the last good rules and retry later, so a database outage
            // does not stall every message for the load timeout.
            // Single flight: one log line per failed load cycle.
            Ok(Err(error)) => {
                eprintln!("mail rules: load failed: {error}");
                cache.0 = Some(Instant::now() + ERROR_BACKOFF);
            }
            Err(_) => {
                eprintln!("mail rules: load timed out");
                cache.0 = Some(Instant::now() + ERROR_BACKOFF);
            }
        }
        cache.1.clone()
    }

    pub fn invalidate(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.0 = None;
        }
    }
}

async fn load(pool: &PgPool) -> Result<Vec<Rule>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, name, priority, enabled, applies_to, conditions::text AS conditions, \
         actions::text AS actions, stop FROM rmail.mail_rules ORDER BY priority, id LIMIT $1",
    )
    .bind(MAX_RULES)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            let id: i64 = row.get("id");
            let conditions = match serde_json::from_str(&row.get::<String, _>("conditions")) {
                Ok(conditions) => conditions,
                Err(_) => {
                    eprintln!("rmail: mail rule {id} skipped: invalid conditions JSON");
                    return None;
                }
            };
            let actions = match serde_json::from_str(&row.get::<String, _>("actions")) {
                Ok(actions) => actions,
                Err(_) => {
                    eprintln!("rmail: mail rule {id} skipped: invalid actions JSON");
                    return None;
                }
            };
            let applies_to = match row.get::<String, _>("applies_to").as_str() {
                "outbound" => Direction::Outbound,
                "all" => Direction::All,
                _ => Direction::Inbound,
            };
            Some(Rule {
                id,
                name: row.get("name"),
                priority: row.get("priority"),
                enabled: row.get("enabled"),
                applies_to,
                conditions,
                actions,
                stop: row.get("stop"),
            })
        })
        .collect())
}

pub struct RulesAdminState {
    rules: Arc<MailRules>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl RulesAdminState {
    pub fn new(rules: Arc<MailRules>, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Self {
        Self { rules, authorizer }
    }

    pub fn router(self: Arc<Self>) -> Router {
        // A pasted test message may be larger than a rule.
        let tester = Router::new()
            .route("/api/v1/admin/rules/test", axum::routing::post(test))
            .layer(axum::extract::DefaultBodyLimit::max(TEST_MAX_BYTES))
            .with_state(self.clone());
        Router::new()
            .route("/api/v1/admin/rules", get(list).post(create))
            .route("/api/v1/admin/rules/order", axum::routing::post(reorder))
            .route(
                "/api/v1/admin/rules/{id}",
                axum::routing::put(update).delete(remove),
            )
            .layer(axum::extract::DefaultBodyLimit::max(32 * 1024))
            .with_state(self)
            .merge(tester)
    }
}

const TEST_MAX_BYTES: usize = 1024 * 1024;

/// Built-in starting points for the rule editor, each a valid [`Rule`]
/// (placeholder addresses use example.com).
const TEMPLATES: &str = r#"[
 {"title":"Newsletters to Junk","description":"Mail with a List-Unsubscribe header (newsletters, mailing lists) goes to the Junk folder.",
  "rule":{"name":"Newsletters to Junk","priority":200,"enabled":true,"applies_to":"inbound","conditions":[{"type":"header_contains","name":"List-Unsubscribe","value":"<"}],"actions":[{"type":"junk"}],"stop":false}},
 {"title":"Quarantine executable attachments","description":"Holds inbound mail with program or script attachments for review.",
  "rule":{"name":"Quarantine executable attachments","priority":10,"enabled":true,"applies_to":"inbound","conditions":[{"type":"attachment_extension","extensions":["exe","scr","com","pif","bat","cmd","js","jse","vbs","vbe","wsf","ps1","msi","jar","hta","lnk"]}],"actions":[{"type":"quarantine"}],"stop":true}},
 {"title":"Tag external senders","description":"Every message arriving over the MX comes from outside; this adds a header clients and Sieve filters can show or sort on.",
  "rule":{"name":"Tag external senders","priority":900,"enabled":true,"applies_to":"inbound","conditions":[{"type":"size_over","bytes":1}],"actions":[{"type":"add_header","name":"X-Rmail-External","value":"yes"}],"stop":false}},
 {"title":"Reject very large messages","description":"Refuses inbound messages over 25 MB with a clear error.",
  "rule":{"name":"Reject very large messages","priority":5,"enabled":true,"applies_to":"inbound","conditions":[{"type":"size_over","bytes":26214400}],"actions":[{"type":"reject","message":"Messages over 25 MB are not accepted"}],"stop":true}},
 {"title":"Copy a domain's mail to an archive","description":"Delivers a copy of mail from one sender domain to an archive mailbox. Replace both example addresses.",
  "rule":{"name":"Archive copy","priority":100,"enabled":true,"applies_to":"all","conditions":[{"type":"sender","value":"@partner.example.com"}],"actions":[{"type":"add_recipient","to":["archive@example.com"]}],"stop":false}}
]"#;

/// `POST /api/v1/admin/rules/test`: a sample message to run through the
/// saved rules without delivering it.
#[derive(Debug, Deserialize)]
struct TestRequest {
    #[serde(default = "default_direction")]
    direction: Direction,
    #[serde(default)]
    sender: String,
    #[serde(default)]
    recipients: Vec<String>,
    #[serde(default)]
    subject: String,
    /// Full message (headers and body); built from sender and subject when empty.
    #[serde(default)]
    message: String,
}

fn test_report(rules: &[Rule], request: &TestRequest) -> Result<serde_json::Value, &'static str> {
    let sender = request.sender.trim();
    let recipients: Vec<String> = request
        .recipients
        .iter()
        .map(|r| r.trim().to_owned())
        .filter(|r| !r.is_empty())
        .take(MAX_ITEMS)
        .collect();
    if sender.chars().any(char::is_control) || request.subject.chars().any(char::is_control) {
        return Err("sender and subject must be one line");
    }
    let message = if request.message.trim().is_empty() {
        let from = if sender.is_empty() {
            String::new()
        } else {
            format!("From: {sender}\r\n")
        };
        format!("{from}Subject: {}\r\n\r\n", request.subject.trim())
    } else {
        request.message.clone()
    };
    let inbound = request.direction != Direction::Outbound;
    let active: Vec<Rule> = rules
        .iter()
        .filter(|r| match r.applies_to {
            Direction::All => true,
            Direction::Inbound => inbound,
            Direction::Outbound => !inbound,
        })
        .cloned()
        .collect();
    let outcome = evaluate(
        &active,
        &MessageFacts {
            sender: (!sender.is_empty()).then_some(sender),
            recipients: &recipients,
            message: message.as_bytes(),
        },
    );
    let matched: Vec<serde_json::Value> = outcome
        .matched
        .iter()
        .map(|(id, name)| json!({ "id": id, "name": name }))
        .collect();
    Ok(json!({
        "matched": matched,
        "reject": outcome.reject.as_ref().map(|f| f.text.clone()),
        "headers": outcome.headers,
        "recipients": outcome.recipients(&recipients),
        "quarantine": outcome.quarantine,
        "junk": outcome.junk,
    }))
}

async fn test(
    State(state): State<Arc<RulesAdminState>>,
    headers: HeaderMap,
    Json(request): Json<TestRequest>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let rules = match load(&state.rules.pool).await {
        Ok(rules) => rules,
        Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "rules unavailable"),
    };
    match test_report(&rules, &request) {
        Ok(report) => Json(report).into_response(),
        Err(message) => reply(StatusCode::BAD_REQUEST, message),
    }
}

type Client = Option<axum::Extension<crate::http_guard::ClientAddr>>;

macro_rules! authorize {
    ($state:expr, $headers:expr) => {
        if !$state.authorizer.authorize(&$headers) {
            return reply(StatusCode::UNAUTHORIZED, "unauthorized");
        }
    };
}

fn direction_text(direction: Direction) -> &'static str {
    match direction {
        Direction::Inbound => "inbound",
        Direction::Outbound => "outbound",
        Direction::All => "all",
    }
}

async fn list(State(state): State<Arc<RulesAdminState>>, headers: HeaderMap) -> Response {
    authorize!(state, headers);
    match load(&state.rules.pool).await {
        Ok(rules) => Json(json!({
            "rules": rules,
            "hits": state.rules.hit_counts(),
            "templates": serde_json::from_str::<serde_json::Value>(TEMPLATES).unwrap_or_default(),
        }))
        .into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "rules unavailable"),
    }
}

async fn create(
    State(state): State<Arc<RulesAdminState>>,
    headers: HeaderMap,
    client: Client,
    Json(rule): Json<Rule>,
) -> Response {
    authorize!(state, headers);
    save(&state, &headers, client, None, rule).await
}

async fn update(
    State(state): State<Arc<RulesAdminState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    client: Client,
    Json(rule): Json<Rule>,
) -> Response {
    authorize!(state, headers);
    save(&state, &headers, client, Some(id), rule).await
}

async fn save(
    state: &RulesAdminState,
    headers: &HeaderMap,
    client: Client,
    id: Option<i64>,
    rule: Rule,
) -> Response {
    if let Err(message) = rule.validate() {
        return reply(StatusCode::BAD_REQUEST, message);
    }
    let (Ok(conditions), Ok(actions)) = (
        serde_json::to_string(&rule.conditions),
        serde_json::to_string(&rule.actions),
    ) else {
        return reply(StatusCode::BAD_REQUEST, "invalid rule");
    };
    let query = match id {
        None => sqlx::query_scalar::<_, i64>(
            "INSERT INTO rmail.mail_rules (name, priority, enabled, applies_to, conditions, actions, stop) \
             VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7) RETURNING id",
        ),
        Some(_) => sqlx::query_scalar::<_, i64>(
            "UPDATE rmail.mail_rules SET name=$1, priority=$2, enabled=$3, applies_to=$4, \
             conditions=$5::jsonb, actions=$6::jsonb, stop=$7, updated_at=clock_timestamp() \
             WHERE id=$8 RETURNING id",
        ),
    };
    let mut query = query
        .bind(rule.name.trim())
        .bind(rule.priority)
        .bind(rule.enabled)
        .bind(direction_text(rule.applies_to))
        .bind(conditions)
        .bind(actions)
        .bind(rule.stop);
    if let Some(id) = id {
        query = query.bind(id);
    }
    let result = query.fetch_optional(&state.rules.pool).await;
    match result {
        Ok(Some(saved)) => {
            state.rules.invalidate();
            // A changed rule counts its matches afresh.
            state.rules.reset_hits(saved);
            crate::admin_audit::record_global(
                headers,
                client_ip(client),
                if id.is_some() { "rule.update" } else { "rule.create" },
                &saved.to_string(),
                json!({ "name": rule.name.trim(), "priority": rule.priority, "enabled": rule.enabled }),
            )
            .await;
            let status = if id.is_some() {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            (status, Json(json!({ "id": saved }))).into_response()
        }
        Ok(None) => reply(StatusCode::NOT_FOUND, "no such rule"),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "rules unavailable"),
    }
}

#[derive(Debug, Deserialize)]
struct Placement {
    id: i64,
    priority: i32,
}

fn order_ok(order: &[Placement]) -> Result<(), &'static str> {
    if order.is_empty() || order.len() > MAX_RULES as usize {
        return Err("send 1 to 500 rules");
    }
    if order.iter().any(|p| !(0..=100_000).contains(&p.priority)) {
        return Err("priority must be between 0 and 100000");
    }
    let mut ids: Vec<i64> = order.iter().map(|p| p.id).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != order.len() {
        return Err("each rule may appear once");
    }
    Ok(())
}

/// `POST /api/v1/admin/rules/order` `[{"id","priority"}]`: changes only the
/// priorities, all or none (one statement).
async fn reorder(
    State(state): State<Arc<RulesAdminState>>,
    headers: HeaderMap,
    client: Client,
    Json(order): Json<Vec<Placement>>,
) -> Response {
    authorize!(state, headers);
    if let Err(message) = order_ok(&order) {
        return reply(StatusCode::BAD_REQUEST, message);
    }
    let ids: Vec<i64> = order.iter().map(|p| p.id).collect();
    let priorities: Vec<i32> = order.iter().map(|p| p.priority).collect();
    let mut tx = match state.rules.pool.begin().await {
        Ok(tx) => tx,
        Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "rules unavailable"),
    };
    let updated = sqlx::query(
        "UPDATE rmail.mail_rules m SET priority = o.priority, updated_at = clock_timestamp() \
         FROM unnest($1::bigint[], $2::int[]) AS o(id, priority) WHERE m.id = o.id",
    )
    .bind(&ids)
    .bind(&priorities)
    .execute(&mut *tx)
    .await;
    match updated {
        Ok(done) if done.rows_affected() == ids.len() as u64 => {}
        // A rule was deleted meanwhile: change nothing (rolled back on drop).
        Ok(_) => return reply(StatusCode::NOT_FOUND, "no such rule"),
        Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "rules unavailable"),
    }
    if tx.commit().await.is_err() {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "rules unavailable");
    }
    state.rules.invalidate();
    crate::admin_audit::record_global(
        &headers,
        client_ip(client),
        "rule.order",
        &format!("{} rules", ids.len()),
        json!({ "order": order.iter().map(|p| json!([p.id, p.priority])).collect::<Vec<_>>() }),
    )
    .await;
    Json(json!({ "updated": ids.len() })).into_response()
}

async fn remove(
    State(state): State<Arc<RulesAdminState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    client: Client,
) -> Response {
    authorize!(state, headers);
    match sqlx::query("DELETE FROM rmail.mail_rules WHERE id = $1")
        .bind(id)
        .execute(&state.rules.pool)
        .await
    {
        Ok(done) if done.rows_affected() == 1 => {
            state.rules.invalidate();
            state.rules.reset_hits(id);
            crate::admin_audit::record_global(
                &headers,
                client_ip(client),
                "rule.delete",
                &id.to_string(),
                json!({}),
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(_) => reply(StatusCode::NOT_FOUND, "no such rule"),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "rules unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(json: &str) -> Rule {
        let rule: Rule = serde_json::from_str(json).unwrap();
        rule.validate().unwrap();
        rule
    }

    #[test]
    fn rules_match_and_apply_in_order() {
        let block_exe = rule(
            r#"{"name":"block executables","priority":1,"conditions":[{"type":"attachment_extension","extensions":["exe","js"]}],"actions":[{"type":"reject","message":"Executable attachments are not accepted"}]}"#,
        );
        let tag_partner = rule(
            r#"{"name":"partner","priority":5,"conditions":[{"type":"sender","value":"@partner.example"}],"actions":[{"type":"add_header","name":"X-Partner","value":"yes"},{"type":"add_recipient","to":["audit@example.test"]}],"stop":true}"#,
        );
        let never = rule(
            r#"{"name":"after stop","priority":9,"conditions":[{"type":"size_over","bytes":1}],"actions":[{"type":"junk"}]}"#,
        );
        let rules = vec![block_exe, tag_partner, never];
        let recipients = vec!["boss@example.test".to_owned()];

        let exe = b"From: a@x.example\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Disposition: attachment; filename=\"Invoice.EXE\"\r\n\r\nMZ\r\n--b--\r\n";
        let outcome = evaluate(
            &rules,
            &MessageFacts {
                sender: Some("a@x.example"),
                recipients: &recipients,
                message: exe,
            },
        );
        assert_eq!(
            outcome.reject.unwrap().text,
            "Executable attachments are not accepted"
        );

        let partner = b"From: Bob <bob@mail.partner.example>\r\nSubject: hi\r\n\r\nbody\r\n";
        let outcome = evaluate(
            &rules,
            &MessageFacts {
                sender: Some("bounce@other.example"),
                recipients: &recipients,
                message: partner,
            },
        );
        assert!(outcome.reject.is_none());
        assert_eq!(outcome.headers, "X-Partner: yes\r\n");
        assert_eq!(
            outcome.recipients(&recipients),
            ["boss@example.test", "audit@example.test"]
        );
        assert!(!outcome.junk, "stop ends processing");

        let plain = b"From: c@else.example\r\nSubject: x\r\n\r\nbody\r\n";
        let outcome = evaluate(
            &rules,
            &MessageFacts {
                sender: Some("c@else.example"),
                recipients: &recipients,
                message: plain,
            },
        );
        assert!(outcome.junk);
    }

    #[test]
    fn invalid_rules_are_refused() {
        for bad in [
            r#"{"name":"","conditions":[{"type":"size_over","bytes":1}],"actions":[{"type":"junk"}]}"#,
            r#"{"name":"x","conditions":[],"actions":[{"type":"junk"}]}"#,
            r#"{"name":"x","conditions":[{"type":"size_over","bytes":1}],"actions":[{"type":"redirect","to":["not-an-address"]}]}"#,
            r#"{"name":"x","conditions":[{"type":"header_contains","name":"Bad:Name","value":"v"}],"actions":[{"type":"junk"}]}"#,
            r#"{"name":"x","conditions":[{"type":"attachment_extension","extensions":["e x e"]}],"actions":[{"type":"junk"}]}"#,
        ] {
            let rule: Rule = serde_json::from_str(bad).unwrap();
            assert!(rule.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn encoded_names_and_the_displayed_from_are_matched() {
        let rules = vec![
            rule(
                r#"{"name":"exe","conditions":[{"type":"attachment_extension","extensions":["exe"]}],"actions":[{"type":"junk"}]}"#,
            ),
            rule(
                r#"{"name":"blocked","conditions":[{"type":"sender","value":"@blocked.example"}],"actions":[{"type":"reject","message":"no"}]}"#,
            ),
        ];
        let recipients = vec!["boss@example.test".to_owned()];
        let facts = |message: &'static [u8]| MessageFacts {
            sender: Some("a@x.example"),
            recipients: &recipients,
            message,
        };
        for message in [
            &b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Disposition: attachment; filename*=UTF-8''x%2Eexe\r\n\r\nMZ\r\n--b--\r\n"[..],
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Disposition: attachment; filename=\"=?UTF-8?B?eC5leGU=?=\"\r\n\r\nMZ\r\n--b--\r\n",
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Disposition: attachment; filename=\"safe.txt\"; filename*=UTF-8''evil.exe\r\n\r\nMZ\r\n--b--\r\n",
            // Inside a forwarded message, which IMAP clients open.
            b"Content-Type: message/rfc822\r\n\r\nContent-Type: application/octet-stream; name*=''x%2eexe\r\n\r\nMZ\r\n",
            // Windows saves `x.exe.` and `x.exe ` as `x.exe`.
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Disposition: attachment; filename=\"x.exe.\"\r\n\r\nMZ\r\n--b--\r\n",
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Disposition: attachment; filename=\"x.exe \"\r\n\r\nMZ\r\n--b--\r\n",
        ] {
            let outcome = evaluate(&rules, &facts(message));
            assert!(outcome.junk, "{}", String::from_utf8_lossy(message));
        }
        // Every From address counts, also where the strict parser gives up:
        // two From headers, two mailboxes, a raw 8-bit byte, headers only.
        for message in [
            &b"From: x@blocked.example\r\nFrom: ok@fine.example\r\nSubject: s\r\n\r\nbody\r\n"[..],
            b"From: ok@fine.example, X <x@blocked.example>\r\n\r\nbody\r\n",
            b"Subject: \xff\r\nFrom: x@blocked.example\r\n\r\nbody\r\n",
            b"From: x@blocked.example\r\nSubject: no body\r\n",
        ] {
            let outcome = evaluate(&rules, &facts(message));
            assert!(outcome.reject.is_some(), "{}", message.escape_ascii());
        }
        // A rule that does more than restrict reads From strictly: an
        // address in a display name earns no `stop`, header or redirect.
        let exe: &[u8] = b"From: \"a@partner.example\" <x@evil.example>\r\nContent-Type: application/octet-stream; name=x.exe\r\n\r\nMZ\r\n";
        let trusted = |rest: &str| {
            rule(&format!(
                r#"{{"name":"partner","priority":1,"conditions":[{{"type":"sender","value":"partner.example"}}],{rest}}}"#
            ))
        };
        for first in [
            trusted(
                r#""actions":[{"type":"add_header","name":"X-Trusted","value":"yes"}],"stop":true"#,
            ),
            trusted(r#""actions":[{"type":"redirect","to":["audit@example.test"]}]"#),
            trusted(r#""actions":[{"type":"junk"}],"stop":true"#),
        ] {
            let outcome = evaluate(&[first, rules[0].clone()], &facts(exe));
            assert_eq!(outcome.matched.len(), 1, "{:?}", outcome.matched);
            assert!(outcome.junk && outcome.headers.is_empty());
            assert_eq!(outcome.recipients(&recipients), recipients);
        }
        // An encoded-word subject is matched decoded.
        let subject_rule = vec![rule(
            r#"{"name":"s","conditions":[{"type":"subject_contains","value":"invoice"}],"actions":[{"type":"junk"}]}"#,
        )];
        // "=?UTF-8?B?SW52b2ljZSBkdWU=?=" is "Invoice due".
        let encoded: &[u8] =
            b"From: ok@fine.example\r\nSubject: =?UTF-8?B?SW52b2ljZSBkdWU=?=\r\n\r\nbody\r\n";
        assert!(evaluate(&subject_rule, &facts(encoded)).junk);
        // Body text naming a file is no attachment.
        let prose: &[u8] =
            b"From: ok@fine.example\r\nSubject: s\r\n\r\nRun it with filename=setup.exe or name=\"x.exe\"\r\n";
        assert!(!evaluate(&rules, &facts(prose)).junk);
        // A header the MIME parsers cannot place still counts.
        let broken: &[u8] = b"From: ok@fine.example\r\nContent-Type: multipart/mixed\r\n\r\n\
Content-Type: application/octet-stream;\r\n name=\"x.exe\"\r\n\r\nMZ\r\n";
        assert!(evaluate(&rules, &facts(broken)).junk);
    }

    #[test]
    fn seeded_attachment_rules_are_valid_and_match() {
        let sql = include_str!("../migrations/0048_default_attachment_rules.sql");
        let arrays: Vec<&str> = sql
            .lines()
            .filter_map(|line| line.trim().strip_prefix('\'')?.split_once("]'"))
            .map(|(json, _)| json)
            .collect();
        let rules: Vec<Rule> = arrays
            .chunks(2)
            .map(|pair| Rule {
                id: 0,
                name: "seeded".into(),
                priority: 10,
                enabled: true,
                applies_to: Direction::Inbound,
                conditions: serde_json::from_str(&format!("{}]", pair[0])).unwrap(),
                actions: serde_json::from_str(&format!("{}]", pair[1])).unwrap(),
                stop: false,
            })
            .collect();
        assert_eq!(rules.len(), 2);
        rules.iter().for_each(|r| r.validate().unwrap());
        let recipients = vec!["boss@example.test".to_owned()];
        let attached = |name: &str| {
            let message = format!(
                "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\r\nx\r\n--b--\r\n"
            );
            let outcome = evaluate(
                &rules,
                &MessageFacts {
                    sender: None,
                    recipients: &recipients,
                    message: message.as_bytes(),
                },
            );
            (outcome.quarantine, outcome.junk)
        };
        assert_eq!(attached("Invoice.EXE"), (true, false));
        assert_eq!(attached("report.docm"), (true, false));
        for name in [
            "a.xlsb",
            "run.PS1",
            "x.dll",
            "note.one",
            "disk.vhdx",
            "app.msix",
            "link.url",
            "remote.rdp",
            "pack.cab",
        ] {
            assert_eq!(attached(name), (true, false), "{name}");
        }
        assert_eq!(attached("page.html"), (false, true));
        assert_eq!(attached("logo.svg"), (false, true));
        assert_eq!(attached("saved.mhtml"), (false, true));
        assert_eq!(attached("report.pdf"), (false, false));
    }

    #[test]
    fn a_failed_load_backs_off_and_reports_never_loaded() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let rules = {
            let _entered = runtime.enter();
            let pool = sqlx::postgres::PgPoolOptions::new()
                .acquire_timeout(Duration::from_millis(200))
                .connect_lazy("postgres://rmail@127.0.0.1:1/rmail")
                .unwrap();
            MailRules::new(pool)
        };
        assert!(rules.for_direction(true).is_none());
        // The next call within the backoff does not touch the database.
        let started = Instant::now();
        assert!(rules.for_direction(true).is_none());
        assert!(started.elapsed() < Duration::from_millis(100));
        let due = rules.cache.lock().unwrap().0.unwrap();
        assert!(due <= Instant::now() + ERROR_BACKOFF);

        // While another thread loads, a due refresh answers from the stale
        // rules without loading (the cache stays untouched).
        let stale = Instant::now() - Duration::from_secs(1);
        *rules.cache.lock().unwrap() = (
            Some(stale),
            Some(Arc::new(vec![rule(
                r#"{"name":"r","conditions":[{"type":"size_over","bytes":1}],"actions":[{"type":"junk"}]}"#,
            )])),
        );
        let held = rules.loader.lock().unwrap();
        assert_eq!(rules.for_direction(true).map(|r| r.len()), Some(1));
        assert_eq!(rules.cache.lock().unwrap().0, Some(stale));
        drop(held);
    }

    #[test]
    fn templates_are_valid_rules() {
        let templates: Vec<serde_json::Value> = serde_json::from_str(TEMPLATES).unwrap();
        assert!(templates.len() >= 3);
        for template in templates {
            assert!(template["title"].is_string() && template["description"].is_string());
            let rule: Rule = serde_json::from_value(template["rule"].clone()).unwrap();
            rule.validate().unwrap();
        }
    }

    #[test]
    fn the_tester_reports_matches_without_side_effects() {
        let mut junk = rule(
            r#"{"name":"news","conditions":[{"type":"header_contains","name":"List-Unsubscribe","value":"<"}],"actions":[{"type":"junk"}]}"#,
        );
        junk.id = 7;
        let mut out = rule(
            r#"{"name":"out","applies_to":"outbound","conditions":[{"type":"subject_contains","value":"hi"}],"actions":[{"type":"quarantine"}]}"#,
        );
        out.id = 8;
        let mut off = rule(
            r#"{"name":"off","enabled":false,"conditions":[{"type":"size_over","bytes":1}],"actions":[{"type":"reject","message":"no"}]}"#,
        );
        off.id = 9;
        let rules = vec![junk, out, off];
        let request = |body: &str| -> TestRequest { serde_json::from_str(body).unwrap() };
        // A pasted message with bare LF line ends.
        let report = test_report(
            &rules,
            &request(
                r#"{"recipients":["a@example.test"],"message":"From: n@news.example\nList-Unsubscribe: <mailto:x@news.example>\nSubject: hi\n\nbody\n"}"#,
            ),
        )
        .unwrap();
        assert_eq!(report["matched"], json!([{ "id": 7, "name": "news" }]));
        assert_eq!(report["junk"], true);
        assert_eq!(report["quarantine"], false);
        assert!(report["reject"].is_null());
        // Fields only, outbound: the subject rule matches.
        let report = test_report(
            &rules,
            &request(r#"{"direction":"outbound","sender":"me@example.test","subject":"Hi there"}"#),
        )
        .unwrap();
        assert_eq!(report["matched"][0]["name"], "out");
        assert_eq!(report["quarantine"], true);
        assert!(test_report(&rules, &request(r#"{"subject":"a\nb"}"#)).is_err());

        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let store = {
            let _entered = runtime.enter();
            MailRules::new(
                sqlx::postgres::PgPoolOptions::new()
                    .connect_lazy("postgres://rmail@127.0.0.1:1/rmail")
                    .unwrap(),
            )
        };
        let outcome = evaluate(
            &rules,
            &MessageFacts {
                sender: None,
                recipients: &[],
                message: b"List-Unsubscribe: <x>\r\n\r\n",
            },
        );
        store.record_hits(&outcome);
        store.record_hits(&outcome);
        assert_eq!(store.hit_counts().get(&7), Some(&2));
        store.reset_hits(7);
        assert!(store.hit_counts().is_empty());
    }

    #[tokio::test]
    async fn rule_routes_need_a_token() {
        use tower::ServiceExt;
        const TOKEN: &str = "rmail-admin-token-0123456789";
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://rmail@127.0.0.1:1/rmail")
            .unwrap();
        let app = Arc::new(RulesAdminState::new(
            MailRules::new(pool),
            Arc::new(crate::admin_auth::StaticToken::new(TOKEN).unwrap()),
        ))
        .router();
        for (uri, body, token, expected) in [
            (
                "/api/v1/admin/rules/test",
                r#"{"subject":"hi"}"#,
                false,
                StatusCode::UNAUTHORIZED,
            ),
            // Authorized, but the database is down.
            (
                "/api/v1/admin/rules/test",
                r#"{"subject":"hi"}"#,
                true,
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                "/api/v1/admin/rules/order",
                r#"[{"id":1,"priority":10}]"#,
                false,
                StatusCode::UNAUTHORIZED,
            ),
            (
                "/api/v1/admin/rules/order",
                r#"[{"id":1,"priority":10},{"id":1,"priority":20}]"#,
                true,
                StatusCode::BAD_REQUEST,
            ),
            (
                "/api/v1/admin/rules/order",
                r#"[{"id":1,"priority":-1}]"#,
                true,
                StatusCode::BAD_REQUEST,
            ),
            (
                "/api/v1/admin/rules/order",
                "[]",
                true,
                StatusCode::BAD_REQUEST,
            ),
            (
                "/api/v1/admin/rules/order",
                r#"[{"id":1,"priority":10},{"id":2,"priority":20}]"#,
                true,
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            let mut request = axum::http::Request::builder()
                .method("POST")
                .uri(uri)
                .header(axum::http::header::CONTENT_TYPE, "application/json");
            if token {
                request =
                    request.header(axum::http::header::AUTHORIZATION, format!("Bearer {TOKEN}"));
            }
            let response = app
                .clone()
                .oneshot(request.body(axum::body::Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{uri} {body}");
        }
        let unauthorized = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/admin/rules")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    }
}
