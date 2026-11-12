//! Mail flow (transport) rules, Exchange style.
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
//! ```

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

use crate::admin_auth::AdminAuthorizer;
use crate::lmtp::Failure;

const CACHE_TTL: Duration = Duration::from_secs(30);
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
    /// Names of the rules that matched (for logs).
    pub matched: Vec<String>,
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

fn header_fields(message: &[u8]) -> Vec<(String, String)> {
    let end = message
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(message.len());
    let head = String::from_utf8_lossy(&message[..end]);
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in head.split("\r\n") {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = fields.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((name, value)) = line.split_once(':') {
            fields.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    fields
}

/// File names from `filename=` / `name=` parameters anywhere in the message
/// (MIME part headers included); good enough for extension matching.
fn attachment_names(message: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(message).to_ascii_lowercase();
    let mut names = Vec::new();
    for key in ["filename=", "name="] {
        let mut rest = text.as_str();
        while let Some(at) = rest.find(key) {
            let after = &rest[at + key.len()..];
            let value: String = if let Some(quoted) = after.strip_prefix('"') {
                quoted.chars().take_while(|c| *c != '"').collect()
            } else {
                after
                    .chars()
                    .take_while(|c| !c.is_whitespace() && *c != ';')
                    .collect()
            };
            if !value.is_empty() && names.len() < 200 {
                names.push(value);
            }
            rest = after;
        }
    }
    names
}

fn address_matches(pattern: &str, address: &str) -> bool {
    let pattern = pattern.trim().to_ascii_lowercase();
    let address = address.trim().to_ascii_lowercase();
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

fn condition_matches(
    condition: &Condition,
    facts: &MessageFacts<'_>,
    fields: &[(String, String)],
) -> bool {
    match condition {
        Condition::Sender { value } => facts
            .sender
            .into_iter()
            .map(str::to_owned)
            .chain(crate::dkim::from_address(facts.message))
            .any(|s| address_matches(value, &s)),
        Condition::Recipient { value } => {
            facts.recipients.iter().any(|r| address_matches(value, r))
        }
        Condition::SubjectContains { value } => header_values(fields, "subject")
            .any(|s| s.to_lowercase().contains(&value.to_lowercase())),
        Condition::HeaderContains { name, value } => {
            header_values(fields, &name.to_ascii_lowercase())
                .any(|v| v.to_lowercase().contains(&value.to_lowercase()))
        }
        Condition::AttachmentExtension { extensions } => {
            let names = attachment_names(facts.message);
            extensions.iter().any(|ext| {
                let ext = format!(".{}", ext.trim_start_matches('.').to_ascii_lowercase());
                names.iter().any(|n| n.ends_with(&ext))
            })
        }
        Condition::SizeOver { bytes } => facts.message.len() as u64 > *bytes,
    }
}

/// Apply rules (already filtered by direction and sorted) to one message.
pub fn evaluate(rules: &[Rule], facts: &MessageFacts<'_>) -> Outcome {
    let fields = header_fields(facts.message);
    let mut outcome = Outcome::default();
    for rule in rules.iter().filter(|r| r.enabled) {
        if !rule
            .conditions
            .iter()
            .all(|c| condition_matches(c, facts, &fields))
        {
            continue;
        }
        outcome.matched.push(rule.name.clone());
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
    cache: Mutex<(Option<Instant>, Arc<Vec<Rule>>)>,
}

impl MailRules {
    /// Must be called inside the Tokio runtime that serves lookups.
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self {
            pool,
            runtime: tokio::runtime::Handle::current(),
            cache: Mutex::new((None, Arc::new(Vec::new()))),
        })
    }

    /// Enabled rules for one direction, in priority order (blocking).
    pub fn for_direction(&self, inbound: bool) -> Vec<Rule> {
        let all = self.all();
        all.iter()
            .filter(|r| {
                r.enabled
                    && match r.applies_to {
                        Direction::All => true,
                        Direction::Inbound => inbound,
                        Direction::Outbound => !inbound,
                    }
            })
            .cloned()
            .collect()
    }

    fn all(&self) -> Arc<Vec<Rule>> {
        if let Ok(cache) = self.cache.lock()
            && cache.0.is_some_and(|at| at.elapsed() < CACHE_TTL)
        {
            return cache.1.clone();
        }
        let loaded = self.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), load(&self.pool)).await
        });
        let mut cache = match self.cache.lock() {
            Ok(cache) => cache,
            Err(poisoned) => poisoned.into_inner(),
        };
        // On a database error keep the last good rules.
        if let Ok(Ok(rules)) = loaded {
            *cache = (Some(Instant::now()), Arc::new(rules));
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
            let conditions = serde_json::from_str(&row.get::<String, _>("conditions")).ok()?;
            let actions = serde_json::from_str(&row.get::<String, _>("actions")).ok()?;
            let applies_to = match row.get::<String, _>("applies_to").as_str() {
                "outbound" => Direction::Outbound,
                "all" => Direction::All,
                _ => Direction::Inbound,
            };
            Some(Rule {
                id: row.get("id"),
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
        Router::new()
            .route("/api/v1/admin/rules", get(list).post(create))
            .route(
                "/api/v1/admin/rules/{id}",
                axum::routing::put(update).delete(remove),
            )
            .layer(axum::extract::DefaultBodyLimit::max(32 * 1024))
            .with_state(self)
    }
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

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
        Ok(rules) => Json(json!({ "rules": rules })).into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "rules unavailable"),
    }
}

async fn create(
    State(state): State<Arc<RulesAdminState>>,
    headers: HeaderMap,
    Json(rule): Json<Rule>,
) -> Response {
    authorize!(state, headers);
    save(&state, None, rule).await
}

async fn update(
    State(state): State<Arc<RulesAdminState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(rule): Json<Rule>,
) -> Response {
    authorize!(state, headers);
    save(&state, Some(id), rule).await
}

async fn save(state: &RulesAdminState, id: Option<i64>, rule: Rule) -> Response {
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

async fn remove(
    State(state): State<Arc<RulesAdminState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    authorize!(state, headers);
    match sqlx::query("DELETE FROM rmail.mail_rules WHERE id = $1")
        .bind(id)
        .execute(&state.rules.pool)
        .await
    {
        Ok(done) if done.rows_affected() == 1 => {
            state.rules.invalidate();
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
}
