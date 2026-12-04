//! Message trace and delivery reports: a 30-day log of message events in
//! `rmail.message_trace` (migration 33). Mail paths only queue an event; one
//! background writer inserts them in batches, so a slow database never slows
//! SMTP. A full queue drops events (counted), never mail.
//!
//! Recipient refusals at RCPT are traced too, at most [`REJECTS_PER_MINUTE`]
//! per client address and minute; the rest become one summary row, so a
//! dictionary attack cannot flood the table.
//!
//! ```text
//! GET /api/v1/admin/trace?sender=&recipient=&message_id=&ip=&from=&to=&days=7&limit=200
//!                                            from/to: Unix seconds; each row has a plain "why"
//! GET /api/v1/admin/trace/timeline?message_id=   every event of one message, oldest first
//! GET /api/v1/admin/trace/top?hours=24       top senders, recipients, client IPs, domains
//! GET /api/v1/admin/trace/traffic            in/out per hour (24 h) and day (30 d), reject rates
//! GET /api/v1/admin/trace/live               live events (text/event-stream)
//! ```

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sqlx::{PgPool, Row};
use tokio::sync::{Semaphore, broadcast, mpsc};

use crate::admin_auth::AdminAuthorizer;
use crate::admin_scope::{address_allowed, domain_scope};

const QUEUE: usize = 4096;
const BATCH: usize = 200;
const RETENTION_DAYS: i32 = 30;
const MAX_FIELD: usize = 500;
const LIVE_BUFFER: usize = 256;
/// Concurrent live views and how long one may stay open.
const LIVE_STREAMS: usize = 4;
const LIVE_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(30 * 60);
const LIVE_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(15);
/// RCPT refusals stored per client address and minute; the rest are counted.
pub const REJECTS_PER_MINUTE: u32 = 20;
/// Client addresses the cap tracks; beyond this they share one counter.
const REJECT_CLIENTS: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
    Delivery,
}

impl Direction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
            Self::Delivery => "delivery",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub direction: Direction,
    pub event: &'static str,
    pub sender: String,
    pub recipients: Vec<String>,
    pub subject: String,
    pub message_id: String,
    pub detail: String,
    /// SMTP client of an inbound message (migration 41); `None` elsewhere.
    pub client_ip: Option<std::net::IpAddr>,
}

fn bounded(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_FIELD)
        .collect()
}

impl Event {
    /// An event about `message`: subject and Message-ID come from its headers.
    pub fn about(
        direction: Direction,
        event: &'static str,
        sender: Option<&str>,
        recipients: &[String],
        message: &[u8],
        detail: &str,
    ) -> Self {
        let (head, _) = crate::mime::split(message);
        let fields = crate::mime::header_fields(head);
        let field = |name: &str| {
            crate::mime::header(&fields, name)
                .map(crate::mime::decode_words)
                .unwrap_or_default()
        };
        Self {
            direction,
            event,
            sender: bounded(sender.unwrap_or("<>")),
            recipients: recipients
                .iter()
                .take(1000)
                .map(|r| bounded(&r.to_ascii_lowercase()))
                .collect(),
            subject: bounded(&field("subject")),
            message_id: bounded(field("message-id").trim()),
            detail: bounded(detail),
            client_ip: None,
        }
    }

    pub fn with_client(mut self, ip: Option<std::net::IpAddr>) -> Self {
        self.client_ip = ip;
        self
    }

    fn live_json(&self) -> serde_json::Value {
        json!({
            "at": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            "direction": self.direction.as_str(),
            "event": self.event,
            "sender": self.sender,
            "recipients": self.recipients.iter().take(20).collect::<Vec<_>>(),
            "subject": self.subject,
            "detail": self.detail,
            "client_ip": self.client_ip.map(|ip| ip.to_string()),
        })
    }
}

/// Cheap handle the mail paths use.
#[derive(Clone, Debug)]
pub struct Tracer {
    tx: mpsc::Sender<Event>,
    dropped: Arc<AtomicU64>,
    log_subjects: bool,
    /// Admin live view; a slow viewer lags (skips), it never blocks mail.
    live: broadcast::Sender<Event>,
    /// Per-client cap on RCPT refusals; the writer stores the summaries.
    rejects: Arc<std::sync::Mutex<RejectCap>>,
}

/// Client address (`None`: unknown, or past [`REJECT_CLIENTS`]) ->
/// (minute, stored, suppressed) of its current minute.
#[derive(Debug, Default)]
struct RejectCap {
    clients: std::collections::HashMap<Option<std::net::IpAddr>, (u64, u32, u64)>,
    /// Suppressed counts of minutes that ended, waiting for the writer.
    ended: Vec<(Option<std::net::IpAddr>, u64)>,
}

impl RejectCap {
    /// Whether one more refusal from `ip` in `minute` may be stored.
    fn admit(&mut self, ip: Option<std::net::IpAddr>, minute: u64) -> bool {
        let key = if self.clients.len() >= REJECT_CLIENTS && !self.clients.contains_key(&ip) {
            None
        } else {
            ip
        };
        let entry = self.clients.entry(key).or_insert((minute, 0, 0));
        if entry.0 != minute {
            if entry.2 > 0 {
                self.ended.push((key, entry.2));
            }
            *entry = (minute, 0, 0);
        }
        if entry.1 < REJECTS_PER_MINUTE {
            entry.1 += 1;
            true
        } else {
            entry.2 += 1;
            false
        }
    }

    /// Suppressed counts of every minute before `minute`; those clients are forgotten.
    fn take_ended(&mut self, minute: u64) -> Vec<(Option<std::net::IpAddr>, u64)> {
        let mut ended = std::mem::take(&mut self.ended);
        self.clients.retain(|ip, (at, _, suppressed)| {
            if *at == minute {
                return true;
            }
            if *suppressed > 0 {
                ended.push((*ip, *suppressed));
            }
            false
        });
        ended
    }
}

/// The summary row of `count` refusals the cap did not store.
fn suppressed_event(ip: Option<std::net::IpAddr>, count: u64) -> Event {
    Event {
        direction: Direction::Inbound,
        event: "rejected",
        sender: String::new(),
        recipients: Vec::new(),
        subject: String::new(),
        message_id: String::new(),
        detail: format!(
            "{count} more rejections suppressed (over {REJECTS_PER_MINUTE} per minute from this client)"
        ),
        client_ip: ip,
    }
}

impl Tracer {
    /// [`Self::record`] for a refusal, at most [`REJECTS_PER_MINUTE`] per
    /// client address and minute; the rest are counted into one summary row.
    pub fn record_rejection(&self, event: Event) {
        let minute = crate::util::unix_now() / 60;
        let admitted = self
            .rejects
            .lock()
            .is_ok_and(|mut cap| cap.admit(event.client_ip, minute));
        if admitted {
            self.record(event);
        }
    }

    pub fn record(&self, mut event: Event) {
        // The privacy setting applies to the live view as well.
        if !self.log_subjects {
            event.subject.clear();
        }
        if self.live.receiver_count() > 0 {
            let _ = self.live.send(event.clone());
        }
        if self.tx.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Store events without the message subject (privacy setting).
    pub fn without_subjects(mut self) -> Self {
        self.log_subjects = false;
        self
    }
}

/// `MESSAGE_TRACE_SUBJECTS`: whether subjects may be recorded (default yes).
pub fn subjects_setting(value: Option<&str>) -> Result<bool, &'static str> {
    match value {
        None | Some("true") | Some("1") => Ok(true),
        Some("false") | Some("0") => Ok(false),
        Some(_) => Err("MESSAGE_TRACE_SUBJECTS must be true or false"),
    }
}

/// Record when tracing is configured.
pub fn record(tracer: Option<&Tracer>, event: impl FnOnce() -> Event) {
    if let Some(tracer) = tracer {
        tracer.record(event());
    }
}

/// A tracer whose events land in the returned receiver (tests).
#[cfg(test)]
pub(crate) fn test_channel() -> (Tracer, mpsc::Receiver<Event>) {
    let (tx, rx) = mpsc::channel(QUEUE);
    let tracer = Tracer {
        tx,
        dropped: Arc::default(),
        log_subjects: true,
        live: broadcast::channel(1).0,
        rejects: Arc::default(),
    };
    (tracer, rx)
}

/// [`Tracer::record_rejection`] when tracing is configured.
pub fn record_rejection(tracer: Option<&Tracer>, event: impl FnOnce() -> Event) {
    if let Some(tracer) = tracer {
        tracer.record_rejection(event());
    }
}

pub struct Writer {
    pool: PgPool,
    rx: mpsc::Receiver<Event>,
    dropped: Arc<AtomicU64>,
    rejects: Arc<std::sync::Mutex<RejectCap>>,
}

pub fn channel(pool: PgPool) -> (Tracer, Writer) {
    let (tx, rx) = mpsc::channel(QUEUE);
    let dropped = Arc::new(AtomicU64::new(0));
    let rejects = Arc::default();
    (
        Tracer {
            tx,
            dropped: dropped.clone(),
            log_subjects: true,
            live: broadcast::channel(LIVE_BUFFER).0,
            rejects: Arc::clone(&rejects),
        },
        Writer {
            pool,
            rx,
            dropped,
            rejects,
        },
    )
}

impl Writer {
    /// Summary rows of the capped refusals of minutes that ended.
    fn suppressed(&self, minute: u64) -> Vec<Event> {
        self.rejects
            .lock()
            .map(|mut cap| cap.take_ended(minute))
            .unwrap_or_default()
            .into_iter()
            .map(|(ip, count)| suppressed_event(ip, count))
            .collect()
    }

    /// Insert queued events in batches; purge old rows hourly.
    pub async fn run(
        mut self,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        let mut purge = tokio::time::interval(std::time::Duration::from_secs(3600));
        // Here, not on the next refusal: a client that stops still gets its summary.
        let mut summaries = tokio::time::interval(std::time::Duration::from_secs(60));
        let mut batch = Vec::with_capacity(BATCH);
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        // Flush what is already queued, then stop.
                        while let Ok(event) = self.rx.try_recv() {
                            batch.push(event);
                        }
                        batch.extend(self.suppressed(u64::MAX));
                        self.flush(&mut batch).await;
                        return Ok(());
                    }
                }
                _ = summaries.tick() => {
                    batch.extend(self.suppressed(crate::util::unix_now() / 60));
                    self.flush(&mut batch).await;
                }
                _ = purge.tick() => {
                    let _ = sqlx::query("SELECT rmail.message_trace_purge($1)")
                        .bind(RETENTION_DAYS)
                        .execute(&self.pool)
                        .await;
                }
                received = self.rx.recv_many(&mut batch, BATCH) => {
                    if received == 0 {
                        return Ok(());
                    }
                    self.flush(&mut batch).await;
                }
            }
        }
    }

    async fn flush(&self, batch: &mut Vec<Event>) {
        if batch.is_empty() {
            return;
        }
        let mut directions = Vec::with_capacity(batch.len());
        let mut events = Vec::with_capacity(batch.len());
        let mut senders = Vec::with_capacity(batch.len());
        let mut recipients = Vec::with_capacity(batch.len());
        let mut subjects = Vec::with_capacity(batch.len());
        let mut ids = Vec::with_capacity(batch.len());
        let mut details = Vec::with_capacity(batch.len());
        let mut clients: Vec<Option<String>> = Vec::with_capacity(batch.len());
        for event in batch.drain(..) {
            clients.push(event.client_ip.map(|ip| ip.to_string()));
            directions.push(event.direction.as_str());
            events.push(event.event);
            senders.push(event.sender);
            // One text per row; split again in SQL (addresses never contain ',').
            recipients.push(event.recipients.join(","));
            subjects.push(event.subject);
            ids.push(event.message_id);
            details.push(event.detail);
        }
        let result = sqlx::query(
            "INSERT INTO rmail.message_trace(direction,event,sender,recipients,subject,message_id,detail,client_ip)
             SELECT d, e, s, CASE WHEN r = '' THEN '{}'::text[] ELSE string_to_array(r, ',') END, j, m, x, c::inet
             FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[])
                AS t(d, e, s, r, j, m, x, c)",
        )
        .bind(&directions)
        .bind(&events)
        .bind(&senders)
        .bind(&recipients)
        .bind(&subjects)
        .bind(&ids)
        .bind(&details)
        .bind(&clients)
        .execute(&self.pool)
        .await;
        if result.is_err() {
            eprintln!(
                "message trace: {} events could not be stored",
                directions.len()
            );
        }
        let dropped = self.dropped.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            eprintln!("message trace: {dropped} events dropped (queue full)");
        }
    }
}

pub struct TraceAdminState {
    pool: PgPool,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    live: Option<broadcast::Sender<Event>>,
    streams: Arc<Semaphore>,
}

impl TraceAdminState {
    pub fn new(pool: PgPool, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Self {
        Self {
            pool,
            authorizer,
            live: None,
            streams: Arc::new(Semaphore::new(LIVE_STREAMS)),
        }
    }

    /// Serve `/trace/live` from the events `tracer` records.
    pub fn with_live(mut self, tracer: &Tracer) -> Self {
        self.live = Some(tracer.live.clone());
        self
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/trace", get(search))
            .route("/api/v1/admin/trace/timeline", get(timeline))
            .route("/api/v1/admin/trace/top", get(top))
            .route("/api/v1/admin/trace/traffic", get(traffic))
            .route("/api/v1/admin/trace/live", get(live))
            .with_state(self)
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response()
}

struct LiveView {
    rx: broadcast::Receiver<Event>,
    state: Arc<TraceAdminState>,
    headers: HeaderMap,
    deadline: tokio::time::Instant,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

/// Next SSE chunk, or `None` when the view must end (signed out, too old,
/// tracer gone). Authorization is checked again on every event and keepalive.
async fn next_chunk(live: &mut LiveView) -> Option<String> {
    let next = tokio::select! {
        received = live.rx.recv() => Some(received),
        _ = tokio::time::sleep(LIVE_KEEPALIVE) => None,
        _ = tokio::time::sleep_until(live.deadline) => return None,
    };
    if !live.state.authorizer.authorize(&live.headers) {
        return None;
    }
    match next {
        Some(Ok(event)) => Some(format!("data: {}\n\n", event.live_json())),
        Some(Err(broadcast::error::RecvError::Lagged(skipped))) => {
            Some(format!("event: lagged\ndata: {skipped}\n\n"))
        }
        Some(Err(broadcast::error::RecvError::Closed)) => None,
        None => Some(": keepalive\n\n".to_owned()),
    }
}

/// Server-Sent Events of new trace events. A signed-out or revoked session's
/// stream ends within [`LIVE_KEEPALIVE`]; every stream ends after
/// [`LIVE_MAX_AGE`] and at most [`LIVE_STREAMS`] run at once.
async fn live(State(state): State<Arc<TraceAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let Some(sender) = &state.live else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "live events unavailable" })),
        )
            .into_response();
    };
    let Ok(permit) = state.streams.clone().try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too many live views open" })),
        )
            .into_response();
    };
    let view = LiveView {
        rx: sender.subscribe(),
        state: state.clone(),
        headers,
        deadline: tokio::time::Instant::now() + LIVE_MAX_AGE,
        _permit: permit,
    };
    let stream = futures_util::stream::unfold(view, |mut view| async move {
        let chunk = next_chunk(&mut view).await?;
        Some((Ok::<_, std::convert::Infallible>(chunk), view))
    });
    (
        [
            (axum::http::header::CONTENT_TYPE, "text/event-stream"),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

#[derive(Default, Deserialize)]
struct TraceQuery {
    sender: Option<String>,
    recipient: Option<String>,
    message_id: Option<String>,
    /// SMTP client address.
    ip: Option<String>,
    /// Time range in Unix seconds; `from` replaces `days`.
    from: Option<i64>,
    to: Option<i64>,
    days: Option<i32>,
    limit: Option<i64>,
}

/// Trace rows by the filters of [`TraceQuery`] ($1 days, $2 sender, $3
/// recipient, $4 Message-ID, $5 limit, $6 domain scope, $7/$8 from/to,
/// $9 client, $11 retention), newest first or with $10 oldest first.
const TRACE_SEARCH: &str =
    "SELECT to_char(at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS at,
        direction, event, sender, recipients, subject, message_id, detail,
        host(client_ip) AS client_ip
     FROM rmail.message_trace
     WHERE at >= greatest(clock_timestamp() - make_interval(days => $11),
                          coalesce(to_timestamp($7), clock_timestamp() - make_interval(days => $1)))
       AND ($8::float8 IS NULL OR at < to_timestamp($8))
       AND ($2::text IS NULL OR lower(sender) = $2)
       AND ($3::text IS NULL OR recipients @> ARRAY[$3]::text[])
       AND ($4::text IS NULL OR message_id = $4)
       AND ($9::inet IS NULL OR client_ip = $9::inet)
       AND ($6::text[] IS NULL
            OR lower(substring(sender from '@([^@]+)$')) = ANY($6)
            OR EXISTS (SELECT 1 FROM unnest(recipients) r
                       WHERE lower(substring(r from '@([^@]+)$')) = ANY($6)))
     ORDER BY CASE WHEN $10 THEN at END, CASE WHEN $10 THEN id END, at DESC, id DESC
     LIMIT $5";

/// Rows matching `query` (domain admins: only their domains), newest first
/// or oldest first. `Err(true)` for an invalid filter, `Err(false)` when the
/// database fails.
async fn query_events(
    pool: &PgPool,
    headers: &HeaderMap,
    query: TraceQuery,
    oldest_first: bool,
) -> Result<Vec<serde_json::Value>, bool> {
    let scope = domain_scope(headers);
    let clean = |value: Option<String>| {
        value
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty() && v.len() <= 320)
    };
    let ip = match query.ip.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
        Some(ip) => Some(
            ip.parse::<std::net::IpAddr>()
                .map_err(|_| true)?
                .to_string(),
        ),
        None => None,
    };
    let rows = sqlx::query(TRACE_SEARCH)
        .bind(query.days.unwrap_or(7).clamp(1, RETENTION_DAYS))
        .bind(clean(query.sender))
        .bind(clean(query.recipient))
        .bind(
            query
                .message_id
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty()),
        )
        .bind(query.limit.unwrap_or(200).clamp(1, 1000))
        .bind(scope.clone())
        .bind(query.from.map(|v| v as f64))
        .bind(query.to.map(|v| v as f64))
        .bind(ip)
        .bind(oldest_first)
        .bind(RETENTION_DAYS)
        .fetch_all(pool)
        .await
        .map_err(|_| false)?;
    Ok(rows
        .iter()
        .map(|row| {
            let sender = row.get::<String, _>("sender");
            let mut recipients = row.get::<Vec<String>, _>("recipients");
            let mut detail = row.get::<String, _>("detail");
            let event = row.get::<String, _>("event");
            // Mail from outside: a domain admin sees only its own recipients.
            if let Some(scope) = &scope
                && !address_allowed(scope, &sender)
            {
                let before = recipients.len();
                recipients.retain(|r| address_allowed(scope, r));
                detail = scoped_detail(detail, recipients.len() < before);
            }
            json!({
                "at": row.get::<String, _>("at"),
                "direction": row.get::<String, _>("direction"),
                "why": why(&event, &detail),
                "event": event,
                "sender": sender,
                "recipients": recipients,
                "subject": row.get::<String, _>("subject"),
                "message_id": row.get::<String, _>("message_id"),
                "detail": detail,
                "client_ip": row.get::<Option<String>, _>("client_ip"),
            })
        })
        .collect())
}

fn trace_error(invalid: bool) -> Response {
    if invalid {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid filter" })),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "message trace unavailable" })),
        )
            .into_response()
    }
}

async fn search(
    State(state): State<Arc<TraceAdminState>>,
    headers: HeaderMap,
    Query(query): Query<TraceQuery>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    match query_events(&state.pool, &headers, query, false).await {
        Ok(events) => Json(json!({ "events": events })).into_response(),
        Err(invalid) => trace_error(invalid),
    }
}

#[derive(Deserialize)]
struct TimelineQuery {
    message_id: String,
}

/// Every event of one Message-ID over the retention, oldest first, with the
/// delivery state they add up to ([`message_outcome`]).
async fn timeline(
    State(state): State<Arc<TraceAdminState>>,
    headers: HeaderMap,
    Query(query): Query<TimelineQuery>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    // Refusals before DATA have no Message-ID: '' would match all of them.
    if query.message_id.trim().is_empty() {
        return trace_error(true);
    }
    let filter = TraceQuery {
        message_id: Some(query.message_id),
        days: Some(RETENTION_DAYS),
        limit: Some(200),
        ..TraceQuery::default()
    };
    let events = match query_events(&state.pool, &headers, filter, true).await {
        Ok(events) => events,
        Err(invalid) => return trace_error(invalid),
    };
    let steps: Vec<(String, String, String)> = events
        .iter()
        .map(|e| {
            let text = |key: &str| e[key].as_str().unwrap_or_default().to_owned();
            (text("at"), text("event"), text("detail"))
        })
        .collect();
    let mut outcome = message_outcome(&steps);
    let per_recipient: Vec<(String, Vec<String>)> = events
        .iter()
        .map(|e| {
            let recipients = e["recipients"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .filter_map(|r| r.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            (
                e["event"].as_str().unwrap_or_default().to_owned(),
                recipients,
            )
        })
        .collect();
    if let Some((state, done)) = recipient_state(&per_recipient) {
        outcome["state"] = json!(state);
        outcome["done"] = json!(done);
    }
    outcome["events"] = serde_json::Value::Array(events);
    Json(outcome).into_response()
}

/// Delivery state of a message from its trace events (oldest first): the
/// last event decides, a delivery event's detail is `status (via host)`.
pub fn message_outcome(events: &[(String, String, String)]) -> serde_json::Value {
    let last = events.last();
    let state = match last.map(|(_, event, _)| event.as_str()) {
        None => "pending",
        Some("sent") => "queued",
        Some("deferred") => "deferred",
        Some("delivered") => "delivered",
        Some("bounced" | "rejected") => "failed",
        Some("quarantined") => "quarantined",
        Some(_) => "queued",
    };
    let detail = last
        .map(|(_, _, detail)| detail.as_str())
        .unwrap_or_default();
    let (response, host) = match detail
        .strip_suffix(')')
        .and_then(|d| d.rsplit_once(" (via "))
    {
        Some((response, host)) => (response, Some(host)),
        None => (detail, None),
    };
    json!({
        "state": state,
        "done": matches!(state, "delivered" | "failed"),
        "host": host,
        "response": response,
        // The queue does not record whether a delivery used TLS.
        "tls": null,
        "events": events.iter().map(|(at, event, detail)| json!({ "at": at, "event": event, "detail": detail })).collect::<Vec<_>>(),
    })
}

/// The state over every recipient named in `events` ((event, recipients),
/// oldest first): done only when each has a final event (delivered, bounced,
/// rejected); `partial` while some are still open or when they ended
/// differently. `None` when no event names a recipient finally.
fn recipient_state(events: &[(String, Vec<String>)]) -> Option<(&'static str, bool)> {
    let mut last: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    for (event, recipients) in events {
        for recipient in recipients {
            // A later attempt (deferred, then delivered) replaces an earlier one.
            last.insert(recipient.as_str(), event.as_str());
        }
    }
    let delivered = last.values().filter(|e| **e == "delivered").count();
    let failed = last
        .values()
        .filter(|e| matches!(**e, "bounced" | "rejected"))
        .count();
    if delivered + failed == 0 {
        return None;
    }
    let done = delivered + failed == last.len();
    let state = match (done, delivered, failed) {
        (true, _, 0) => "delivered",
        (true, 0, _) => "failed",
        _ => "partial",
    };
    Some((state, done))
}

/// Plain-English reason for a trace row, from the server reply in its
/// detail; empty when there is nothing to explain.
pub fn why(event: &str, detail: &str) -> &'static str {
    let has = |needle: &str| detail.contains(needle);
    let lower = detail.to_ascii_lowercase();
    match event {
        "quarantined" => return "Held in the quarantine as suspected spam or by a mail rule.",
        "deferred" => {
            return "The receiving server did not take it yet; the queue retries until it expires.";
        }
        "bounced" => return "The receiving server refused it for good; the sender got a bounce.",
        "rejected" => {}
        _ => return "",
    }
    if has("rejections suppressed") {
        "Many refusals from this client within one minute (a dictionary attack or a broken sender); they were counted, not logged one by one."
    } else if has("virus found") {
        "A virus was found in the message."
    } else if has("Greylisted") {
        "Greylisted: first mail from this sender. Real mail servers retry within minutes."
    } else if has("Relay access denied") {
        "The recipient's domain is not hosted here, and this sender may not relay through us."
    } else if has("Invalid SRS") || has("Recipient address rejected") {
        "A bounce to a forwarding (SRS) address that is invalid, expired or not a bounce."
    } else if has(" 5.1.1 ") || has("No such user") {
        "The recipient address does not exist here."
    } else if has(" 5.1.2 ") || has("Domain is disabled") {
        "The recipient's domain is disabled."
    } else if has(" 5.2.1 ") || has("Mailbox is disabled") {
        "The recipient's mailbox is disabled."
    } else if has("Mailbox full") || has(" 4.2.2 ") || has(" 5.2.2 ") {
        "The recipient's mailbox is full."
    } else if has("Too many recipients") {
        "Too many recipients in one message; the sender should send the rest separately."
    } else if has(" 5.1.3 ") {
        "The recipient address is malformed."
    } else if has("Rejected by local policy") {
        "Blocked by an administrator's block list."
    } else if has("listed at") {
        "The sending server's address is on a public block list (DNSBL)."
    } else if has("Too many errors from your address") {
        "The sending server made too many errors and is paused for a while."
    } else if has("DMARC") {
        "The sender's domain asks receivers (DMARC) to refuse mail that fails its authentication checks."
    } else if lower.contains("spam") && !lower.contains("unavailable") {
        "Refused as spam."
    } else if has("Authentication required") || has(" 5.7.0 ") {
        "The sender must sign in to send through this server."
    } else if has(" 4.") || lower.contains("unavailable") || lower.contains("try again") {
        "A temporary problem; the sending server retries later."
    } else {
        "Refused; see the server reply."
    }
}

#[derive(Deserialize)]
struct TopQuery {
    days: Option<i32>,
    hours: Option<i32>,
}

/// Dashboard aggregates over the last `$1` hours, ten rows each: senders,
/// recipients, client addresses, sender domains, recipient domains.
const TOP_QUERIES: [&str; 5] = [
    "SELECT lower(sender), count(*) FROM rmail.message_trace
     WHERE at >= clock_timestamp() - make_interval(hours => $1)
       AND event IN ('received', 'sent') AND sender <> '<>'
     GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10",
    "SELECT r, count(*) FROM rmail.message_trace, unnest(recipients) AS r
     WHERE at >= clock_timestamp() - make_interval(hours => $1)
       AND event IN ('received', 'sent')
     GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10",
    "SELECT host(client_ip), count(*) FROM rmail.message_trace
     WHERE at >= clock_timestamp() - make_interval(hours => $1)
       AND client_ip IS NOT NULL
     GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10",
    "SELECT lower(substring(sender from '@([^@]+)$')), count(*) FROM rmail.message_trace
     WHERE at >= clock_timestamp() - make_interval(hours => $1)
       AND event IN ('received', 'sent') AND sender ~ '@[^@]+$'
     GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10",
    "SELECT lower(substring(r from '@([^@]+)$')), count(*) FROM rmail.message_trace, unnest(recipients) AS r
     WHERE at >= clock_timestamp() - make_interval(hours => $1)
       AND event IN ('received', 'sent') AND r ~ '@[^@]+$'
     GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10",
];

/// Inbound messages accepted (not rejected) and outbound messages sent per
/// UTC hour, the last 24 hours with empty hours as 0. The buckets are UTC
/// `timestamp` values, so the session time zone (half-hour offsets, DST)
/// cannot shift them.
const TRAFFIC_HOURLY: &str = "SELECT to_char(g.h, 'YYYY-MM-DD\"T\"HH24\":00Z\"'),
        count(t.id) FILTER (WHERE t.direction = 'inbound' AND t.event <> 'rejected'),
        count(t.id) FILTER (WHERE t.direction = 'outbound' AND t.event = 'sent')
     FROM generate_series(date_trunc('hour', to_timestamp($1) AT TIME ZONE 'UTC') - interval '23 hours',
                          date_trunc('hour', to_timestamp($1) AT TIME ZONE 'UTC'), interval '1 hour') AS g(h)
     LEFT JOIN rmail.message_trace t
       ON t.at >= g.h AT TIME ZONE 'UTC' AND t.at < (g.h + interval '1 hour') AT TIME ZONE 'UTC'
     GROUP BY g.h ORDER BY g.h";

/// Per UTC day over the retention: accepted in, sent out, and of all inbound
/// attempts the rejected (any reason, MAIL time included), virus (ClamAV's
/// "virus found" reply) and quarantined ones.
const TRAFFIC_DAILY: &str = "SELECT to_char(g.d, 'YYYY-MM-DD'),
        count(t.id) FILTER (WHERE t.direction = 'inbound' AND t.event <> 'rejected'),
        count(t.id) FILTER (WHERE t.direction = 'outbound' AND t.event = 'sent'),
        count(t.id) FILTER (WHERE t.direction = 'inbound'),
        count(t.id) FILTER (WHERE t.direction = 'inbound' AND t.event = 'rejected'),
        count(t.id) FILTER (WHERE t.direction = 'inbound' AND t.event = 'rejected'
                            AND t.detail LIKE '%virus found%'),
        count(t.id) FILTER (WHERE t.direction = 'inbound' AND t.event = 'quarantined')
     FROM generate_series(date_trunc('day', to_timestamp($1) AT TIME ZONE 'UTC') - interval '29 days',
                          date_trunc('day', to_timestamp($1) AT TIME ZONE 'UTC'), interval '1 day') AS g(d)
     LEFT JOIN rmail.message_trace t
       ON t.at >= g.d AT TIME ZONE 'UTC' AND t.at < (g.d + interval '1 day') AT TIME ZONE 'UTC'
     GROUP BY g.d ORDER BY g.d";

type DailyRow = (String, i64, i64, i64, i64, i64, i64);

/// Messages in and out per hour (24 h) and per day (30 days), with the daily
/// rejected / virus / quarantined counts. Junk is not in the trace.
async fn traffic(State(state): State<Arc<TraceAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    // One reference time for both series and one snapshot for both counts.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64());
    let counts = async {
        let mut tx = state.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let hourly = sqlx::query_as::<_, (String, i64, i64)>(TRAFFIC_HOURLY)
            .bind(now)
            .fetch_all(&mut *tx)
            .await?;
        let daily = sqlx::query_as::<_, DailyRow>(TRAFFIC_DAILY)
            .bind(now)
            .fetch_all(&mut *tx)
            .await?;
        Ok::<_, sqlx::Error>((hourly, daily))
    };
    let Ok((hourly, daily)) = counts.await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "message trace unavailable" })),
        )
            .into_response();
    };
    Json(json!({
        "hourly": hourly.into_iter().map(|(at, inbound, outbound)| {
            json!({ "at": at, "in": inbound, "out": outbound })
        }).collect::<Vec<_>>(),
        "daily": daily.into_iter().map(|(day, inbound, outbound, attempts, rejected, virus, quarantined)| {
            json!({
                "day": day, "in": inbound, "out": outbound, "inbound": attempts,
                "rejected": rejected, "virus": virus, "quarantined": quarantined,
            })
        }).collect::<Vec<_>>(),
    }))
    .into_response()
}

/// Window in hours: `hours` wins over `days`; bounded by the retention.
fn top_hours(days: Option<i32>, hours: Option<i32>) -> i32 {
    hours
        .unwrap_or_else(|| days.unwrap_or(7).saturating_mul(24))
        .clamp(1, RETENTION_DAYS * 24)
}

/// Ten busiest senders, recipients and SMTP client addresses.
async fn top(
    State(state): State<Arc<TraceAdminState>>,
    headers: HeaderMap,
    Query(query): Query<TopQuery>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let hours = top_hours(query.days, query.hours);
    let mut lists = Vec::with_capacity(TOP_QUERIES.len());
    for sql in TOP_QUERIES {
        let Ok(rows) = sqlx::query_as::<_, (String, i64)>(sql)
            .bind(hours)
            .fetch_all(&state.pool)
            .await
        else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "message trace unavailable" })),
            )
                .into_response();
        };
        lists.push(
            rows.into_iter()
                .map(|(address, count)| json!({ "address": address, "messages": count }))
                .collect::<Vec<_>>(),
        );
    }
    Json(json!({
        "days": (hours + 23) / 24,
        "hours": hours,
        "senders": lists[0],
        "recipients": lists[1],
        "clients": lists[2],
        "sender_domains": lists[3],
        "recipient_domains": lists[4],
    }))
    .into_response()
}

/// The detail text (a server reply) can name any recipient of the message, so
/// a domain admin does not see it once other domains' recipients were hidden.
fn scoped_detail(detail: String, trimmed: bool) -> String {
    if trimmed {
        "hidden: the message also went to other domains".to_owned()
    } else {
        detail
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_are_capped_per_client_and_minute_with_one_summary() {
        let mut cap = RejectCap::default();
        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let b: std::net::IpAddr = "192.0.2.2".parse().unwrap();
        let stored = (0..50).filter(|_| cap.admit(Some(a), 7)).count();
        assert_eq!(stored, REJECTS_PER_MINUTE as usize);
        // Another client has its own budget.
        assert!(cap.admit(Some(b), 7));
        // Still minute 7: nothing has ended yet.
        assert!(cap.take_ended(7).is_empty());
        // A client that went quiet still gets its summary once the minute ends.
        assert_eq!(cap.take_ended(8), vec![(Some(a), 30)]);
        assert!(cap.clients.is_empty(), "ended clients are forgotten");
        // A client that comes back in a later minute: its old count is kept.
        for _ in 0..25 {
            cap.admit(Some(a), 9);
        }
        assert!(cap.admit(Some(a), 10), "a new minute, a new budget");
        assert_eq!(cap.take_ended(10), vec![(Some(a), 5)]);
        let row = suppressed_event(Some(a), 5);
        assert!(row.detail.starts_with("5 more rejections suppressed"));
        assert_eq!(row.client_ip, Some(a));
        assert!(why(row.event, &row.detail).contains("dictionary attack"));
    }

    #[test]
    fn the_cap_stays_bounded_when_many_clients_refuse() {
        let mut cap = RejectCap::default();
        for n in 0..(REJECT_CLIENTS as u32 + 100) {
            cap.admit(Some(std::net::IpAddr::from(n.to_be_bytes())), 1);
        }
        // Past the bound new addresses share the `None` counter.
        assert!(cap.clients.len() <= REJECT_CLIENTS + 1);
        assert!(cap.clients.contains_key(&None));
    }

    #[test]
    fn why_explains_common_refusals_in_plain_english() {
        let rcpt = |reply: &str| why("rejected", &format!("at RCPT from 192.0.2.1: {reply}"));
        assert!(rcpt("550 5.1.1 No such user here").contains("does not exist"));
        assert!(rcpt("550 5.7.1 Relay access denied").contains("not hosted here"));
        assert!(rcpt("452 4.2.2 Mailbox full").contains("full"));
        assert!(rcpt("550 5.2.1 Mailbox is disabled").contains("disabled"));
        assert!(
            rcpt("451 4.7.1 Greylisted, please try again in 300 seconds").contains("Greylisted")
        );
        assert!(rcpt("452 4.5.3 Too many recipients").contains("Too many recipients"));
        assert!(rcpt("451 4.3.0 Recipient lookup unavailable").contains("temporary"));
        assert!(rcpt("550 5.7.1 Rejected: client address listed at zen.example").contains("DNSBL"));
        assert!(why("rejected", "554 5.7.1 Message rejected: virus found").contains("virus"));
        assert!(why("rejected", "554 5.7.1 Message rejected as spam").contains("spam"));
        assert_eq!(why("received", ""), "");
        assert!(why("deferred", "451 later (via mx.example)").contains("retries"));
    }

    #[test]
    fn the_timeline_state_follows_the_last_event() {
        let ev = |event: &str, detail: &str| ("t".to_owned(), event.to_owned(), detail.to_owned());
        assert_eq!(message_outcome(&[])["state"], "pending");
        let steps = [
            ev("received", ""),
            ev("deferred", "451 4.7.1 later (via mx1.example)"),
            ev("deferred", "451 4.7.1 later (via mx1.example)"),
            ev("delivered", "250 2.0.0 ok (via mx2.example)"),
        ];
        let outcome = message_outcome(&steps);
        assert_eq!(outcome["state"], "delivered");
        assert_eq!(outcome["done"], true);
        assert_eq!(outcome["host"], "mx2.example");
        // Every attempt stays on the timeline, in order.
        assert_eq!(outcome["events"].as_array().unwrap().len(), 4);
        assert_eq!(outcome["events"][1]["event"], "deferred");
        assert_eq!(
            message_outcome(&[ev("received", ""), ev("quarantined", "")])["state"],
            "quarantined"
        );
        assert_eq!(
            message_outcome(&[ev("bounced", "550 no")])["state"],
            "failed"
        );
    }

    #[test]
    fn the_timeline_is_done_only_when_every_recipient_ended() {
        let ev = |event: &str, recipients: &[&str]| {
            (
                event.to_owned(),
                recipients
                    .iter()
                    .map(|r| (*r).to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        let sent = ev("sent", &["a@x.test", "b@y.test"]);
        assert_eq!(recipient_state(std::slice::from_ref(&sent)), None);
        // One recipient delivered, the other still deferred: partial, not done.
        let mut steps = vec![
            sent,
            ev("delivered", &["a@x.test"]),
            ev("deferred", &["b@y.test"]),
        ];
        assert_eq!(recipient_state(&steps), Some(("partial", false)));
        // The deferred one bounces: done, but not all delivered.
        steps.push(ev("bounced", &["b@y.test"]));
        assert_eq!(recipient_state(&steps), Some(("partial", true)));
        // A later successful attempt replaces the earlier deferral.
        steps.pop();
        steps.push(ev("delivered", &["b@y.test"]));
        assert_eq!(recipient_state(&steps), Some(("delivered", true)));
        assert_eq!(
            recipient_state(&[ev("bounced", &["a@x.test"])]),
            Some(("failed", true))
        );
    }

    #[tokio::test]
    async fn the_timeline_needs_authorization_and_a_message_id() {
        use tower::ServiceExt;
        let allowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let state = Arc::new(TraceAdminState::new(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://rmail_app:unused@127.0.0.1:1/rmail")
                .unwrap(),
            Arc::new(Toggle(allowed.clone())),
        ));
        let get = |uri: &str| {
            axum::http::Request::get(uri)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        let uri = "/api/v1/admin/trace/timeline?message_id=%3Ca%40b%3E";
        let response = state.clone().router().oneshot(get(uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        allowed.store(true, Ordering::SeqCst);
        let empty = "/api/v1/admin/trace/timeline?message_id=%20";
        let response = state.clone().router().oneshot(get(empty)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bad_ip = "/api/v1/admin/trace?ip=not-an-ip";
        let response = state.clone().router().oneshot(get(bad_ip)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn detail_is_hidden_when_other_domains_were_trimmed() {
        let reply = "550 5.1.1 <x@other.test>: no such user".to_owned();
        assert_eq!(scoped_detail(reply.clone(), false), reply);
        assert!(!scoped_detail(reply, true).contains("other.test"));
    }

    #[test]
    fn the_subjects_setting_accepts_true_false_one_and_zero() {
        assert_eq!(subjects_setting(None), Ok(true));
        assert_eq!(subjects_setting(Some("1")), Ok(true));
        assert_eq!(subjects_setting(Some("true")), Ok(true));
        assert_eq!(subjects_setting(Some("0")), Ok(false));
        assert_eq!(subjects_setting(Some("false")), Ok(false));
        assert!(subjects_setting(Some("maybe")).is_err());
    }

    #[test]
    fn subjects_are_dropped_when_the_privacy_setting_is_on() {
        let (tx, mut rx) = mpsc::channel(4);
        let tracer = Tracer {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
            log_subjects: true,
            live: broadcast::channel(1).0,
            rejects: Arc::default(),
        };
        let event = || {
            Event::about(
                Direction::Inbound,
                "delivered",
                None,
                &[],
                b"Subject: private\r\n\r\nx\r\n",
                "",
            )
        };
        tracer.record(event());
        assert_eq!(rx.try_recv().unwrap().subject, "private");
        tracer.without_subjects().record(event());
        let stored = rx.try_recv().unwrap();
        assert_eq!(stored.subject, "");
        assert_eq!(stored.event, "delivered");
    }

    #[test]
    fn events_take_metadata_only_and_are_bounded() {
        let message =
            b"Subject: =?UTF-8?Q?Gr=C3=BC=C3=9Fe?=\r\nMessage-ID: <a@b>\r\n\r\nsecret body\r\n";
        let event = Event::about(
            Direction::Inbound,
            "received",
            Some("a@example.org"),
            &["Bob@Example.TEST".into()],
            message,
            &"x".repeat(2000),
        );
        assert_eq!(event.subject, "Grüße");
        assert_eq!(event.message_id, "<a@b>");
        assert_eq!(event.recipients, vec!["bob@example.test".to_owned()]);
        assert_eq!(event.detail.len(), MAX_FIELD);
        assert!(!format!("{event:?}").contains("secret body"));
    }

    #[test]
    fn a_full_queue_drops_events_not_callers() {
        let (tx, _rx) = mpsc::channel(1);
        let tracer = Tracer {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
            log_subjects: true,
            live: broadcast::channel(1).0,
            rejects: Arc::default(),
        };
        let event = Event::about(Direction::Outbound, "sent", None, &[], b"\r\n", "");
        tracer.record(event.clone());
        tracer.record(event);
        assert_eq!(tracer.dropped.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn top_queries_are_bounded_aggregates_over_the_window() {
        for sql in TOP_QUERIES {
            assert!(sql.contains("make_interval(hours => $1)"), "{sql}");
            assert!(sql.contains("GROUP BY 1"), "{sql}");
            assert!(sql.trim_end().ends_with("LIMIT 10"), "{sql}");
        }
        assert!(TOP_QUERIES[2].contains("client_ip IS NOT NULL"));
        assert_eq!(top_hours(None, None), 7 * 24);
        assert_eq!(top_hours(None, Some(24)), 24);
        assert_eq!(top_hours(Some(1), Some(0)), 1);
        assert_eq!(top_hours(Some(i32::MAX), None), RETENTION_DAYS * 24);
        // Domain lists only count rows with a domain (no NULL group).
        assert!(TOP_QUERIES[3].contains("sender ~ '@[^@]+$'"));
        assert!(TOP_QUERIES[4].contains("r ~ '@[^@]+$'"));
    }

    #[test]
    fn traffic_queries_fill_every_bucket_and_match_the_virus_reply() {
        assert!(TRAFFIC_HOURLY.contains("interval '23 hours'"));
        for sql in [TRAFFIC_HOURLY, TRAFFIC_DAILY] {
            // Both bounds of each series come from the one bound reference time.
            assert_eq!(sql.matches("to_timestamp($1)").count(), 2, "{sql}");
            assert!(!sql.contains("clock_timestamp"), "{sql}");
        }
        assert!(TRAFFIC_DAILY.contains(&format!("interval '{} days'", RETENTION_DAYS - 1)));
        for sql in [TRAFFIC_HOURLY, TRAFFIC_DAILY] {
            assert!(
                sql.contains("generate_series") && sql.contains("LEFT JOIN"),
                "{sql}"
            );
        }
        // The pattern must match the reply ClamAV rejections are traced with.
        assert!("554 5.7.1 Message rejected: virus found".contains("virus found"));
        assert!(TRAFFIC_DAILY.contains("LIKE '%virus found%'"));
    }

    #[tokio::test]
    async fn traffic_and_top_need_authorization() {
        use tower::ServiceExt;
        let state = Arc::new(TraceAdminState::new(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://rmail_app:unused@127.0.0.1:1/rmail")
                .unwrap(),
            Arc::new(Toggle(Arc::new(std::sync::atomic::AtomicBool::new(false)))),
        ));
        for uri in [
            "/api/v1/admin/trace/traffic",
            "/api/v1/admin/trace/top?hours=24",
        ] {
            let request = axum::http::Request::get(uri)
                .body(axum::body::Body::empty())
                .unwrap();
            let response = state.clone().router().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
        }
    }

    struct Toggle(Arc<std::sync::atomic::AtomicBool>);

    impl AdminAuthorizer for Toggle {
        fn authorize(&self, _headers: &HeaderMap) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn live_events_need_authorization_and_end_when_it_is_revoked() {
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let allowed = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (tracer, _writer) = channel(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://rmail_app:unused@127.0.0.1:1/rmail")
                .unwrap(),
        );
        let state = Arc::new(
            TraceAdminState::new(
                sqlx::postgres::PgPoolOptions::new()
                    .connect_lazy("postgres://rmail_app:unused@127.0.0.1:1/rmail")
                    .unwrap(),
                Arc::new(Toggle(allowed.clone())),
            )
            .with_live(&tracer),
        );
        let request = || {
            axum::http::Request::get("/api/v1/admin/trace/live")
                .body(axum::body::Body::empty())
                .unwrap()
        };
        allowed.store(false, Ordering::SeqCst);
        let refused = state.clone().router().oneshot(request()).await.unwrap();
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

        allowed.store(true, Ordering::SeqCst);
        let response = state.clone().router().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[axum::http::header::CONTENT_TYPE],
            "text/event-stream"
        );
        let mut body = response.into_body();
        let event = |sender: &str| {
            Event::about(
                Direction::Inbound,
                "received",
                Some(sender),
                &[],
                b"\r\n",
                "",
            )
            .with_client(Some("192.0.2.9".parse().unwrap()))
        };
        tracer.record(event("first@example.org"));
        let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
        let text = String::from_utf8(frame.to_vec()).unwrap();
        assert!(text.starts_with("data: "), "{text}");
        assert!(text.contains("first@example.org") && text.contains("192.0.2.9"));

        // Signed out: the next event closes the stream without being sent.
        allowed.store(false, Ordering::SeqCst);
        tracer.record(event("second@example.org"));
        let rest = body.collect().await.unwrap().to_bytes();
        assert!(rest.is_empty(), "{rest:?}");
    }
}
