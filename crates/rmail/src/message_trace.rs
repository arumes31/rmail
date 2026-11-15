//! Message trace and delivery reports: a 30-day log of message events in
//! `rmail.message_trace` (migration 33). Mail paths only queue an event; one
//! background writer inserts them in batches, so a slow database never slows
//! SMTP. A full queue drops events (counted), never mail.
//!
//! ```text
//! GET /api/v1/admin/trace?sender=&recipient=&message_id=&days=7&limit=200
//! GET /api/v1/admin/trace/top?days=7        top senders and recipients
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
use tokio::sync::mpsc;

use crate::admin_auth::AdminAuthorizer;

const QUEUE: usize = 4096;
const BATCH: usize = 200;
const RETENTION_DAYS: i32 = 30;
const MAX_FIELD: usize = 500;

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
        }
    }
}

/// Cheap handle the mail paths use.
#[derive(Clone, Debug)]
pub struct Tracer {
    tx: mpsc::Sender<Event>,
    dropped: Arc<AtomicU64>,
    log_subjects: bool,
}

impl Tracer {
    pub fn record(&self, mut event: Event) {
        if !self.log_subjects {
            event.subject.clear();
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

/// Record when tracing is configured.
pub fn record(tracer: Option<&Tracer>, event: impl FnOnce() -> Event) {
    if let Some(tracer) = tracer {
        tracer.record(event());
    }
}

pub struct Writer {
    pool: PgPool,
    rx: mpsc::Receiver<Event>,
    dropped: Arc<AtomicU64>,
}

pub fn channel(pool: PgPool) -> (Tracer, Writer) {
    let (tx, rx) = mpsc::channel(QUEUE);
    let dropped = Arc::new(AtomicU64::new(0));
    (
        Tracer {
            tx,
            dropped: dropped.clone(),
            log_subjects: true,
        },
        Writer { pool, rx, dropped },
    )
}

impl Writer {
    /// Insert queued events in batches; purge old rows hourly.
    pub async fn run(
        mut self,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        let mut purge = tokio::time::interval(std::time::Duration::from_secs(3600));
        let mut batch = Vec::with_capacity(BATCH);
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        // Flush what is already queued, then stop.
                        while let Ok(event) = self.rx.try_recv() {
                            batch.push(event);
                        }
                        self.flush(&mut batch).await;
                        return Ok(());
                    }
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
        for event in batch.drain(..) {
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
            "INSERT INTO rmail.message_trace(direction,event,sender,recipients,subject,message_id,detail)
             SELECT d, e, s, CASE WHEN r = '' THEN '{}'::text[] ELSE string_to_array(r, ',') END, j, m, x
             FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[])
                AS t(d, e, s, r, j, m, x)",
        )
        .bind(&directions)
        .bind(&events)
        .bind(&senders)
        .bind(&recipients)
        .bind(&subjects)
        .bind(&ids)
        .bind(&details)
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
}

impl TraceAdminState {
    pub fn new(pool: PgPool, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Self {
        Self { pool, authorizer }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/trace", get(search))
            .route("/api/v1/admin/trace/top", get(top))
            .with_state(self)
    }
}

#[derive(Deserialize)]
struct TraceQuery {
    sender: Option<String>,
    recipient: Option<String>,
    message_id: Option<String>,
    days: Option<i32>,
    limit: Option<i64>,
}

async fn search(
    State(state): State<Arc<TraceAdminState>>,
    headers: HeaderMap,
    Query(query): Query<TraceQuery>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    let clean = |value: Option<String>| {
        value
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty() && v.len() <= 320)
    };
    let rows = sqlx::query(
        "SELECT to_char(at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS at,
                direction, event, sender, recipients, subject, message_id, detail
         FROM rmail.message_trace
         WHERE at >= clock_timestamp() - make_interval(days => $1)
           AND ($2::text IS NULL OR lower(sender) = $2)
           AND ($3::text IS NULL OR recipients @> ARRAY[$3]::text[])
           AND ($4::text IS NULL OR message_id = $4)
         ORDER BY at DESC, id DESC
         LIMIT $5",
    )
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
    .fetch_all(&state.pool)
    .await;
    match rows {
        Ok(rows) => {
            let events: Vec<serde_json::Value> = rows
                .iter()
                .map(|row| {
                    json!({
                        "at": row.get::<String, _>("at"),
                        "direction": row.get::<String, _>("direction"),
                        "event": row.get::<String, _>("event"),
                        "sender": row.get::<String, _>("sender"),
                        "recipients": row.get::<Vec<String>, _>("recipients"),
                        "subject": row.get::<String, _>("subject"),
                        "message_id": row.get::<String, _>("message_id"),
                        "detail": row.get::<String, _>("detail"),
                    })
                })
                .collect();
            Json(json!({ "events": events })).into_response()
        }
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "message trace unavailable" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct TopQuery {
    days: Option<i32>,
}

/// Ten busiest senders and recipients of received and sent mail.
async fn top(
    State(state): State<Arc<TraceAdminState>>,
    headers: HeaderMap,
    Query(query): Query<TopQuery>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    let days = query.days.unwrap_or(7).clamp(1, RETENTION_DAYS);
    let senders = sqlx::query_as::<_, (String, i64)>(
        "SELECT lower(sender), count(*) FROM rmail.message_trace
         WHERE at >= clock_timestamp() - make_interval(days => $1)
           AND event IN ('received', 'sent') AND sender <> '<>'
         GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10",
    )
    .bind(days)
    .fetch_all(&state.pool)
    .await;
    let recipients = sqlx::query_as::<_, (String, i64)>(
        "SELECT r, count(*) FROM rmail.message_trace, unnest(recipients) AS r
         WHERE at >= clock_timestamp() - make_interval(days => $1)
           AND event IN ('received', 'sent')
         GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10",
    )
    .bind(days)
    .fetch_all(&state.pool)
    .await;
    match (senders, recipients) {
        (Ok(senders), Ok(recipients)) => {
            let pairs = |rows: Vec<(String, i64)>| {
                rows.into_iter()
                    .map(|(address, count)| json!({ "address": address, "messages": count }))
                    .collect::<Vec<_>>()
            };
            Json(
                json!({ "days": days, "senders": pairs(senders), "recipients": pairs(recipients) }),
            )
            .into_response()
        }
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "message trace unavailable" })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects_are_dropped_when_the_privacy_setting_is_on() {
        let (tx, mut rx) = mpsc::channel(4);
        let tracer = Tracer {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
            log_subjects: true,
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
        };
        let event = Event::about(Direction::Outbound, "sent", None, &[], b"\r\n", "");
        tracer.record(event.clone());
        tracer.record(event);
        assert_eq!(tracer.dropped.load(Ordering::Relaxed), 1);
    }
}
