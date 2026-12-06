//! Admin API for the spam score tiers (`rmail.antispam_settings`).
//!
//! ```text
//! GET /api/v1/admin/antispam   {"tag_score":4.0,"junk_score":6.0,"quarantine_score":null,"reject_score":15.0}
//! PUT /api/v1/admin/antispam   same body; tiers must be ordered and finite
//! GET /api/v1/admin/antispam/observed  recent observe-mode verdicts (in memory)
//! GET /api/v1/admin/antispam/bayes     rspamd controller statistics (Bayes)
//! ```

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;
use crate::spam_policy::{SpamSettings, SpamThresholds};

type Client = Option<axum::Extension<crate::http_guard::ClientAddr>>;

fn client_ip(client: Client) -> Option<std::net::IpAddr> {
    client.map(|axum::Extension(crate::http_guard::ClientAddr(ip))| ip)
}

pub struct SpamAdminState {
    settings: Arc<SpamSettings>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    filter: Option<crate::mx::ContentFilter>,
    /// rspamd controller client and password, for `/antispam/bayes`.
    controller: Option<(crate::rspamd::RspamdClient, Option<String>)>,
}

/// Recent observe-mode verdicts kept in memory (no message content).
const MAX_OBSERVED: usize = 500;

static OBSERVED: Mutex<VecDeque<Observed>> = Mutex::new(VecDeque::new());

/// One observe-mode verdict: envelope, subject, label and scores only.
#[derive(Clone, Debug, Serialize)]
pub struct Observed {
    pub at_ms: u64,
    pub sender: String,
    pub recipient: String,
    pub recipients: usize,
    pub subject: String,
    pub label: &'static str,
    pub spam: Option<f32>,
    pub phishing: Option<f32>,
    pub risk: Option<f32>,
    pub llm_risk: Option<u8>,
    pub elapsed_ms: u64,
}

fn bounded(value: &str, max: usize) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

/// Remember one observe-mode verdict for the admin review page. The subject
/// is left out when `MESSAGE_TRACE_SUBJECTS` is `false` or `0` (the privacy setting).
pub fn record_observed(
    label: &'static str,
    outcome: &crate::antispam::AntispamOutcome,
    sender: Option<&str>,
    recipients: &[&str],
    message: &[u8],
) {
    static SUBJECTS: OnceLock<bool> = OnceLock::new();
    let subjects = *SUBJECTS.get_or_init(|| {
        // Invalid values already stop the server at startup.
        crate::message_trace::subjects_setting(
            std::env::var("MESSAGE_TRACE_SUBJECTS").ok().as_deref(),
        )
        .unwrap_or(true)
    });
    let subject = if subjects {
        let fields = crate::mime::header_fields(crate::mime::split(message).0);
        crate::mime::header(&fields, "subject")
            .map(|s| bounded(&crate::mime::decode_words(s), 200))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let evidence = &outcome.evidence;
    let entry = Observed {
        at_ms: crate::failure_throttle::now_ms(),
        sender: bounded(sender.unwrap_or(""), 320),
        recipient: bounded(recipients.first().copied().unwrap_or(""), 320),
        recipients: recipients.len(),
        subject,
        label,
        spam: evidence.classifier.as_ref().map(|c| c.spam),
        phishing: evidence.classifier.as_ref().map(|c| c.phishing),
        risk: evidence.classifier.as_ref().map(|c| c.risk),
        llm_risk: evidence.llm.as_ref().map(|l| l.risk),
        elapsed_ms: evidence.elapsed_ms,
    };
    let mut ring = OBSERVED.lock().unwrap_or_else(|p| p.into_inner());
    if ring.len() >= MAX_OBSERVED {
        ring.pop_front();
    }
    ring.push_back(entry);
}

impl SpamAdminState {
    pub fn new(
        settings: Arc<SpamSettings>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Self {
        Self {
            settings,
            authorizer,
            filter: None,
            controller: None,
        }
    }

    /// Report rspamd's Bayes statistics at `GET /api/v1/admin/antispam/bayes`.
    pub fn with_controller(
        mut self,
        controller: Option<(crate::rspamd::RspamdClient, Option<String>)>,
    ) -> Self {
        self.controller = controller;
        self
    }

    /// Report the scanners' live state at `GET /api/v1/admin/antispam/scanners`.
    pub fn with_filter(mut self, filter: crate::mx::ContentFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/antispam", get(show).put(update))
            .route("/api/v1/admin/antispam/scanners", get(scanners))
            .route("/api/v1/admin/antispam/observed", get(observed))
            .route("/api/v1/admin/antispam/bayes", get(bayes))
            .route(
                "/api/v1/admin/antispam/domains",
                get(show_domains).put(update_domains),
            )
            .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
            .with_state(self)
    }
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn show(State(state): State<Arc<SpamAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    match crate::spam_policy::load(state.settings.pool()).await {
        Ok(thresholds) => Json(thresholds).into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable"),
    }
}

/// Per-domain score tiers: `{"example.com": {tag_score, junk_score,
/// quarantine_score, reject_score}}`; domains left out use the base tiers.
async fn show_domains(State(state): State<Arc<SpamAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    state.settings.invalidate();
    Json(json!({ "domains": state.settings.overrides().await })).into_response()
}

async fn update_domains(
    State(state): State<Arc<SpamAdminState>>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<std::collections::HashMap<String, crate::spam_policy::SpamThresholds>>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if request.len() > 500 {
        return reply(StatusCode::BAD_REQUEST, "too many domains");
    }
    let mut domains = std::collections::HashMap::new();
    for (domain, tiers) in request {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let domain_ok = !domain.is_empty()
            && domain.len() <= 253
            && domain.contains('.')
            && domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !domain_ok || !tiers.is_valid() {
            return reply(StatusCode::BAD_REQUEST, "invalid domain or score tiers");
        }
        domains.insert(domain, tiers);
    }
    let Ok(value) = serde_json::to_value(&domains) else {
        return reply(StatusCode::BAD_REQUEST, "invalid score tiers");
    };
    let saved = sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(crate::spam_policy::DOMAIN_OVERRIDES_KEY)
    .bind(value)
    .execute(state.settings.pool())
    .await;
    match saved {
        Ok(_) => {
            state.settings.invalidate();
            crate::admin_audit::record_global(
                &headers,
                client_ip(client),
                "antispam.domains",
                crate::spam_policy::DOMAIN_OVERRIDES_KEY,
                json!({ "domains": domains }),
            )
            .await;
            Json(json!({ "domains": domains })).into_response()
        }
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable"),
    }
}

async fn scanners(State(state): State<Arc<SpamAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    match &state.filter {
        Some(filter) => Json(filter.status().await).into_response(),
        None => Json(serde_json::json!({
            "rspamd": { "configured": false },
            "clamav": { "configured": false },
            "classifier": { "configured": false },
        }))
        .into_response(),
    }
}

/// Newest first, with the classifier's live spam/phishing thresholds.
async fn observed(State(state): State<Arc<SpamAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let entries: Vec<Observed> = OBSERVED
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .rev()
        .cloned()
        .collect();
    let thresholds = state
        .filter
        .as_ref()
        .and_then(|filter| filter.classifier_thresholds())
        .map(|(t, observe)| json!({ "spam": t.spam, "phishing": t.phishing, "observe": observe }));
    Json(json!({ "limit": MAX_OBSERVED, "thresholds": thresholds, "entries": entries }))
        .into_response()
}

/// The parts of rspamd's `/stat` the admin center shows: scan and learn
/// counts and the Bayes statfiles. `{"available": false}` without rspamd.
fn bayes_summary(raw: &[u8]) -> Option<serde_json::Value> {
    let stat: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let number = |key: &str| stat.get(key).and_then(serde_json::Value::as_u64);
    let statfiles: Vec<serde_json::Value> = stat
        .get("statfiles")
        .and_then(serde_json::Value::as_array)
        .map(|files| {
            files
                .iter()
                .take(50)
                .map(|file| {
                    json!({
                        "symbol": file.get("symbol").and_then(serde_json::Value::as_str),
                        "type": file.get("type").and_then(serde_json::Value::as_str),
                        "revision": file.get("revision").and_then(serde_json::Value::as_u64),
                        "users": file.get("users").and_then(serde_json::Value::as_u64),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(json!({
        "available": true,
        "scanned": number("scanned"),
        "learned": number("learned"),
        "statfiles": statfiles,
    }))
}

async fn bayes(State(state): State<Arc<SpamAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some((client, password)) = &state.controller else {
        return Json(json!({ "available": false, "reason": "rspamd is not configured" }))
            .into_response();
    };
    match client.stat(password.as_deref()).await {
        Ok(raw) => match bayes_summary(&raw) {
            Some(summary) => Json(summary).into_response(),
            None => {
                Json(json!({ "available": false, "reason": "unexpected answer" })).into_response()
            }
        },
        Err(_) => {
            Json(json!({ "available": false, "reason": "controller unreachable" })).into_response()
        }
    }
}

async fn update(
    State(state): State<Arc<SpamAdminState>>,
    headers: HeaderMap,
    client: Client,
    Json(thresholds): Json<SpamThresholds>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !thresholds.is_valid() {
        return reply(
            StatusCode::BAD_REQUEST,
            "scores must be finite, between -100 and 1000, and tag <= junk <= quarantine <= reject",
        );
    }
    let result = sqlx::query(
        "UPDATE rmail.antispam_settings SET tag_score=$1, junk_score=$2, reject_score=$3, \
         quarantine_score=$4, updated_at=clock_timestamp() WHERE singleton",
    )
    .bind(thresholds.tag_score)
    .bind(thresholds.junk_score)
    .bind(thresholds.reject_score)
    .bind(thresholds.quarantine_score)
    .execute(state.settings.pool())
    .await;
    match result {
        Ok(_) => {
            state.settings.invalidate();
            crate::admin_audit::record_global(
                &headers,
                client_ip(client),
                "antispam.settings",
                "antispam",
                json!(thresholds),
            )
            .await;
            Json(thresholds).into_response()
        }
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_auth::StaticToken;
    use tower::ServiceExt;

    const TOKEN: &str = "rmail-admin-token-0123456789";

    fn state() -> SpamAdminState {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://rmail_app:unused@127.0.0.1:1/rmail")
            .unwrap();
        SpamAdminState::new(
            SpamSettings::new(pool),
            Arc::new(StaticToken::new(TOKEN).unwrap()),
        )
    }

    async fn get_json(app: &Router, uri: &str, token: bool) -> (StatusCode, serde_json::Value) {
        let mut request = axum::http::Request::builder().uri(uri);
        if token {
            request = request.header(axum::http::header::AUTHORIZATION, format!("Bearer {TOKEN}"));
        }
        let response = app
            .clone()
            .oneshot(request.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    #[tokio::test]
    async fn observed_and_bayes_need_a_token_and_answer() {
        let app = Arc::new(state()).router();
        for uri in [
            "/api/v1/admin/antispam/observed",
            "/api/v1/admin/antispam/bayes",
        ] {
            assert_eq!(get_json(&app, uri, false).await.0, StatusCode::UNAUTHORIZED);
        }
        OBSERVED.lock().unwrap().push_back(Observed {
            at_ms: 1,
            sender: "a@example.test".into(),
            recipient: "b@example.test".into(),
            recipients: 1,
            subject: "hello".into(),
            label: "spam",
            spam: Some(0.9),
            phishing: Some(0.1),
            risk: Some(0.9),
            llm_risk: None,
            elapsed_ms: 12,
        });
        let (status, body) = get_json(&app, "/api/v1/admin/antispam/observed", true).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            body["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["label"] == "spam" && e["subject"] == "hello")
        );
        let (status, body) = get_json(&app, "/api/v1/admin/antispam/bayes", true).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["available"], false);
    }

    #[tokio::test]
    async fn bayes_reads_the_controller_stat() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                let read = stream.read(&mut chunk).await.unwrap();
                assert!(read > 0);
                request.extend_from_slice(&chunk[..read]);
            }
            let body = r#"{"scanned":10,"learned":4,"statfiles":[{"symbol":"BAYES_SPAM","type":"redis","revision":3,"users":1,"size":0}]}"#;
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        let port = port.to_string();
        let controller = crate::spam_learn::controller_from_lookup(|key| match key {
            "RSPAMD_HOST" => Some("127.0.0.1".into()),
            "RSPAMD_CONTROLLER_PORT" => Some(port.clone()),
            "RSPAMD_PASSWORD" => Some("secret".into()),
            _ => None,
        })
        .unwrap();
        let app = Arc::new(state().with_controller(controller)).router();
        let (status, body) = get_json(&app, "/api/v1/admin/antispam/bayes", true).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["available"], true);
        assert_eq!(body["learned"], 4);
        assert_eq!(body["statfiles"][0]["symbol"], "BAYES_SPAM");
        assert_eq!(body["statfiles"][0]["revision"], 3);
        let request = server.await.unwrap();
        assert!(request.starts_with("GET /stat HTTP/1.1\r\n"));
        assert!(request.contains("\r\nPassword: secret\r\n"));
    }
}
