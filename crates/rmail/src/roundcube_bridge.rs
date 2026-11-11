//! Loopback-only Roundcube password-change bridge.
//!
//! Roundcube's `password` plugin can call a local HTTP endpoint instead of
//! touching the database. This module implements that endpoint with three hard
//! boundaries: the TCP peer must be loopback, a shared token must match in
//! constant time, and the request is bounded. The old password is verified and
//! the new one is written through injected seams — no SQL, shell or password
//! storage lives here.
//!
//! ```text
//! POST /internal/roundcube/password
//! Authorization: Bearer <token>
//! {"address":"alice@example.test","old_password":"...","new_password":"..."}
//! ```
//!
//! Every outcome is recorded as a bounded [`AuditEvent`] without passwords.
//! The router is only useful once a [`PasswordChanger`] exists; the current
//! identity projection is import-driven, so no production changer is wired yet.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

pub const MAX_ADDRESS_BYTES: usize = 320;
pub const MAX_PASSWORD_BYTES: usize = 256;
pub const MIN_TOKEN_BYTES: usize = 16;
pub const MAX_TOKEN_BYTES: usize = 512;
pub const MAX_AUDIT_EVENTS: usize = 1024;
pub const BODY_LIMIT_BYTES: usize = 16 * 1024;

pub type VerifyFuture<'a> = Pin<Box<dyn Future<Output = Result<bool, BridgeError>> + Send + 'a>>;
pub type ChangeFuture<'a> = Pin<Box<dyn Future<Output = Result<(), BridgeError>> + Send + 'a>>;

/// Verify the current password for `address`.
pub trait PasswordVerifier: Send + Sync {
    fn verify(&self, address: &str, password: &[u8]) -> VerifyFuture<'_>;
}

/// Persist a new password. Implementations must be idempotent per call.
pub trait PasswordChanger: Send + Sync {
    fn change(&self, address: &str, new_password: &[u8]) -> ChangeFuture<'_>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeError {
    InvalidLimits,
    InvalidToken,
    InvalidRequest,
    Verifier,
    Changer,
    Timeout,
}

impl fmt::Display for BridgeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid password bridge limits",
            Self::InvalidToken => "invalid password bridge token",
            Self::InvalidRequest => "invalid password bridge request",
            Self::Verifier => "password verifier is unavailable",
            Self::Changer => "password changer is unavailable",
            Self::Timeout => "password bridge operation timed out",
        })
    }
}

impl std::error::Error for BridgeError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeLimits {
    pub max_password_bytes: usize,
    pub max_audit_events: usize,
    pub operation_timeout: Duration,
}

impl Default for BridgeLimits {
    fn default() -> Self {
        Self {
            max_password_bytes: MAX_PASSWORD_BYTES,
            max_audit_events: MAX_AUDIT_EVENTS,
            operation_timeout: Duration::from_secs(10),
        }
    }
}

impl BridgeLimits {
    pub fn validate(self) -> Result<(), BridgeError> {
        if !(1..=MAX_PASSWORD_BYTES).contains(&self.max_password_bytes)
            || !(1..=MAX_AUDIT_EVENTS).contains(&self.max_audit_events)
            || self.operation_timeout.is_zero()
            || self.operation_timeout > Duration::from_secs(30)
        {
            return Err(BridgeError::InvalidLimits);
        }
        Ok(())
    }
}

/// Shared bearer token. `Debug` never prints the secret.
#[derive(Clone)]
pub struct BridgeToken(String);

impl BridgeToken {
    pub fn new(raw: &str) -> Result<Self, BridgeError> {
        let bytes = raw.as_bytes();
        if !(MIN_TOKEN_BYTES..=MAX_TOKEN_BYTES).contains(&bytes.len())
            || bytes.iter().any(|byte| !byte.is_ascii_graphic())
        {
            return Err(BridgeError::InvalidToken);
        }
        Ok(Self(raw.to_owned()))
    }

    fn matches(&self, candidate: &str) -> bool {
        constant_time_eq(self.0.as_bytes(), candidate.as_bytes())
    }
}

impl fmt::Debug for BridgeToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BridgeToken(<redacted>)")
    }
}

fn constant_time_eq(expected: &[u8], candidate: &[u8]) -> bool {
    if expected.len() != candidate.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in expected.iter().zip(candidate) {
        difference |= left ^ right;
    }
    difference == 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeOutcome {
    Changed,
    VerifyFailed,
    ChangerFailed,
    BadToken,
    NonLoopback,
    InvalidRequest,
}

impl BridgeOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Changed => "changed",
            Self::VerifyFailed => "verify-failed",
            Self::ChangerFailed => "changer-failed",
            Self::BadToken => "bad-token",
            Self::NonLoopback => "non-loopback",
            Self::InvalidRequest => "invalid-request",
        }
    }
}

/// One audit record. Address is present only after it validated; passwords and
/// tokens never appear.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    pub outcome: BridgeOutcome,
    pub address: Option<String>,
    pub peer: IpAddr,
}

impl AuditEvent {
    pub fn render(&self) -> String {
        format!(
            "outcome={} peer={} address={}",
            self.outcome.as_str(),
            self.peer,
            self.address.as_deref().unwrap_or("-")
        )
    }
}

pub trait BridgeAudit: Send + Sync {
    fn record(&self, event: AuditEvent);
}

/// Bounded in-memory audit ring; the default when no external sink is wired.
pub struct MemoryAudit {
    max: usize,
    events: Mutex<VecDeque<AuditEvent>>,
}

impl MemoryAudit {
    pub fn new(max: usize) -> Result<Self, BridgeError> {
        if !(1..=MAX_AUDIT_EVENTS).contains(&max) {
            return Err(BridgeError::InvalidLimits);
        }
        Ok(Self {
            max,
            events: Mutex::new(VecDeque::with_capacity(max.min(64))),
        })
    }

    pub fn snapshot(&self) -> Vec<AuditEvent> {
        self.events
            .lock()
            .map(|events| events.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.events.lock().map(|events| events.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl BridgeAudit for MemoryAudit {
    fn record(&self, event: AuditEvent) {
        let Ok(mut events) = self.events.lock() else {
            return;
        };
        if events.len() >= self.max {
            events.pop_front();
        }
        events.push_back(event);
    }
}

pub struct RoundcubeBridgeState {
    token: BridgeToken,
    verifier: Arc<dyn PasswordVerifier>,
    changer: Arc<dyn PasswordChanger>,
    audit: Arc<dyn BridgeAudit>,
    limits: BridgeLimits,
}

impl RoundcubeBridgeState {
    pub fn new(
        token: BridgeToken,
        verifier: Arc<dyn PasswordVerifier>,
        changer: Arc<dyn PasswordChanger>,
        audit: Arc<dyn BridgeAudit>,
        limits: BridgeLimits,
    ) -> Result<Self, BridgeError> {
        limits.validate()?;
        Ok(Self {
            token,
            verifier,
            changer,
            audit,
            limits,
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/internal/roundcube/password", post(change))
            .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
            .with_state(self)
    }
}

#[derive(Deserialize)]
struct ChangeRequest {
    address: String,
    old_password: String,
    new_password: String,
}

async fn change(
    State(state): State<Arc<RoundcubeBridgeState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<ChangeRequest>,
) -> Response {
    let client = peer.ip();
    if !client.is_loopback() {
        state.audit.record(AuditEvent {
            outcome: BridgeOutcome::NonLoopback,
            address: None,
            peer: client,
        });
        return failure(StatusCode::FORBIDDEN, "forbidden");
    }
    let Some(candidate) = bearer(&headers) else {
        state.audit.record(AuditEvent {
            outcome: BridgeOutcome::BadToken,
            address: None,
            peer: client,
        });
        return failure(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if !state.token.matches(candidate) {
        state.audit.record(AuditEvent {
            outcome: BridgeOutcome::BadToken,
            address: None,
            peer: client,
        });
        return failure(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(address) = normalize_address(&request.address) else {
        state.audit.record(AuditEvent {
            outcome: BridgeOutcome::InvalidRequest,
            address: None,
            peer: client,
        });
        return failure(StatusCode::BAD_REQUEST, "invalid address");
    };
    let old = request.old_password.as_bytes();
    let new = request.new_password.as_bytes();
    if old.is_empty()
        || new.is_empty()
        || old.len() > state.limits.max_password_bytes
        || new.len() > state.limits.max_password_bytes
    {
        state.audit.record(AuditEvent {
            outcome: BridgeOutcome::InvalidRequest,
            address: Some(address),
            peer: client,
        });
        return failure(StatusCode::BAD_REQUEST, "invalid password");
    }
    match tokio::time::timeout(
        state.limits.operation_timeout,
        state.verifier.verify(&address, old),
    )
    .await
    {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::VerifyFailed,
                address: Some(address),
                peer: client,
            });
            return failure(StatusCode::UNAUTHORIZED, "invalid credentials");
        }
        Ok(Err(_)) => {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::VerifyFailed,
                address: Some(address),
                peer: client,
            });
            return failure(StatusCode::SERVICE_UNAVAILABLE, "verifier unavailable");
        }
        Err(_) => {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::VerifyFailed,
                address: Some(address),
                peer: client,
            });
            return failure(StatusCode::GATEWAY_TIMEOUT, "verification timed out");
        }
    }
    match tokio::time::timeout(
        state.limits.operation_timeout,
        state.changer.change(&address, new),
    )
    .await
    {
        Ok(Ok(())) => {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::Changed,
                address: Some(address),
                peer: client,
            });
            Json(json!({"changed": true})).into_response()
        }
        Ok(Err(_)) => {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::ChangerFailed,
                address: Some(address),
                peer: client,
            });
            failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "password change unavailable",
            )
        }
        Err(_) => {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::ChangerFailed,
                address: Some(address),
                peer: client,
            });
            failure(StatusCode::GATEWAY_TIMEOUT, "password change timed out")
        }
    }
}

/// Production verifier over the existing SQL passdb. The bridge is loopback
/// only, so the passdb is asked to treat the transport as secure.
pub struct PassdbVerifier {
    auth: Arc<crate::login_passdb::PassdbAuth>,
}

impl PassdbVerifier {
    pub fn new(auth: Arc<crate::login_passdb::PassdbAuth>) -> Self {
        Self { auth }
    }
}

impl PasswordVerifier for PassdbVerifier {
    fn verify(&self, address: &str, password: &[u8]) -> VerifyFuture<'_> {
        let address = address.to_owned();
        let password = password.to_vec();
        Box::pin(async move {
            match self.auth.authenticate(&address, &password, true).await {
                Ok(crate::login_passdb::LoginCheck::Verified { .. }) => Ok(true),
                Ok(crate::login_passdb::LoginCheck::Rejected) => Ok(false),
                Err(crate::login_passdb::PassdbError::TlsRequired) => Ok(false),
                Err(_) => Err(BridgeError::Verifier),
            }
        })
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
        })
}

fn normalize_address(address: &str) -> Option<String> {
    let address = address.trim();
    let (local, domain) = address.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || address.len() > MAX_ADDRESS_BYTES
        || address
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return None;
    }
    Some(address.to_ascii_lowercase())
}

fn failure(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error": message}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

    const TOKEN: &str = "roundcube-bridge-token-0123456789";
    const ADDRESS: &str = "alice@example.test";

    struct Recorder {
        verifier_ok: bool,
        verifier_delay: Option<Duration>,
        changer_ok: bool,
        verified: Mutex<Vec<(String, Vec<u8>)>>,
        changed: Mutex<Vec<(String, Vec<u8>)>>,
        calls: AtomicUsize,
    }

    impl Recorder {
        fn new(verifier_ok: bool, changer_ok: bool) -> Self {
            Self {
                verifier_ok,
                verifier_delay: None,
                changer_ok,
                verified: Mutex::new(Vec::new()),
                changed: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl PasswordVerifier for Recorder {
        fn verify(&self, address: &str, password: &[u8]) -> VerifyFuture<'_> {
            self.verified
                .lock()
                .unwrap()
                .push((address.to_owned(), password.to_vec()));
            self.calls.fetch_add(1, Ordering::Relaxed);
            let ok = self.verifier_ok;
            let delay = self.verifier_delay;
            Box::pin(async move {
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }
                Ok(ok)
            })
        }
    }

    impl PasswordChanger for Recorder {
        fn change(&self, address: &str, new_password: &[u8]) -> ChangeFuture<'_> {
            self.changed
                .lock()
                .unwrap()
                .push((address.to_owned(), new_password.to_vec()));
            self.calls.fetch_add(1, Ordering::Relaxed);
            let ok = self.changer_ok;
            Box::pin(async move {
                if ok {
                    Ok(())
                } else {
                    Err(BridgeError::Changer)
                }
            })
        }
    }

    fn bridge_app(
        recorder: Arc<Recorder>,
        audit: Arc<MemoryAudit>,
        limits: BridgeLimits,
    ) -> Router {
        Arc::new(
            RoundcubeBridgeState::new(
                BridgeToken::new(TOKEN).unwrap(),
                recorder.clone(),
                recorder,
                audit,
                limits,
            )
            .unwrap(),
        )
        .router()
    }

    fn request(peer: SocketAddr, token: Option<&str>, body: impl Into<Body>) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/internal/roundcube/password")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let mut request = builder.body(body.into()).unwrap();
        request.extensions_mut().insert(ConnectInfo(peer));
        request
    }

    fn loopback() -> SocketAddr {
        "127.0.0.1:5555".parse().unwrap()
    }

    fn json(old: &str, new: &str) -> String {
        json!({"address": ADDRESS, "old_password": old, "new_password": new}).to_string()
    }

    async fn status(app: &Router, request: Request<Body>) -> StatusCode {
        app.clone().oneshot(request).await.unwrap().status()
    }

    #[tokio::test]
    async fn changes_a_password_and_audits_without_secrets() {
        let recorder = Arc::new(Recorder::new(true, true));
        let audit = Arc::new(MemoryAudit::new(16).unwrap());
        let app = bridge_app(recorder.clone(), audit.clone(), BridgeLimits::default());

        let response = app
            .oneshot(request(
                loopback(),
                Some(TOKEN),
                json("old-pass", "new-pass"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["changed"],
            true
        );
        assert_eq!(
            *recorder.verified.lock().unwrap(),
            vec![(ADDRESS.to_owned(), b"old-pass".to_vec())]
        );
        assert_eq!(
            *recorder.changed.lock().unwrap(),
            vec![(ADDRESS.to_owned(), b"new-pass".to_vec())]
        );
        let events = audit.snapshot();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].outcome, BridgeOutcome::Changed);
        assert_eq!(events[0].address.as_deref(), Some(ADDRESS));
        let rendered = events[0].render();
        assert!(!rendered.contains("old-pass"));
        assert!(!rendered.contains("new-pass"));
        assert!(!format!("{:?}", BridgeToken::new(TOKEN).unwrap()).contains(TOKEN));
    }

    #[tokio::test]
    async fn enforces_loopback_token_and_request_bounds() {
        let recorder = Arc::new(Recorder::new(true, true));
        let audit = Arc::new(MemoryAudit::new(16).unwrap());
        let app = bridge_app(recorder.clone(), audit.clone(), BridgeLimits::default());

        let remote: SocketAddr = "203.0.113.9:4000".parse().unwrap();
        assert_eq!(
            status(&app, request(remote, Some(TOKEN), json("a", "b"))).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(&app, request(loopback(), None, json("a", "b"))).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status(
                &app,
                request(loopback(), Some("wrong-token-0123456789"), json("a", "b"))
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status(
                &app,
                request(
                    loopback(),
                    Some(TOKEN),
                    json!({"address": "no-at-sign", "old_password": "a", "new_password": "b"})
                        .to_string()
                )
            )
            .await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status(&app, request(loopback(), Some(TOKEN), json("a", ""))).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status(
                &app,
                request(
                    loopback(),
                    Some(TOKEN),
                    json("a", &"x".repeat(MAX_PASSWORD_BYTES + 1))
                )
            )
            .await,
            StatusCode::BAD_REQUEST
        );
        let too_large = json!({
            "address": ADDRESS,
            "old_password": "a",
            "new_password": "b",
            "padding": "x".repeat(BODY_LIMIT_BYTES + 1)
        })
        .to_string();
        assert_eq!(
            status(&app, request(loopback(), Some(TOKEN), too_large)).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(recorder.calls.load(Ordering::Relaxed), 0);
        let outcomes: Vec<BridgeOutcome> = audit.snapshot().iter().map(|e| e.outcome).collect();
        assert_eq!(
            outcomes,
            vec![
                BridgeOutcome::NonLoopback,
                BridgeOutcome::BadToken,
                BridgeOutcome::BadToken,
                BridgeOutcome::InvalidRequest,
                BridgeOutcome::InvalidRequest,
                BridgeOutcome::InvalidRequest,
            ]
        );
    }

    #[tokio::test]
    async fn verify_failure_skips_the_change_and_backend_errors_map() {
        let recorder = Arc::new(Recorder::new(false, true));
        let audit = Arc::new(MemoryAudit::new(16).unwrap());
        let app = bridge_app(recorder.clone(), audit, BridgeLimits::default());
        assert_eq!(
            status(&app, request(loopback(), Some(TOKEN), json("wrong", "new"))).await,
            StatusCode::UNAUTHORIZED
        );
        assert!(recorder.changed.lock().unwrap().is_empty());

        let recorder = Arc::new(Recorder::new(true, false));
        let audit = Arc::new(MemoryAudit::new(16).unwrap());
        let app = bridge_app(recorder.clone(), audit.clone(), BridgeLimits::default());
        assert_eq!(
            status(&app, request(loopback(), Some(TOKEN), json("old", "new"))).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(audit.snapshot()[0].outcome, BridgeOutcome::ChangerFailed);

        let mut slow = Recorder::new(true, true);
        slow.verifier_delay = Some(Duration::from_secs(2));
        let recorder = Arc::new(slow);
        let audit = Arc::new(MemoryAudit::new(16).unwrap());
        let app = bridge_app(
            recorder.clone(),
            audit.clone(),
            BridgeLimits {
                operation_timeout: Duration::from_millis(50),
                ..BridgeLimits::default()
            },
        );
        assert_eq!(
            status(&app, request(loopback(), Some(TOKEN), json("old", "new"))).await,
            StatusCode::GATEWAY_TIMEOUT
        );
        assert!(recorder.changed.lock().unwrap().is_empty());
        assert_eq!(audit.snapshot()[0].outcome, BridgeOutcome::VerifyFailed);
    }

    #[test]
    fn audit_ring_is_bounded() {
        let audit = MemoryAudit::new(2).unwrap();
        for outcome in [
            BridgeOutcome::Changed,
            BridgeOutcome::VerifyFailed,
            BridgeOutcome::BadToken,
        ] {
            audit.record(AuditEvent {
                outcome,
                address: None,
                peer: "127.0.0.1".parse().unwrap(),
            });
        }
        assert_eq!(audit.len(), 2);
        assert_eq!(
            audit
                .snapshot()
                .iter()
                .map(|e| e.outcome)
                .collect::<Vec<_>>(),
            vec![BridgeOutcome::VerifyFailed, BridgeOutcome::BadToken]
        );
        assert!(MemoryAudit::new(0).is_err());
        assert!(BridgeToken::new("short").is_err());
        assert!(BridgeToken::new(&"x".repeat(MAX_TOKEN_BYTES + 1)).is_err());
        assert!(
            BridgeLimits {
                operation_timeout: Duration::ZERO,
                ..BridgeLimits::default()
            }
            .validate()
            .is_err()
        );
    }
}
