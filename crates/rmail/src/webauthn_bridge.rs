//! Loopback-only WebAuthn admin/webmail bridge over injected seams.
//!
//! This module owns the HTTP shape, bounds and audit trail for WebAuthn
//! registration and login; challenge generation, assertion verification and
//! session issuance live behind [`WebauthnAuthority`]. It never parses COSE
//! keys or verifies signatures itself and never stores credentials.
//!
//! ```text
//! POST /internal/webauthn/register/begin   {"address":"..."}
//! POST /internal/webauthn/register/finish  {"address":"...","challenge":"...","response":"..."}
//! POST /internal/webauthn/login/begin      {"address":"..."}
//! POST /internal/webauthn/login/finish     {"address":"...","challenge":"...","response":"..."}
//! Authorization: Bearer <token>
//! ```
//!
//! The peer must be loopback and the shared token must match; bodies are capped
//! at 32 KiB, challenges at 512 bytes, assertions at 8 KiB and audit events are
//! bounded and carry no credentials. The router is not mounted until a real
//! authority exists.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::admin_auth::{AdminAuthorizer, StaticToken};

pub const MAX_ADDRESS_BYTES: usize = 320;
pub const MAX_CHALLENGE_BYTES: usize = 512;
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024;
pub const MAX_SESSION_TOKEN_BYTES: usize = 512;
pub const MAX_AUDIT_EVENTS: usize = 1024;
pub const BODY_LIMIT_BYTES: usize = 32 * 1024;

pub type BeginFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Challenge, BridgeError>> + Send + 'a>>;
pub type FinishFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<String>, BridgeError>> + Send + 'a>>;
pub type SessionFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Session, BridgeError>> + Send + 'a>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Register,
    Login,
}

impl Purpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Login => "login",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub id: String,
    pub expires_at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub token: String,
    pub expires_at_unix: u64,
}

/// Challenge issuance, assertion verification and session issuance.
///
/// `finish` returns `Some(credential_id)` when the assertion is valid and
/// `None` when the credential/challenge is rejected.
pub trait WebauthnAuthority: Send + Sync {
    fn begin(&self, address: &str, purpose: Purpose) -> BeginFuture<'_>;
    fn finish(
        &self,
        address: &str,
        purpose: Purpose,
        challenge: &str,
        response: &[u8],
    ) -> FinishFuture<'_>;
    fn issue_session(&self, address: &str) -> SessionFuture<'_>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeError {
    InvalidLimits,
    InvalidRequest,
    Authority,
    Timeout,
}

impl fmt::Display for BridgeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid WebAuthn bridge limits",
            Self::InvalidRequest => "invalid WebAuthn bridge request",
            Self::Authority => "WebAuthn authority is unavailable",
            Self::Timeout => "WebAuthn bridge operation timed out",
        })
    }
}

impl std::error::Error for BridgeError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeLimits {
    pub max_response_bytes: usize,
    pub max_audit_events: usize,
    pub operation_timeout: Duration,
}

impl Default for BridgeLimits {
    fn default() -> Self {
        Self {
            max_response_bytes: MAX_RESPONSE_BYTES,
            max_audit_events: MAX_AUDIT_EVENTS,
            operation_timeout: Duration::from_secs(10),
        }
    }
}

impl BridgeLimits {
    pub fn validate(self) -> Result<(), BridgeError> {
        if !(1..=MAX_RESPONSE_BYTES).contains(&self.max_response_bytes)
            || !(1..=MAX_AUDIT_EVENTS).contains(&self.max_audit_events)
            || self.operation_timeout.is_zero()
            || self.operation_timeout > Duration::from_secs(30)
        {
            return Err(BridgeError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeOutcome {
    ChallengeIssued,
    Registered,
    LoggedIn,
    BadToken,
    NonLoopback,
    InvalidRequest,
    VerifyFailed,
    AuthorityFailed,
}

impl BridgeOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChallengeIssued => "challenge-issued",
            Self::Registered => "registered",
            Self::LoggedIn => "logged-in",
            Self::BadToken => "bad-token",
            Self::NonLoopback => "non-loopback",
            Self::InvalidRequest => "invalid-request",
            Self::VerifyFailed => "verify-failed",
            Self::AuthorityFailed => "authority-failed",
        }
    }
}

/// Audit record without challenges, assertions or session tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    pub outcome: BridgeOutcome,
    pub purpose: Option<Purpose>,
    pub address: Option<String>,
    pub peer: IpAddr,
}

impl AuditEvent {
    pub fn render(&self) -> String {
        format!(
            "outcome={} purpose={} peer={} address={}",
            self.outcome.as_str(),
            self.purpose.map(Purpose::as_str).unwrap_or("-"),
            self.peer,
            self.address.as_deref().unwrap_or("-")
        )
    }
}

pub trait BridgeAudit: Send + Sync {
    fn record(&self, event: AuditEvent);
}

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

pub struct WebauthnBridgeState {
    authorizer: StaticToken,
    authority: Arc<dyn WebauthnAuthority>,
    audit: Arc<dyn BridgeAudit>,
    limits: BridgeLimits,
}

impl WebauthnBridgeState {
    pub fn new(
        authorizer: StaticToken,
        authority: Arc<dyn WebauthnAuthority>,
        audit: Arc<dyn BridgeAudit>,
        limits: BridgeLimits,
    ) -> Result<Self, BridgeError> {
        limits.validate()?;
        Ok(Self {
            authorizer,
            authority,
            audit,
            limits,
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/internal/webauthn/register/begin", post(register_begin))
            .route("/internal/webauthn/register/finish", post(register_finish))
            .route("/internal/webauthn/login/begin", post(login_begin))
            .route("/internal/webauthn/login/finish", post(login_finish))
            .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
            .with_state(self)
    }
}

#[derive(Deserialize)]
struct BeginRequest {
    address: String,
}

#[derive(Deserialize)]
struct FinishRequest {
    address: String,
    challenge: String,
    response: String,
}

async fn register_begin(
    State(state): State<Arc<WebauthnBridgeState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<BeginRequest>,
) -> Response {
    begin(state, peer.ip(), &headers, Purpose::Register, request).await
}

async fn login_begin(
    State(state): State<Arc<WebauthnBridgeState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<BeginRequest>,
) -> Response {
    begin(state, peer.ip(), &headers, Purpose::Login, request).await
}

async fn register_finish(
    State(state): State<Arc<WebauthnBridgeState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<FinishRequest>,
) -> Response {
    finish(state, peer.ip(), &headers, Purpose::Register, request).await
}

async fn login_finish(
    State(state): State<Arc<WebauthnBridgeState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<FinishRequest>,
) -> Response {
    finish(state, peer.ip(), &headers, Purpose::Login, request).await
}

fn authorize(
    state: &WebauthnBridgeState,
    peer: IpAddr,
    headers: &HeaderMap,
    purpose: Purpose,
) -> Option<Response> {
    if !peer.is_loopback() {
        state.audit.record(AuditEvent {
            outcome: BridgeOutcome::NonLoopback,
            purpose: Some(purpose),
            address: None,
            peer,
        });
        return Some(failure(StatusCode::FORBIDDEN, "forbidden"));
    }
    if !state.authorizer.authorize(headers) {
        state.audit.record(AuditEvent {
            outcome: BridgeOutcome::BadToken,
            purpose: Some(purpose),
            address: None,
            peer,
        });
        return Some(failure(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    None
}

async fn begin(
    state: Arc<WebauthnBridgeState>,
    peer: IpAddr,
    headers: &HeaderMap,
    purpose: Purpose,
    request: BeginRequest,
) -> Response {
    if let Some(response) = authorize(&state, peer, headers, purpose) {
        return response;
    }
    let Some(address) = normalize_address(&request.address) else {
        state.audit.record(AuditEvent {
            outcome: BridgeOutcome::InvalidRequest,
            purpose: Some(purpose),
            address: None,
            peer,
        });
        return failure(StatusCode::BAD_REQUEST, "invalid address");
    };
    match tokio::time::timeout(
        state.limits.operation_timeout,
        state.authority.begin(&address, purpose),
    )
    .await
    {
        Ok(Ok(challenge)) => {
            if !valid_opaque(&challenge.id, MAX_CHALLENGE_BYTES) {
                state.audit.record(AuditEvent {
                    outcome: BridgeOutcome::AuthorityFailed,
                    purpose: Some(purpose),
                    address: Some(address),
                    peer,
                });
                return failure(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authority returned an invalid challenge",
                );
            }
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::ChallengeIssued,
                purpose: Some(purpose),
                address: Some(address),
                peer,
            });
            Json(json!({
                "challenge": challenge.id,
                "expires_at": challenge.expires_at_unix,
            }))
            .into_response()
        }
        Ok(Err(_)) => {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::AuthorityFailed,
                purpose: Some(purpose),
                address: Some(address),
                peer,
            });
            failure(StatusCode::SERVICE_UNAVAILABLE, "authority unavailable")
        }
        Err(_) => {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::AuthorityFailed,
                purpose: Some(purpose),
                address: Some(address),
                peer,
            });
            failure(StatusCode::GATEWAY_TIMEOUT, "challenge timed out")
        }
    }
}

async fn finish(
    state: Arc<WebauthnBridgeState>,
    peer: IpAddr,
    headers: &HeaderMap,
    purpose: Purpose,
    request: FinishRequest,
) -> Response {
    if let Some(response) = authorize(&state, peer, headers, purpose) {
        return response;
    }
    let Some(address) = normalize_address(&request.address) else {
        state.audit.record(AuditEvent {
            outcome: BridgeOutcome::InvalidRequest,
            purpose: Some(purpose),
            address: None,
            peer,
        });
        return failure(StatusCode::BAD_REQUEST, "invalid address");
    };
    let response_bytes = request.response.as_bytes();
    if !valid_opaque(&request.challenge, MAX_CHALLENGE_BYTES)
        || response_bytes.is_empty()
        || response_bytes.len() > state.limits.max_response_bytes
        || !request.response.bytes().all(|byte| byte.is_ascii_graphic())
    {
        state.audit.record(AuditEvent {
            outcome: BridgeOutcome::InvalidRequest,
            purpose: Some(purpose),
            address: Some(address),
            peer,
        });
        return failure(StatusCode::BAD_REQUEST, "invalid assertion");
    }
    let verified = tokio::time::timeout(
        state.limits.operation_timeout,
        state
            .authority
            .finish(&address, purpose, &request.challenge, response_bytes),
    )
    .await;
    let credential = match verified {
        Ok(Ok(Some(credential))) => credential,
        Ok(Ok(None)) => {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::VerifyFailed,
                purpose: Some(purpose),
                address: Some(address),
                peer,
            });
            return failure(StatusCode::UNAUTHORIZED, "invalid credential");
        }
        Ok(Err(_)) => {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::AuthorityFailed,
                purpose: Some(purpose),
                address: Some(address),
                peer,
            });
            return failure(StatusCode::SERVICE_UNAVAILABLE, "authority unavailable");
        }
        Err(_) => {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::AuthorityFailed,
                purpose: Some(purpose),
                address: Some(address),
                peer,
            });
            return failure(StatusCode::GATEWAY_TIMEOUT, "verification timed out");
        }
    };
    if !valid_opaque(&credential, MAX_CHALLENGE_BYTES) {
        state.audit.record(AuditEvent {
            outcome: BridgeOutcome::AuthorityFailed,
            purpose: Some(purpose),
            address: Some(address),
            peer,
        });
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "authority returned an invalid credential",
        );
    }
    if purpose == Purpose::Register {
        state.audit.record(AuditEvent {
            outcome: BridgeOutcome::Registered,
            purpose: Some(purpose),
            address: Some(address),
            peer,
        });
        return Json(json!({"registered": true, "credential_id": credential})).into_response();
    }
    let session = tokio::time::timeout(
        state.limits.operation_timeout,
        state.authority.issue_session(&address),
    )
    .await;
    match session {
        Ok(Ok(session))
            if valid_opaque(&session.token, MAX_SESSION_TOKEN_BYTES)
                && session.expires_at_unix > 0 =>
        {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::LoggedIn,
                purpose: Some(purpose),
                address: Some(address),
                peer,
            });
            Json(json!({
                "token": session.token,
                "expires_at": session.expires_at_unix,
            }))
            .into_response()
        }
        _ => {
            state.audit.record(AuditEvent {
                outcome: BridgeOutcome::AuthorityFailed,
                purpose: Some(purpose),
                address: Some(address),
                peer,
            });
            failure(StatusCode::SERVICE_UNAVAILABLE, "session issuance failed")
        }
    }
}

fn valid_opaque(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.bytes().all(|byte| byte.is_ascii_graphic())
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
    use axum::http::{Request, header};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

    const TOKEN: &str = "webauthn-bridge-token-0123456789";
    const ADDRESS: &str = "alice@example.test";

    struct Fake {
        reject: bool,
        fail: bool,
        delay: Option<Duration>,
        calls: AtomicUsize,
        last_response: Mutex<Vec<u8>>,
    }

    impl Fake {
        fn ok() -> Self {
            Self {
                reject: false,
                fail: false,
                delay: None,
                calls: AtomicUsize::new(0),
                last_response: Mutex::new(Vec::new()),
            }
        }

        fn rejecting() -> Self {
            Self {
                reject: true,
                ..Self::ok()
            }
        }

        fn failing() -> Self {
            Self {
                fail: true,
                ..Self::ok()
            }
        }

        fn slow() -> Self {
            Self {
                delay: Some(Duration::from_secs(2)),
                ..Self::ok()
            }
        }
    }

    impl WebauthnAuthority for Fake {
        fn begin(&self, _address: &str, _purpose: Purpose) -> BeginFuture<'_> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let reject = self.reject;
            let fail = self.fail;
            let delay = self.delay;
            Box::pin(async move {
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }
                if fail {
                    return Err(BridgeError::Authority);
                }
                if reject {
                    return Ok(Challenge {
                        id: "".into(),
                        expires_at_unix: 0,
                    });
                }
                Ok(Challenge {
                    id: "challenge-1".into(),
                    expires_at_unix: 1_800_000_000,
                })
            })
        }

        fn finish(
            &self,
            _address: &str,
            _purpose: Purpose,
            _challenge: &str,
            response: &[u8],
        ) -> FinishFuture<'_> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            *self.last_response.lock().unwrap() = response.to_vec();
            let reject = self.reject;
            let fail = self.fail;
            let delay = self.delay;
            Box::pin(async move {
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }
                if fail {
                    return Err(BridgeError::Authority);
                }
                if reject {
                    return Ok(None);
                }
                Ok(Some("credential-1".into()))
            })
        }

        fn issue_session(&self, _address: &str) -> SessionFuture<'_> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let reject = self.reject;
            let fail = self.fail;
            Box::pin(async move {
                if fail {
                    return Err(BridgeError::Authority);
                }
                if reject {
                    return Ok(Session {
                        token: "".into(),
                        expires_at_unix: 0,
                    });
                }
                Ok(Session {
                    token: "session-token-0123456789".into(),
                    expires_at_unix: 1_800_000_000,
                })
            })
        }
    }

    fn bridge_app(authority: Arc<Fake>, audit: Arc<MemoryAudit>, limits: BridgeLimits) -> Router {
        Arc::new(
            WebauthnBridgeState::new(StaticToken::new(TOKEN).unwrap(), authority, audit, limits)
                .unwrap(),
        )
        .router()
    }

    fn request(
        peer: SocketAddr,
        token: Option<&str>,
        path: &str,
        body: impl Into<Body>,
    ) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri(path)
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

    fn body(address: &str) -> String {
        json!({"address": address}).to_string()
    }

    fn finish_body(challenge: &str, response: &str) -> String {
        json!({"address": ADDRESS, "challenge": challenge, "response": response}).to_string()
    }

    async fn call(app: &Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    #[tokio::test]
    async fn register_and_login_flow_uses_the_authority() {
        let authority = Arc::new(Fake::ok());
        let audit = Arc::new(MemoryAudit::new(32).unwrap());
        let app = bridge_app(authority.clone(), audit.clone(), BridgeLimits::default());

        let (status, value) = call(
            &app,
            request(
                loopback(),
                Some(TOKEN),
                "/internal/webauthn/register/begin",
                body(ADDRESS),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        assert_eq!(value["challenge"], "challenge-1");

        let (status, value) = call(
            &app,
            request(
                loopback(),
                Some(TOKEN),
                "/internal/webauthn/register/finish",
                finish_body("challenge-1", "assertion-1"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        assert_eq!(value["registered"], true);
        assert_eq!(value["credential_id"], "credential-1");

        let (status, value) = call(
            &app,
            request(
                loopback(),
                Some(TOKEN),
                "/internal/webauthn/login/finish",
                finish_body("challenge-1", "assertion-2"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        assert_eq!(value["token"], "session-token-0123456789");
        assert_eq!(authority.calls.load(Ordering::Relaxed), 4);
        assert_eq!(
            *authority.last_response.lock().unwrap(),
            b"assertion-2".to_vec()
        );
        let outcomes: Vec<BridgeOutcome> = audit.snapshot().iter().map(|e| e.outcome).collect();
        assert_eq!(
            outcomes,
            vec![
                BridgeOutcome::ChallengeIssued,
                BridgeOutcome::Registered,
                BridgeOutcome::LoggedIn,
            ]
        );
        assert!(
            audit
                .snapshot()
                .iter()
                .all(|event| !event.render().contains("assertion"))
        );
    }

    #[tokio::test]
    async fn loopback_token_and_input_bounds_are_enforced() {
        let authority = Arc::new(Fake::ok());
        let audit = Arc::new(MemoryAudit::new(32).unwrap());
        let app = bridge_app(authority.clone(), audit.clone(), BridgeLimits::default());
        let remote: SocketAddr = "203.0.113.9:4000".parse().unwrap();

        let (status, _) = call(
            &app,
            request(
                remote,
                Some(TOKEN),
                "/internal/webauthn/login/begin",
                body(ADDRESS),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(
            &app,
            request(
                loopback(),
                None,
                "/internal/webauthn/login/begin",
                body(ADDRESS),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = call(
            &app,
            request(
                loopback(),
                Some("wrong-token-0123456789"),
                "/internal/webauthn/login/begin",
                body(ADDRESS),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = call(
            &app,
            request(
                loopback(),
                Some(TOKEN),
                "/internal/webauthn/register/begin",
                body("no-at"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = call(
            &app,
            request(
                loopback(),
                Some(TOKEN),
                "/internal/webauthn/login/finish",
                finish_body("", "x"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = call(
            &app,
            request(
                loopback(),
                Some(TOKEN),
                "/internal/webauthn/login/finish",
                finish_body("challenge", &"x".repeat(MAX_RESPONSE_BYTES + 1)),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let too_large = json!({
            "address": ADDRESS,
            "challenge": "x",
            "response": "y",
            "padding": "z".repeat(BODY_LIMIT_BYTES + 1)
        })
        .to_string();
        let (status, _) = call(
            &app,
            request(
                loopback(),
                Some(TOKEN),
                "/internal/webauthn/login/finish",
                too_large,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(authority.calls.load(Ordering::Relaxed), 0);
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
    async fn rejection_authority_error_and_timeout_are_mapped() {
        let authority = Arc::new(Fake::rejecting());
        let audit = Arc::new(MemoryAudit::new(32).unwrap());
        let app = bridge_app(authority.clone(), audit.clone(), BridgeLimits::default());
        let (status, _) = call(
            &app,
            request(
                loopback(),
                Some(TOKEN),
                "/internal/webauthn/login/finish",
                finish_body("challenge", "assertion"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(audit.snapshot()[0].outcome, BridgeOutcome::VerifyFailed);

        let authority = Arc::new(Fake::failing());
        let audit = Arc::new(MemoryAudit::new(32).unwrap());
        let app = bridge_app(authority, audit.clone(), BridgeLimits::default());
        let (status, _) = call(
            &app,
            request(
                loopback(),
                Some(TOKEN),
                "/internal/webauthn/login/begin",
                body(ADDRESS),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(audit.snapshot()[0].outcome, BridgeOutcome::AuthorityFailed);

        let authority = Arc::new(Fake::slow());
        let audit = Arc::new(MemoryAudit::new(32).unwrap());
        let app = bridge_app(
            authority,
            audit.clone(),
            BridgeLimits {
                operation_timeout: Duration::from_millis(50),
                ..BridgeLimits::default()
            },
        );
        let (status, _) = call(
            &app,
            request(
                loopback(),
                Some(TOKEN),
                "/internal/webauthn/register/begin",
                body(ADDRESS),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(audit.snapshot()[0].outcome, BridgeOutcome::AuthorityFailed);

        assert!(MemoryAudit::new(0).is_err());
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
