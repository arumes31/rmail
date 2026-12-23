//! Reusable HTTP guard layer: trusted-proxy client IP plus token-bucket limits.
//!
//! One [`GuardState`] resolves the real client address with
//! [`crate::client_ip`] and consumes one token for `prefix:client-key` (the
//! IPv4 address or the IPv6 /64, see
//! [`client_key`](crate::http_rate_limit::client_key)) in a
//! bounded [`RateLimiter`](crate::http_rate_limit::RateLimiter). The axum
//! middleware returns `429` with `Retry-After` when the bucket is empty and
//! fails closed on a malformed forwarded header from a trusted proxy.
//!
//! The router must be served with connection info so the direct peer address
//! is available ([`axum::extract::ConnectInfo`]); without it the middleware
//! returns `500`. This module does not choose routes, redirects or websockets;
//! it is attached with `axum::middleware::from_fn_with_state`.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use rmail_config::RelayAcl;

use crate::client_ip::{self, ClientIpError, ClientIpPolicy};
use crate::http_rate_limit::{RateLimitDecision, RateLimitPolicy, RateLimiter};

pub const MAX_PREFIX_BYTES: usize = 32;

/// Static guard configuration. The limiter itself lives behind a short-lived
/// mutex; no lock is held across an `await`.
#[derive(Clone)]
pub struct GuardState {
    ip_policy: Arc<ClientIpPolicy>,
    key_prefix: String,
    limiter: Arc<Mutex<RateLimiter>>,
    rate_policy: RateLimitPolicy,
}

impl std::fmt::Debug for GuardState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuardState")
            .field("key_prefix", &self.key_prefix)
            .field("rate_policy", &self.rate_policy)
            .finish_non_exhaustive()
    }
}

impl GuardState {
    /// `trusted` lists proxy networks whose `X-Forwarded-For` is honoured;
    /// `max_hops` bounds the header; `rate` configures burst/refill/keys.
    pub fn new(
        trusted: RelayAcl,
        max_hops: usize,
        rate: RateLimitPolicy,
        key_prefix: impl Into<String>,
    ) -> Result<Self, GuardConfigError> {
        let key_prefix = key_prefix.into();
        if key_prefix.is_empty()
            || key_prefix.len() > MAX_PREFIX_BYTES
            || !key_prefix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(GuardConfigError::InvalidPrefix);
        }
        let ip_policy = ClientIpPolicy::new(trusted, max_hops)
            .map_err(|_| GuardConfigError::InvalidProxyPolicy)?;
        let limiter = RateLimiter::new(rate).map_err(|_| GuardConfigError::InvalidRatePolicy)?;
        Ok(Self {
            ip_policy: Arc::new(ip_policy),
            key_prefix,
            limiter: Arc::new(Mutex::new(limiter)),
            rate_policy: rate,
        })
    }

    pub fn rate_policy(&self) -> RateLimitPolicy {
        self.rate_policy
    }

    pub fn key_prefix(&self) -> &str {
        &self.key_prefix
    }

    /// Number of currently tracked keys (test/observability helper).
    pub fn tracked_keys(&self) -> usize {
        self.limiter
            .lock()
            .map(|limiter| limiter.len())
            .unwrap_or(0)
    }

    /// Decide one request. `forwarded_for` is the raw header value, if any.
    pub fn check(
        &self,
        peer: SocketAddr,
        forwarded_for: Option<&str>,
        now_ms: u64,
    ) -> Result<GuardDecision, GuardError> {
        let client =
            client_ip::resolve(peer.ip(), forwarded_for, &self.ip_policy).map_err(|error| {
                match error {
                    ClientIpError::InvalidPolicy => GuardError::InvalidProxyPolicy,
                    ClientIpError::InvalidHeader => GuardError::InvalidForwardedHeader,
                }
            })?;
        let key = format!(
            "{}:{}",
            self.key_prefix,
            crate::http_rate_limit::client_key(client.address)
        );
        let mut limiter = self.limiter.lock().map_err(|_| GuardError::Unavailable)?;
        match limiter
            .check(&key, now_ms)
            .map_err(|_| GuardError::Unavailable)?
        {
            RateLimitDecision::Allow { remaining } => Ok(GuardDecision::Allow {
                client: client.address,
                remaining,
            }),
            RateLimitDecision::Limited { retry_after_ms } => Ok(GuardDecision::Limited {
                client: client.address,
                retry_after_ms,
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardDecision {
    Allow { client: IpAddr, remaining: u64 },
    Limited { client: IpAddr, retry_after_ms: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardError {
    InvalidForwardedHeader,
    InvalidProxyPolicy,
    Unavailable,
}

impl std::fmt::Display for GuardError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidForwardedHeader => "invalid forwarded client address",
            Self::InvalidProxyPolicy => "invalid trusted-proxy policy",
            Self::Unavailable => "rate limiter unavailable",
        })
    }
}

impl std::error::Error for GuardError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardConfigError {
    InvalidPrefix,
    InvalidProxyPolicy,
    InvalidRatePolicy,
}

impl std::fmt::Display for GuardConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPrefix => "invalid guard key prefix",
            Self::InvalidProxyPolicy => "invalid trusted-proxy policy",
            Self::InvalidRatePolicy => "invalid rate limit policy",
        })
    }
}

impl std::error::Error for GuardConfigError {}

/// The resolved client address of an allowed request, for handlers that
/// throttle per client (proxy headers already checked against the policy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientAddr(pub IpAddr);

/// Axum middleware. Attach with
/// `layer(middleware::from_fn_with_state(state, guard))`.
pub async fn guard(
    State(state): State<Arc<GuardState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(peer) = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0)
    else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "missing_connection_info",
            "connection info is unavailable",
            None,
        );
    };
    // Join every header line: a proxy that appends its own line would
    // otherwise leave the client-supplied first line as the only one read.
    let mut forwarded_lines = Vec::new();
    for value in request.headers().get_all("x-forwarded-for") {
        match value.to_str() {
            Ok(value) => forwarded_lines.push(value),
            Err(_) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_forwarded_for",
                    "X-Forwarded-For is not valid UTF-8",
                    None,
                );
            }
        }
    }
    let forwarded_joined = forwarded_lines.join(",");
    let forwarded = (!forwarded_lines.is_empty()).then_some(forwarded_joined.as_str());
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64;
    match state.check(peer, forwarded, now_ms) {
        Ok(GuardDecision::Allow { client, remaining }) => {
            request.extensions_mut().insert(ClientAddr(client));
            let mut response = next.run(request).await;
            response.headers_mut().insert(
                HeaderName::from_static("x-ratelimit-remaining"),
                HeaderValue::from_str(&remaining.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("0")),
            );
            response
        }
        Ok(GuardDecision::Limited {
            client,
            retry_after_ms,
        }) => {
            let seconds = retry_after_ms.div_ceil(1_000).max(1);
            let mut response = error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "request rate limit exceeded",
                Some(seconds),
            );
            response.headers_mut().insert(
                HeaderName::from_static("x-ratelimit-client"),
                HeaderValue::from_str(&client.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("unknown")),
            );
            response
        }
        Err(error) => {
            let (status, code, message) = match error {
                GuardError::InvalidForwardedHeader => (
                    StatusCode::BAD_REQUEST,
                    "invalid_forwarded_for",
                    "forwarded client address is invalid",
                ),
                GuardError::InvalidProxyPolicy => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "invalid_proxy_policy",
                    "trusted-proxy policy is invalid",
                ),
                GuardError::Unavailable => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "rate_limiter_unavailable",
                    "rate limiter is unavailable",
                ),
            };
            error_response(status, code, message, None)
        }
    }
}

/// Request-body KiB the signed-in surfaces (webmail, JMAP, DAV, ActiveSync)
/// may have in flight (still being received) at once, server-wide. This
/// stops many slow bodies from piling up; what a handler keeps buffered
/// after reading is capped by each surface's own large-body slots.
const BODY_BUDGET_KIB: usize = 256 * 1024;
/// Most one request is charged, also what a body of unknown size is charged:
/// above every route's own limit (ActiveSync's 60 MiB), which still refuses
/// a larger body.
const MAX_BODY_CHARGE_KIB: u64 = 64 * 1024;
static BODY_BUDGET: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(BODY_BUDGET_KIB);

/// Middleware: charge the request's declared body size to the server-wide
/// in-flight body budget until the body is read to its end or dropped;
/// `503` with `Retry-After` when the budget is spent. Attach with
/// `axum::middleware::from_fn`.
pub async fn body_budget(request: Request, next: Next) -> Response {
    charge_body(&BODY_BUDGET, request, next).await
}

async fn charge_body(
    budget: &'static tokio::sync::Semaphore,
    request: Request,
    next: Next,
) -> Response {
    let kib = axum::body::HttpBody::size_hint(request.body())
        .upper()
        .map_or(MAX_BODY_CHARGE_KIB, |bytes| bytes.div_ceil(1024))
        .min(MAX_BODY_CHARGE_KIB);
    if kib == 0 {
        return next.run(request).await;
    }
    let Ok(charge) = budget.try_acquire_many(kib as u32) else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "server_busy",
            "too many uploads in progress; try again shortly",
            Some(5),
        );
    };
    let request = request.map(|inner| {
        axum::body::Body::new(ChargedBody {
            inner,
            charge: Some(charge),
        })
    });
    next.run(request).await
}

/// A request body that gives its budget charge back at end of stream (or
/// an error), or when dropped unread.
struct ChargedBody {
    inner: axum::body::Body,
    charge: Option<tokio::sync::SemaphorePermit<'static>>,
}

impl http_body::Body for ChargedBody {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(polled, std::task::Poll::Ready(None | Some(Err(_))))
            || self.inner.is_end_stream()
        {
            self.charge = None;
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

fn error_response(
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    retry_after_seconds: Option<u64>,
) -> Response {
    let mut response = (
        status,
        Json(json!({
            "error": code,
            "message": message,
        })),
    )
        .into_response();
    if let Some(seconds) = retry_after_seconds
        && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::middleware;
    use axum::routing::get;
    use axum::{Extension, Router};
    use std::net::{Ipv4Addr, SocketAddr};
    use tower::ServiceExt;

    fn peer(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    fn state(trusted: &str, burst: u32, refill: u32) -> Arc<GuardState> {
        Arc::new(
            GuardState::new(
                RelayAcl::parse(trusted).unwrap(),
                8,
                RateLimitPolicy {
                    burst,
                    refill_per_sec: refill,
                    max_keys: 64,
                },
                "route",
            )
            .unwrap(),
        )
    }

    fn app(state: Arc<GuardState>) -> Router {
        Router::new()
            .route("/x", get(|| async { "ok" }))
            .layer(middleware::from_fn_with_state(state, guard))
    }

    fn request(peer: Option<&str>, forwarded: Option<&str>) -> Request {
        let mut builder = Request::builder().uri("/x");
        if let Some(value) = forwarded {
            builder = builder.header("x-forwarded-for", value);
        }
        let mut request = builder.body(Body::empty()).unwrap();
        if let Some(peer) = peer {
            request
                .extensions_mut()
                .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        }
        request
    }

    async fn send(app: &Router, request: Request) -> (StatusCode, axum::http::HeaderMap, String) {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = axum::body::to_bytes(response.into_body(), 8 * 1024)
            .await
            .unwrap();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    async fn handlers_see_the_resolved_client() {
        let app = Router::new()
            .route(
                "/x",
                get(|Extension(ClientAddr(ip)): Extension<ClientAddr>| async move {
                    ip.to_string()
                }),
            )
            .layer(middleware::from_fn_with_state(
                state("10.0.0.0/8", 2, 1),
                guard,
            ));
        let (status, _, body) =
            send(&app, request(Some("10.0.0.5:1000"), Some("198.51.100.9"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "198.51.100.9");
    }

    #[tokio::test]
    async fn allows_requests_and_reports_the_remaining_budget() {
        let app = app(state("10.0.0.0/8", 2, 1));
        let (status, headers, body) = send(&app, request(Some("198.51.100.7:1000"), None)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "ok");
        assert_eq!(
            headers
                .get("x-ratelimit-remaining")
                .unwrap()
                .to_str()
                .unwrap(),
            "1"
        );

        let (status, headers, _) = send(&app, request(Some("198.51.100.7:1001"), None)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get("x-ratelimit-remaining")
                .unwrap()
                .to_str()
                .unwrap(),
            "0"
        );
    }

    #[tokio::test]
    async fn exhausted_buckets_return_429_with_retry_after() {
        let app = app(state("10.0.0.0/8", 1, 1));
        let (status, _, _) = send(&app, request(Some("198.51.100.8:1000"), None)).await;
        assert_eq!(status, StatusCode::OK);
        let (status, headers, body) = send(&app, request(Some("198.51.100.8:1001"), None)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            headers.get(header::RETRY_AFTER).unwrap().to_str().unwrap(),
            "1"
        );
        assert_eq!(
            headers.get("x-ratelimit-client").unwrap().to_str().unwrap(),
            "198.51.100.8"
        );
        assert!(body.contains("rate_limited"), "{body}");
    }

    #[tokio::test]
    async fn trusted_proxies_resolve_the_header_and_share_the_real_client_bucket() {
        let app = app(state("10.0.0.0/8", 1, 1));
        // Same client through two different trusted peers: one bucket.
        let (status, _, _) = send(&app, request(Some("10.0.0.2:1000"), Some("203.0.113.9"))).await;
        assert_eq!(status, StatusCode::OK);
        let (status, headers, _) =
            send(&app, request(Some("10.0.0.3:1000"), Some("203.0.113.9"))).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            headers.get("x-ratelimit-client").unwrap().to_str().unwrap(),
            "203.0.113.9"
        );
    }

    #[tokio::test]
    async fn appended_forwarded_lines_are_resolved_from_the_right() {
        let app = app(state("10.0.0.0/8", 1, 1));
        // The client forges the first line; the trusted proxy appends the real one.
        for forged in ["198.51.100.1", "198.51.100.2"] {
            let mut request = request(Some("10.0.0.2:1000"), Some(forged));
            request
                .headers_mut()
                .append("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
            let (_, headers, _) = send(&app, request).await;
            if forged == "198.51.100.2" {
                assert_eq!(
                    headers.get("x-ratelimit-client").unwrap().to_str().unwrap(),
                    "203.0.113.9"
                );
            }
        }
    }

    #[tokio::test]
    async fn rotating_ipv6_addresses_within_a_64_share_one_bucket() {
        let app = app(state("10.0.0.0/8", 1, 1));
        let (status, _, _) = send(&app, request(Some("[2001:db8:1:2::1]:1000"), None)).await;
        assert_eq!(status, StatusCode::OK);
        let (status, headers, _) =
            send(&app, request(Some("[2001:db8:1:2::abcd]:1000"), None)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        // The header still names the real client, not the bucket.
        assert_eq!(
            headers.get("x-ratelimit-client").unwrap().to_str().unwrap(),
            "2001:db8:1:2::abcd"
        );
        let (status, _, _) = send(&app, request(Some("[2001:db8:1:3::1]:1000"), None)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn untrusted_peers_cannot_spoof_a_fresh_bucket() {
        let app = app(state("10.0.0.0/8", 1, 1));
        let (status, _, _) = send(
            &app,
            request(Some("198.51.100.7:1000"), Some("203.0.113.1")),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, headers, _) = send(
            &app,
            request(Some("198.51.100.7:1001"), Some("203.0.113.2")),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            headers.get("x-ratelimit-client").unwrap().to_str().unwrap(),
            "198.51.100.7"
        );
    }

    #[tokio::test]
    async fn malformed_forwarded_headers_and_missing_peer_fail_closed() {
        let app = app(state("10.0.0.0/8", 4, 4));
        let (status, _, body) = send(&app, request(Some("10.0.0.2:1000"), Some("not-an-ip"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("invalid_forwarded_for"), "{body}");

        let (status, _, body) = send(&app, request(None, None)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body.contains("missing_connection_info"), "{body}");
    }

    #[test]
    fn configuration_is_validated_and_bounded() {
        let trusted = RelayAcl::parse("10.0.0.0/8").unwrap();
        let rate = RateLimitPolicy::default();
        let long = "x".repeat(MAX_PREFIX_BYTES + 1);
        for prefix in ["", "bad prefix", "bad/prefix", long.as_str()] {
            assert!(matches!(
                GuardState::new(trusted.clone(), 8, rate, prefix),
                Err(GuardConfigError::InvalidPrefix)
            ));
        }
        assert!(matches!(
            GuardState::new(trusted.clone(), 0, rate, "route"),
            Err(GuardConfigError::InvalidProxyPolicy)
        ));
        assert!(matches!(
            GuardState::new(trusted, 8, RateLimitPolicy { burst: 0, ..rate }, "route"),
            Err(GuardConfigError::InvalidRatePolicy)
        ));
    }

    #[test]
    fn decisions_are_deterministic_at_an_explicit_time() {
        let state = state("10.0.0.0/8", 1, 1);
        let peer = peer("10.0.0.2:1000");
        assert_eq!(
            state.check(peer, None, 0).unwrap(),
            GuardDecision::Allow {
                client: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                remaining: 0,
            }
        );
        assert_eq!(
            state.check(peer, None, 0).unwrap(),
            GuardDecision::Limited {
                client: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                retry_after_ms: 1_000,
            }
        );
        assert_eq!(
            state.check(peer, None, 1_000).unwrap(),
            GuardDecision::Allow {
                client: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                remaining: 0,
            }
        );
        assert_eq!(state.tracked_keys(), 1);
    }

    #[tokio::test]
    async fn request_bodies_share_one_in_flight_budget() {
        use http_body_util::BodyExt;
        static BUDGET: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(100);
        // `/read` reports what is left before and after reading its body to
        // the end, still holding it (like a Ping that then waits); `/drop`
        // never reads it.
        let app = Router::new()
            .route(
                "/read",
                axum::routing::post(|mut body: Body| async move {
                    let before = BUDGET.available_permits();
                    while let Some(frame) = body.frame().await {
                        frame.unwrap();
                    }
                    format!("{before},{}", BUDGET.available_permits())
                }),
            )
            .route("/drop", axum::routing::post(|| async { "ok" }))
            .layer(middleware::from_fn(|request: Request, next: Next| {
                charge_body(&BUDGET, request, next)
            }));
        let post = |uri: &str, body: Body| Request::post(uri).body(body).unwrap();
        let (status, _, left) = send(&app, post("/read", Body::from(vec![0u8; 60 * 1024]))).await;
        assert_eq!((status, left.as_str()), (StatusCode::OK, "40,100"));
        let (status, _, _) = send(&app, post("/drop", Body::from(vec![0u8; 60 * 1024]))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            BUDGET.available_permits(),
            100,
            "an unread body is released too"
        );
        // With another upload in flight a second one does not fit ...
        let held = BUDGET.try_acquire_many(60).unwrap();
        let (status, headers, _) =
            send(&app, post("/read", Body::from(vec![0u8; 60 * 1024]))).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(headers.get(header::RETRY_AFTER).unwrap(), "5");
        // ... while small and empty bodies still do.
        let (status, _, left) = send(&app, post("/read", Body::from(vec![0u8; 1024]))).await;
        assert_eq!((status, left.as_str()), (StatusCode::OK, "39,40"));
        let (status, _, _) = send(&app, post("/read", Body::empty())).await;
        assert_eq!(status, StatusCode::OK);
        drop(held);
        // A body of unknown size is charged the maximum.
        let stream = futures_util::stream::once(async {
            Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"x"))
        });
        let (status, _, _) = send(&app, post("/read", Body::from_stream(stream))).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }
}
