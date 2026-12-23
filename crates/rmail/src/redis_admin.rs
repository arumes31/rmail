//! Authenticated, bounded Redis flush endpoint.
//!
//! The actual Redis command is injected through [`RedisAdmin`]; this module
//! never runs a shell, never logs credentials and only allows a whole-database
//! flush or a validated key prefix. A request must carry `confirm: true`, the
//! body is capped at 16 KiB by the router, and the flush runs under a fixed
//! timeout.
//!
//! ```text
//! POST /api/v1/admin/redis/flush
//! {"confirm": true, "scope": "all"}
//! {"confirm": true, "scope": "prefix", "prefix": "rmail:"}
//! ```

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use crate::stats_redis::RedisStatsTarget;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use tokio::time::timeout;

use crate::admin_auth::AdminAuthorizer;

pub const MAX_PREFIX_BYTES: usize = 64;
pub const MIN_TIMEOUT: Duration = Duration::from_millis(10);
pub const MAX_TIMEOUT: Duration = Duration::from_secs(30);

pub type RedisFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, RedisAdminError>> + Send + 'a>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlushScope {
    All,
    Prefix(String),
}

impl FlushScope {
    pub fn as_str(&self) -> String {
        match self {
            Self::All => "all".to_owned(),
            Self::Prefix(prefix) => format!("prefix:{prefix}"),
        }
    }
}

/// Adapter seam. `Ok(n)` is the number of removed keys or databases flushed.
pub trait RedisAdmin: Send + Sync {
    fn flush(&self, scope: FlushScope) -> RedisFuture<'_, u64>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedisAdminError {
    InvalidScope,
    Unavailable,
    Timeout,
}

impl std::fmt::Display for RedisAdminError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidScope => "invalid redis flush scope",
            Self::Unavailable => "redis is unavailable",
            Self::Timeout => "redis flush timed out",
        })
    }
}

impl std::error::Error for RedisAdminError {}

pub struct RedisAdminState {
    admin: Arc<dyn RedisAdmin>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    timeout: Duration,
}

impl RedisAdminState {
    pub fn new(
        admin: Arc<dyn RedisAdmin>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
        timeout: Duration,
    ) -> Result<Self, RedisAdminError> {
        if !(MIN_TIMEOUT..=MAX_TIMEOUT).contains(&timeout) {
            return Err(RedisAdminError::Timeout);
        }
        Ok(Self {
            admin,
            authorizer,
            timeout,
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/redis/flush", post(flush))
            .layer(DefaultBodyLimit::max(16 * 1024))
            .with_state(self)
    }
}

#[derive(Deserialize)]
struct FlushRequest {
    confirm: bool,
    scope: String,
    prefix: Option<String>,
}

async fn flush(
    State(state): State<Arc<RedisAdminState>>,
    headers: HeaderMap,
    client: crate::admin_audit::Client,
    Json(request): Json<FlushRequest>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    if !request.confirm {
        return error_response(StatusCode::BAD_REQUEST, "confirmation is required");
    }
    let scope = match (request.scope.as_str(), request.prefix) {
        ("all", None) => FlushScope::All,
        ("prefix", Some(prefix)) if valid_prefix(&prefix) => FlushScope::Prefix(prefix),
        _ => return error_response(StatusCode::BAD_REQUEST, "invalid redis flush scope"),
    };
    match timeout(state.timeout, state.admin.flush(scope.clone())).await {
        Ok(Ok(removed)) => {
            crate::admin_audit::record_global(
                &headers,
                crate::admin_audit::client_ip(client),
                "redis.flush",
                &scope.as_str(),
                json!({ "removed": removed }),
            )
            .await;
            Json(json!({
                "flushed": true,
                "scope": scope.as_str(),
                "removed": removed,
            }))
            .into_response()
        }
        Ok(Err(error)) => {
            let status = match error {
                RedisAdminError::InvalidScope => StatusCode::BAD_REQUEST,
                RedisAdminError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
                RedisAdminError::Timeout => StatusCode::GATEWAY_TIMEOUT,
            };
            error_response(status, error.to_string())
        }
        Err(_) => error_response(StatusCode::GATEWAY_TIMEOUT, "redis flush timed out"),
    }
}

fn valid_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.len() <= MAX_PREFIX_BYTES
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-' | b'.'))
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
        .into_response()
}

fn error_response(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({"error": message.into()}))).into_response()
}

const MAX_RESP_LINE: usize = 4096;
const MAX_RESP_BYTES: usize = 64 * 1024;
const MAX_SCAN_PAGES: usize = 200;
const MAX_KEYS: usize = 10_000;
const DEL_BATCH: usize = 500;
const SCAN_COUNT: usize = 500;

/// Concrete RESP adapter reusing the bounded stats client conventions: one TCP
/// connection per flush, lazy DNS resolution per connect, optional AUTH
/// (`REDIS_ADMIN_PASSWORD`), no shell.
pub struct RedisFlushClient {
    target: RedisStatsTarget,
    timeout: Duration,
    password: Option<String>,
}

impl RedisFlushClient {
    pub async fn new(target: RedisStatsTarget, timeout: Duration) -> Result<Self, RedisAdminError> {
        if timeout < MIN_TIMEOUT || timeout > MAX_TIMEOUT {
            return Err(RedisAdminError::Timeout);
        }
        Ok(Self {
            target,
            timeout,
            password: None,
        })
    }

    pub fn with_password(mut self, password: Option<String>) -> Self {
        self.password = password.filter(|p| !p.is_empty());
        self
    }

    async fn connect(&self, deadline: Instant) -> Result<TcpStream, RedisAdminError> {
        let lookup = timeout_at(
            deadline,
            tokio::net::lookup_host((self.target.host.as_str(), self.target.port)),
        )
        .await
        .map_err(|_| RedisAdminError::Timeout)?
        .map_err(|_| RedisAdminError::Unavailable)?;
        let address: SocketAddr = lookup
            .into_iter()
            .next()
            .ok_or(RedisAdminError::Unavailable)?;
        let mut stream = timeout_at(deadline, TcpStream::connect(address))
            .await
            .map_err(|_| RedisAdminError::Timeout)?
            .map_err(|_| RedisAdminError::Unavailable)?;
        if stream.set_nodelay(true).is_err() {
            return Err(RedisAdminError::Unavailable);
        }
        if let Some(password) = &self.password {
            match Self::command(&mut stream, &[b"AUTH", password.as_bytes()], deadline).await? {
                Resp::Ok => {}
                _ => return Err(RedisAdminError::Unavailable),
            }
        }
        Ok(stream)
    }

    async fn command(
        stream: &mut TcpStream,
        parts: &[&[u8]],
        deadline: Instant,
    ) -> Result<Resp, RedisAdminError> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(format!("*{}\r\n", parts.len()).as_bytes());
        for part in parts {
            out.extend_from_slice(format!("${}\r\n", part.len()).as_bytes());
            out.extend_from_slice(part);
            out.extend_from_slice(b"\r\n");
        }
        match timeout_at(deadline, stream.write_all(&out)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(RedisAdminError::Unavailable),
            Err(_) => return Err(RedisAdminError::Timeout),
        }
        read_resp(stream, deadline, 0).await
    }

    async fn flush_prefix(
        &self,
        stream: &mut TcpStream,
        prefix: &str,
        deadline: Instant,
    ) -> Result<u64, RedisAdminError> {
        let pattern = format!("{prefix}*");
        let count = SCAN_COUNT.to_string();
        let mut cursor = b"0".to_vec();
        let mut pages = 0usize;
        let mut removed = 0u64;
        loop {
            pages += 1;
            if pages > MAX_SCAN_PAGES {
                return Err(RedisAdminError::Unavailable);
            }
            let reply = Self::command(
                stream,
                &[
                    b"SCAN",
                    &cursor,
                    b"MATCH",
                    pattern.as_bytes(),
                    b"COUNT",
                    count.as_bytes(),
                ],
                deadline,
            )
            .await?;
            let Resp::Array(mut items) = reply else {
                return Err(RedisAdminError::Unavailable);
            };
            if items.len() != 2 {
                return Err(RedisAdminError::Unavailable);
            }
            let keys = match items.pop() {
                Some(Resp::Array(keys)) => keys,
                _ => return Err(RedisAdminError::Unavailable),
            };
            cursor = match items.pop() {
                Some(Resp::Bulk(bytes)) => bytes,
                _ => return Err(RedisAdminError::Unavailable),
            };
            if !keys.is_empty() {
                if removed as usize + keys.len() > MAX_KEYS {
                    return Err(RedisAdminError::Unavailable);
                }
                let mut batch: Vec<Vec<u8>> = Vec::with_capacity(keys.len().min(DEL_BATCH));
                for key in keys {
                    let Resp::Bulk(bytes) = key else {
                        return Err(RedisAdminError::Unavailable);
                    };
                    batch.push(bytes);
                    if batch.len() == DEL_BATCH {
                        removed += del_batch(stream, &batch, deadline).await?;
                        batch.clear();
                    }
                }
                if !batch.is_empty() {
                    removed += del_batch(stream, &batch, deadline).await?;
                }
            }
            if cursor == b"0" {
                break;
            }
        }
        Ok(removed)
    }
}

async fn del_batch(
    stream: &mut TcpStream,
    batch: &[Vec<u8>],
    deadline: Instant,
) -> Result<u64, RedisAdminError> {
    let mut parts: Vec<&[u8]> = Vec::with_capacity(batch.len() + 1);
    parts.push(b"DEL");
    for key in batch {
        parts.push(key.as_slice());
    }
    match RedisFlushClient::command(stream, &parts, deadline).await? {
        Resp::Integer(n) if n >= 0 => Ok(n as u64),
        _ => Err(RedisAdminError::Unavailable),
    }
}

impl RedisAdmin for RedisFlushClient {
    fn flush(&self, scope: FlushScope) -> RedisFuture<'_, u64> {
        Box::pin(async move {
            let deadline = Instant::now()
                .checked_add(self.timeout)
                .ok_or(RedisAdminError::Timeout)?;
            let mut stream = self.connect(deadline).await?;
            match scope {
                FlushScope::All => {
                    match RedisFlushClient::command(&mut stream, &[b"FLUSHDB"], deadline).await? {
                        Resp::Ok => Ok(1),
                        _ => Err(RedisAdminError::Unavailable),
                    }
                }
                FlushScope::Prefix(prefix) => {
                    self.flush_prefix(&mut stream, &prefix, deadline).await
                }
            }
        })
    }
}

impl std::fmt::Debug for RedisFlushClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RedisFlushClient")
            .field("host", &self.target.host)
            .field("port", &self.target.port)
            .field("timeout", &self.timeout)
            .finish()
    }
}

enum Resp {
    Ok,
    Integer(i64),
    Bulk(Vec<u8>),
    Array(Vec<Resp>),
}

async fn read_resp(
    stream: &mut TcpStream,
    deadline: Instant,
    depth: usize,
) -> Result<Resp, RedisAdminError> {
    if depth > 2 {
        return Err(RedisAdminError::Unavailable);
    }
    let line = read_line(stream, deadline).await?;
    let (kind, rest) = line.split_first().ok_or(RedisAdminError::Unavailable)?;
    let rest = std::str::from_utf8(rest).map_err(|_| RedisAdminError::Unavailable)?;
    match kind {
        b'+' if rest == "OK" => Ok(Resp::Ok),
        b':' => rest
            .parse::<i64>()
            .map(Resp::Integer)
            .map_err(|_| RedisAdminError::Unavailable),
        b'-' => {
            // Error replies are bounded lines; the text is never logged.
            Err(RedisAdminError::Unavailable)
        }
        b'$' => {
            let length: i64 = rest.parse().map_err(|_| RedisAdminError::Unavailable)?;
            if !(0..=MAX_RESP_BYTES as i64).contains(&length) {
                return Err(RedisAdminError::Unavailable);
            }
            let mut bytes = vec![0u8; length as usize];
            if !bytes.is_empty() {
                match timeout_at(deadline, stream.read_exact(&mut bytes)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) => return Err(RedisAdminError::Unavailable),
                    Err(_) => return Err(RedisAdminError::Timeout),
                }
            }
            let mut crlf = [0u8; 2];
            match timeout_at(deadline, stream.read_exact(&mut crlf)).await {
                Ok(Ok(_)) if crlf == *b"\r\n" => Ok(Resp::Bulk(bytes)),
                Ok(Ok(_)) => Err(RedisAdminError::Unavailable),
                Ok(Err(_)) => Err(RedisAdminError::Unavailable),
                Err(_) => Err(RedisAdminError::Timeout),
            }
        }
        b'*' => {
            let count: usize = rest.parse().map_err(|_| RedisAdminError::Unavailable)?;
            if count > 4096 {
                return Err(RedisAdminError::Unavailable);
            }
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(Box::pin(read_resp(stream, deadline, depth + 1)).await?);
            }
            Ok(Resp::Array(items))
        }
        _ => Err(RedisAdminError::Unavailable),
    }
}

async fn read_line(stream: &mut TcpStream, deadline: Instant) -> Result<Vec<u8>, RedisAdminError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match timeout_at(deadline, stream.read(&mut byte)).await {
            Ok(Ok(0)) => return Err(RedisAdminError::Unavailable),
            Ok(Ok(_)) => line.push(byte[0]),
            Ok(Err(_)) => return Err(RedisAdminError::Unavailable),
            Err(_) => return Err(RedisAdminError::Timeout),
        }
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return Ok(line);
        }
        if line.len() > MAX_RESP_LINE {
            return Err(RedisAdminError::Unavailable);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_auth::StaticToken;
    use axum::body::Body;
    use axum::http::{Request, header};
    use std::sync::Mutex;
    use tower::ServiceExt;

    const TOKEN: &str = "rmail-admin-token-0123456789";

    struct Fake {
        removed: u64,
        error: Option<RedisAdminError>,
        delay: Option<Duration>,
        calls: Mutex<Vec<FlushScope>>,
    }

    impl Fake {
        fn ok(removed: u64) -> Self {
            Self {
                removed,
                error: None,
                delay: None,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn failing(error: RedisAdminError) -> Self {
            Self {
                removed: 0,
                error: Some(error),
                delay: None,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn delayed(delay: Duration) -> Self {
            Self {
                removed: 0,
                error: None,
                delay: Some(delay),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl RedisAdmin for Fake {
        fn flush(&self, scope: FlushScope) -> RedisFuture<'_, u64> {
            self.calls.lock().unwrap().push(scope);
            let result = match self.error {
                Some(error) => Err(error),
                None if self.delay.is_some() => {
                    let delay = self.delay.unwrap();
                    return Box::pin(async move {
                        tokio::time::sleep(delay).await;
                        Ok(0)
                    });
                }
                None => Ok(self.removed),
            };
            Box::pin(async move { result })
        }
    }

    fn app(admin: Arc<Fake>, timeout: Duration) -> Router {
        Arc::new(
            RedisAdminState::new(admin, Arc::new(StaticToken::new(TOKEN).unwrap()), timeout)
                .unwrap(),
        )
        .router()
    }

    fn request(body: Option<&str>, token: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/api/v1/admin/redis/flush");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(body) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_owned())
            }
            None => Body::empty(),
        };
        builder.body(body).unwrap()
    }

    async fn call(router: &Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    #[tokio::test]
    async fn flushes_all_or_one_prefix_with_confirmation() {
        let admin = Arc::new(Fake::ok(7));
        let router = app(admin.clone(), Duration::from_secs(1));
        let (status, value) = call(
            &router,
            request(Some(r#"{"confirm":true,"scope":"all"}"#), Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        assert_eq!(value["removed"], 7);
        assert_eq!(value["scope"], "all");

        let (status, value) = call(
            &router,
            request(
                Some(r#"{"confirm":true,"scope":"prefix","prefix":"rmail:"}"#),
                Some(TOKEN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["scope"], "prefix:rmail:");
        assert_eq!(
            *admin.calls.lock().unwrap(),
            vec![FlushScope::All, FlushScope::Prefix("rmail:".into())]
        );
    }

    #[tokio::test]
    async fn requires_auth_and_explicit_confirmation() {
        let admin = Arc::new(Fake::ok(1));
        let router = app(admin.clone(), Duration::from_secs(1));
        let (status, _) = call(
            &router,
            request(Some(r#"{"confirm":true,"scope":"all"}"#), None),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        for body in [
            r#"{"confirm":false,"scope":"all"}"#,
            r#"{"scope":"all"}"#,
            r#"{"confirm":true,"scope":"all","prefix":"x"}"#,
            r#"{"confirm":true,"scope":"prefix"}"#,
            r#"{"confirm":true,"scope":"prefix","prefix":""}"#,
            r#"{"confirm":true,"scope":"prefix","prefix":"bad prefix"}"#,
            r#"{"confirm":true,"scope":"other"}"#,
            r#"{"confirm":true,"scope":"prefix","prefix":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
            "not json",
        ] {
            let (status, _) = call(&router, request(Some(body), Some(TOKEN))).await;
            assert!(
                status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY,
                "{body}: {status}"
            );
        }
        assert!(admin.calls.lock().unwrap().is_empty());
    }

    async fn read_command(stream: &mut TcpStream) -> String {
        let line = read_resp_line(stream).await;
        let count: usize = line[1..].parse().unwrap();
        let mut parts = Vec::with_capacity(count);
        for _ in 0..count {
            let header = read_resp_line(stream).await;
            let length: usize = header[1..].parse().unwrap();
            let mut bytes = vec![0u8; length];
            stream.read_exact(&mut bytes).await.unwrap();
            let mut crlf = [0u8; 2];
            stream.read_exact(&mut crlf).await.unwrap();
            parts.push(String::from_utf8_lossy(&bytes).into_owned());
        }
        parts.join(" ")
    }

    async fn read_resp_line(stream: &mut TcpStream) -> String {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).await.unwrap();
            line.push(byte[0]);
            if line.ends_with(b"\r\n") {
                line.truncate(line.len() - 2);
                return String::from_utf8(line).unwrap();
            }
        }
    }

    async fn fake_redis(
        responses: Vec<&'static str>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut commands = Vec::new();
            for response in responses {
                commands.push(read_command(&mut stream).await);
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            commands
        });
        (address, handle)
    }

    async fn connect_client(address: std::net::SocketAddr, timeout: Duration) -> RedisFlushClient {
        RedisFlushClient::new(
            RedisStatsTarget {
                host: address.ip().to_string(),
                port: address.port(),
            },
            timeout,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn adapter_sends_flushdb_and_scan_delete_sequences() {
        let (address, server) = fake_redis(vec!["+OK\r\n"]).await;
        let client = connect_client(address, Duration::from_secs(1)).await;
        assert_eq!(client.flush(FlushScope::All).await, Ok(1));
        assert_eq!(server.await.unwrap(), vec!["FLUSHDB"]);

        let (address, server) = fake_redis(vec![
            "*2\r\n$1\r\n1\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n",
            ":2\r\n",
            "*2\r\n$1\r\n0\r\n*1\r\n$1\r\nc\r\n",
            ":1\r\n",
        ])
        .await;
        let client = connect_client(address, Duration::from_secs(1)).await;
        assert_eq!(
            client.flush(FlushScope::Prefix("rmail:".into())).await,
            Ok(3)
        );
        assert_eq!(
            server.await.unwrap(),
            vec![
                "SCAN 0 MATCH rmail:* COUNT 500",
                "DEL a b",
                "SCAN 1 MATCH rmail:* COUNT 500",
                "DEL c",
            ]
        );
    }

    #[tokio::test]
    async fn adapter_maps_errors_and_timeouts() {
        let (address, server) = fake_redis(vec!["-ERR forbidden\r\n"]).await;
        let client = connect_client(address, Duration::from_secs(1)).await;
        assert_eq!(
            client.flush(FlushScope::All).await,
            Err(RedisAdminError::Unavailable)
        );
        let _ = server.await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stalled = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let client = connect_client(address, Duration::from_millis(100)).await;
        assert_eq!(
            client.flush(FlushScope::All).await,
            Err(RedisAdminError::Timeout)
        );
        stalled.abort();
    }

    #[tokio::test]
    async fn adapter_rejects_bad_targets_and_timeouts() {
        assert!(RedisStatsTarget::parse("redis://").is_err());
        assert!(
            RedisFlushClient::new(
                RedisStatsTarget {
                    host: "127.0.0.1".into(),
                    port: 1,
                },
                Duration::ZERO
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn backend_errors_and_timeouts_are_stable() {
        let unavailable = Arc::new(Fake::failing(RedisAdminError::Unavailable));
        let router = app(unavailable, Duration::from_secs(1));
        let (status, _) = call(
            &router,
            request(Some(r#"{"confirm":true,"scope":"all"}"#), Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        let slow = Arc::new(Fake::delayed(Duration::from_secs(2)));
        let router = app(slow, Duration::from_millis(50));
        let (status, value) = call(
            &router,
            request(Some(r#"{"confirm":true,"scope":"all"}"#), Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{value:?}");

        assert!(
            RedisAdminState::new(
                Arc::new(Fake::ok(0)),
                Arc::new(StaticToken::new(TOKEN).unwrap()),
                Duration::ZERO
            )
            .is_err()
        );
        assert!(
            RedisAdminState::new(
                Arc::new(Fake::ok(0)),
                Arc::new(StaticToken::new(TOKEN).unwrap()),
                MAX_TIMEOUT + Duration::from_secs(1)
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn adapter_supports_auth_and_binary_keys() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let auth = read_command(&mut stream).await;
            stream.write_all(b"+OK\r\n").await.unwrap();
            let scan = read_command(&mut stream).await;
            stream
                .write_all(b"*2\r\n$1\r\n0\r\n*1\r\n$4\r\nk\xff\xfe!\r\n")
                .await
                .unwrap();
            let del = read_command(&mut stream).await;
            stream.write_all(b":1\r\n").await.unwrap();
            (auth, scan, del)
        });
        let client = connect_client(address, Duration::from_secs(1))
            .await
            .with_password(Some("secret".into()));
        assert_eq!(client.flush(FlushScope::Prefix("k".into())).await, Ok(1));
        let (auth, scan, del) = server.await.unwrap();
        assert_eq!(auth, "AUTH secret");
        assert_eq!(scan, "SCAN 0 MATCH k* COUNT 500");
        assert!(del.starts_with("DEL "));
    }
}
