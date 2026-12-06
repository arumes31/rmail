//! HTTP-01 responder: `GET /.well-known/acme-challenge/{token}` from memory.
//!
//! Tokens exist only while an order is in flight and are removed afterwards.
//! A reverse proxy in front must forward this path on port 80 to rmail.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tokio::io::{self, AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Sleep;

pub const CHALLENGE_PATH: &str = "/.well-known/acme-challenge/{token}";

#[derive(Clone, Default)]
pub struct ChallengeTokens {
    inner: Arc<Mutex<HashMap<String, String>>>,
}

impl ChallengeTokens {
    pub fn insert(&self, token: &str, key_authorization: &str) -> bool {
        if !valid_token(token) {
            return false;
        }
        self.lock()
            .insert(token.to_owned(), key_authorization.to_owned());
        true
    }

    pub fn remove(&self, token: &str) {
        self.lock().remove(token);
    }

    pub fn get(&self, token: &str) -> Option<String> {
        if !valid_token(token) {
            return None;
        }
        self.lock().get(token).cloned()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route(CHALLENGE_PATH, get(respond))
            .with_state(self.clone())
    }
}

/// Connections the dedicated http-01 listener serves at once, per client
/// address, and how long one may live: a validation is one small request,
/// answered from memory. The lifetime stays below the shutdown drain.
pub const MAX_CONNECTIONS: usize = 64;
pub const MAX_PER_CLIENT: usize = 8;
pub const CONNECTION_LIFETIME: Duration = Duration::from_secs(10);

/// A public port-80 listener for `axum::serve` that idle or slow clients
/// cannot pile up on: at most `max` connections (`per_client` from one
/// address; more are closed at once), each closed after `lifetime`.
pub struct Bounded {
    listener: TcpListener,
    permits: Arc<Semaphore>,
    clients: Arc<crate::mx::PeerSlots>,
    per_client: usize,
    lifetime: Duration,
}

pub fn bounded(
    listener: TcpListener,
    max: usize,
    per_client: usize,
    lifetime: Duration,
) -> Bounded {
    Bounded {
        listener,
        permits: Arc::new(Semaphore::new(max)),
        clients: Arc::default(),
        per_client,
        lifetime,
    }
}

impl axum::serve::Listener for Bounded {
    type Io = Conn;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Conn, Self::Addr) {
        loop {
            // Further clients wait in the kernel backlog until a slot frees.
            let permit = self.permits.clone().acquire_owned().await;
            let (stream, addr) = axum::serve::Listener::accept(&mut self.listener).await;
            // One address over its share is closed (dropped) at once. A
            // reverse proxy (loopback or a private network) carries every
            // validation from one address, so it is only under the total cap.
            let ip = addr.ip().to_canonical();
            let slot = if crate::lmtp_server::trusted_network(ip) {
                None
            } else {
                let Some(slot) = self.clients.acquire(ip, self.per_client) else {
                    continue;
                };
                Some(slot)
            };
            let conn = Conn {
                stream,
                deadline: Box::pin(tokio::time::sleep(self.lifetime)),
                _permit: permit.ok(),
                _slot: slot,
            };
            return (conn, addr);
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

pub struct Conn {
    stream: TcpStream,
    deadline: Pin<Box<Sleep>>,
    _permit: Option<OwnedSemaphorePermit>,
    _slot: Option<crate::mx::PeerSlot>,
}

impl Conn {
    /// Polling the deadline also wakes an idle connection when it passes.
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        self.deadline.as_mut().poll(cx).is_ready()
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.expired(cx) {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.expired(cx) {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// RFC 8555 tokens are base64url without padding.
pub fn valid_token(token: &str) -> bool {
    (1..=256).contains(&token.len())
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

async fn respond(State(tokens): State<ChallengeTokens>, Path(token): Path<String>) -> Response {
    match tokens.get(&token) {
        Some(value) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            value,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    async fn get_path(router: Router, path: &str) -> (StatusCode, String) {
        let response = router
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn acme_http01_serves_only_known_valid_tokens() {
        let tokens = ChallengeTokens::default();
        assert!(tokens.insert("abc_DEF-123", "abc_DEF-123.thumb"));
        assert!(!tokens.insert("../etc", "x"));
        assert!(!tokens.insert("", "x"));
        let router = tokens.router();
        assert_eq!(
            get_path(router.clone(), "/.well-known/acme-challenge/abc_DEF-123").await,
            (StatusCode::OK, "abc_DEF-123.thumb".into())
        );
        for path in [
            "/.well-known/acme-challenge/unknown",
            "/.well-known/acme-challenge/a.b",
            "/.well-known/acme-challenge/%2e%2e",
        ] {
            assert_eq!(
                get_path(router.clone(), path).await.0,
                StatusCode::NOT_FOUND
            );
        }
        tokens.remove("abc_DEF-123");
        assert_eq!(
            get_path(router, "/.well-known/acme-challenge/abc_DEF-123")
                .await
                .0,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn the_dedicated_listener_drops_idle_connections_and_frees_their_slot() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let listener = bounded(listener, 1, 1, Duration::from_millis(200));
            axum::serve(listener, ChallengeTokens::default().router()).await
        });
        // The idle client holds the only slot until its lifetime ends.
        let mut idle = TcpStream::connect(addr).await.unwrap();
        let mut waiting = TcpStream::connect(addr).await.unwrap();
        waiting
            .write_all(b"GET /.well-known/acme-challenge/x HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        let mut reply = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(10), waiting.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"HTTP/1.1 404");
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(Duration::from_secs(10), idle.read_to_end(&mut rest))
            .await
            .unwrap();
        assert!(closed.is_err() || rest.is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn the_per_client_cap_spares_a_proxy_but_not_a_public_address() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let listener = bounded(listener, 8, 1, Duration::from_secs(30));
            axum::serve(listener, ChallengeTokens::default().router()).await
        });
        // Loopback (a reverse proxy): more than one connection is served.
        let _held = TcpStream::connect(addr).await.unwrap();
        let mut second = TcpStream::connect(addr).await.unwrap();
        second
            .write_all(b"GET /.well-known/acme-challenge/x HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        let mut reply = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(5), second.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"HTTP/1.1 404");
        server.abort();

        // A public address gets `per_client` slots, a mapped one included.
        let slots = Arc::new(crate::mx::PeerSlots::default());
        let public: std::net::IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        assert!(!crate::lmtp_server::trusted_network(public.to_canonical()));
        let first = slots.acquire(public.to_canonical(), 1);
        assert!(first.is_some());
        assert!(slots.acquire("203.0.113.7".parse().unwrap(), 1).is_none());
        let private: std::net::IpAddr = "::ffff:10.0.0.5".parse().unwrap();
        assert!(crate::lmtp_server::trusted_network(private.to_canonical()));
    }
}
