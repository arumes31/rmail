//! Integration coverage for the bounded antispam sidecar HTTP client.
//!
//! Every test drives a real loopback `TcpListener` that serves one canned
//! response on exactly one connection. The fake-server task is bounded by a
//! wall-clock timeout and is either awaited after the exchange or aborted, so a
//! client bug cannot stall the suite.
//!
//! Only the public surface re-exported from `rmail::antispam` is used:
//! `SidecarEndpoint`, `HttpClient`, `HttpResponse` and `ClientError`.

use std::time::Duration;

use rmail::antispam::{ClientError, HttpClient, HttpResponse, SidecarEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

/// Upper bound for a single fake-server wait. It is far above every client
/// deadline used here and exists only to keep a broken test from hanging.
const SERVER_WAIT: Duration = Duration::from_secs(5);

/// Response cap used by tests that do not exercise a size bound.
const RESPONSE_CAP: usize = 4096;

fn endpoint_at(port: u16) -> SidecarEndpoint {
    SidecarEndpoint::parse(&format!("http://127.0.0.1:{port}/v1/systemone"))
        .expect("loopback sidecar endpoint")
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

/// One `200 OK` response with an exact `Content-Length` body.
fn json_response(body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

/// Offset of the terminating CRLFCRLF of a request head, if it has arrived.
fn request_head_end(request: &[u8]) -> Option<usize> {
    request.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Total request length declared by the head's `Content-Length`, when known.
fn request_total_len(request: &[u8]) -> Option<usize> {
    let head_end = request_head_end(request)?;
    let head = request.get(..head_end)?;
    let mut content_length = 0usize;
    for line in head.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            continue;
        };
        let (name, value) = line.split_at(colon);
        if name.eq_ignore_ascii_case(b"content-length") {
            let text = std::str::from_utf8(value.get(1..)?).ok()?.trim();
            content_length = text.parse().ok()?;
        }
    }
    head_end.checked_add(4)?.checked_add(content_length)
}

fn request_complete(request: &[u8]) -> bool {
    request_total_len(request).is_some_and(|total| request.len() >= total)
}

fn complete_head_end(request: &[u8]) -> usize {
    request_head_end(request).expect("fake server captured a complete request head")
}

fn request_head_lines(request: &[u8]) -> Vec<String> {
    let head_end = complete_head_end(request);
    let head = request.get(..head_end).expect("request head bytes");
    std::str::from_utf8(head)
        .expect("request head is ASCII")
        .split("\r\n")
        .map(str::to_owned)
        .collect()
}

fn request_body(request: &[u8]) -> &[u8] {
    let start = complete_head_end(request)
        .checked_add(4)
        .expect("head offset fits in usize");
    request.get(start..).expect("request body bytes")
}

/// Spawn a one-shot fake server whose response is produced from the request.
async fn spawn_server<F>(respond: F) -> (SidecarEndpoint, JoinHandle<Vec<u8>>)
where
    F: FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
{
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind loopback listener");
    let endpoint = endpoint_at(listener.local_addr().expect("listener address").port());
    let handle = tokio::spawn(async move {
        let accepted = timeout(SERVER_WAIT, listener.accept()).await;
        let Ok(Ok((mut socket, _peer))) = accepted else {
            return Vec::new();
        };

        let mut request = Vec::new();
        let _ = timeout(SERVER_WAIT, async {
            let mut scratch = [0u8; 4096];
            loop {
                if request_complete(&request) {
                    return;
                }
                match socket.read(&mut scratch).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => request.extend_from_slice(&scratch[..read]),
                }
            }
        })
        .await;

        let response = respond(&request);
        let _ = socket.write_all(&response).await;
        let _ = socket.flush().await;
        let _ = socket.shutdown().await;
        request
    });
    (endpoint, handle)
}

/// Spawn a one-shot fake server with a fixed response.
async fn spawn_canned(response: impl Into<Vec<u8>>) -> (SidecarEndpoint, JoinHandle<Vec<u8>>) {
    let response = response.into();
    spawn_server(move |_request| response).await
}

#[tokio::test]
async fn content_length_response_is_returned_exactly() {
    let body = br#"{"model":"multilingual","noul":{"is_spam":0.12}}"#.to_vec();
    let (endpoint, server) = spawn_canned(json_response(&body)).await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");

    let response: HttpResponse = client
        .post_json(b"{}", deadline())
        .await
        .expect("content-length response");

    assert_eq!(
        response,
        HttpResponse {
            status: 200,
            body: body.clone(),
        }
    );

    let request = server.await.expect("fake server task");
    assert!(request.starts_with(b"POST /v1/systemone HTTP/1.1\r\n"));
    assert_eq!(request_body(&request), b"{}");
}

#[tokio::test]
async fn chunked_response_with_extensions_and_trailers_is_decoded() {
    let canned = [
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: application/json\r\n",
        "Transfer-Encoding: chunked\r\n",
        "\r\n",
        "5;name=value\r\nhello\r\n",
        "6;note=\"a;b\"\r\n world\r\n",
        "1\r\n!\r\n",
        "0;last=1\r\nX-Trace: abc\r\nX-Checksum: def\r\n\r\n",
    ]
    .concat()
    .into_bytes();
    let (endpoint, server) = spawn_canned(canned).await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");

    let response = client
        .post_json(b"{}", deadline())
        .await
        .expect("chunked response");

    assert_eq!(response.status, 200);
    assert_eq!(response.body.as_slice(), b"hello world!".as_slice());
    server.abort();
}

#[tokio::test]
async fn http_1_0_response_is_accepted() {
    let canned = b"HTTP/1.0 200 OK\r\nContent-Length: 11\r\n\r\nhello world".to_vec();
    let (endpoint, server) = spawn_canned(canned).await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");

    let response = client
        .post_json(b"{}", deadline())
        .await
        .expect("HTTP/1.0 response");

    assert_eq!(response.status, 200);
    assert_eq!(response.body.as_slice(), b"hello world".as_slice());
    server.abort();
}

#[tokio::test]
async fn server_error_status_is_reported() {
    let canned = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nboom".to_vec();
    let (endpoint, server) = spawn_canned(canned).await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");

    let result = client.post_json(b"{}", deadline()).await;

    assert_eq!(result, Err(ClientError::Status(500)));
    server.abort();
}

#[tokio::test]
async fn oversized_content_length_is_rejected() {
    let canned = b"HTTP/1.1 200 OK\r\nContent-Length: 65\r\n\r\n".to_vec();
    let (endpoint, server) = spawn_canned(canned).await;
    let client = HttpClient::new(endpoint, 64).expect("client for loopback endpoint");

    let result = client.post_json(b"{}", deadline()).await;

    assert_eq!(result, Err(ClientError::TooLarge));
    server.abort();
}

#[tokio::test]
async fn oversized_chunked_body_is_rejected() {
    let canned = [
        "HTTP/1.1 200 OK\r\n",
        "Transfer-Encoding: chunked\r\n",
        "\r\n",
        "A\r\n0123456789\r\n",
        "A\r\n0123456789\r\n",
        "0\r\n\r\n",
    ]
    .concat()
    .into_bytes();
    let (endpoint, server) = spawn_canned(canned).await;
    let client = HttpClient::new(endpoint, 16).expect("client for loopback endpoint");

    let result = client.post_json(b"{}", deadline()).await;

    assert_eq!(result, Err(ClientError::TooLarge));
    server.abort();
}

#[tokio::test]
async fn oversized_header_block_is_rejected() {
    let mut canned = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
    canned.extend(std::iter::repeat_n(b'a', 17 * 1024));
    canned.extend_from_slice(b"\r\n\r\n");
    let (endpoint, server) = spawn_canned(canned).await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");

    let result = client.post_json(b"{}", deadline()).await;

    assert_eq!(result, Err(ClientError::Protocol));
    server.abort();
}

#[tokio::test]
async fn malformed_status_line_is_rejected() {
    let canned = b"HTTP/1.1 2x0 Nope\r\nContent-Length: 0\r\n\r\n".to_vec();
    let (endpoint, server) = spawn_canned(canned).await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");

    let result = client.post_json(b"{}", deadline()).await;

    assert_eq!(result, Err(ClientError::Protocol));
    server.abort();
}

#[tokio::test]
async fn conflicting_content_lengths_are_rejected() {
    let canned = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello".to_vec();
    let (endpoint, server) = spawn_canned(canned).await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");

    let result = client.post_json(b"{}", deadline()).await;

    assert_eq!(result, Err(ClientError::Protocol));
    server.abort();
}

#[tokio::test]
async fn unsupported_transfer_encoding_is_rejected() {
    let canned = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n".to_vec();
    let (endpoint, server) = spawn_canned(canned).await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");

    let result = client.post_json(b"{}", deadline()).await;

    assert_eq!(result, Err(ClientError::Protocol));
    server.abort();
}

#[tokio::test]
async fn ambiguous_chunked_and_content_length_is_rejected() {
    let canned =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n".to_vec();
    let (endpoint, server) = spawn_canned(canned).await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");

    let result = client.post_json(b"{}", deadline()).await;

    assert_eq!(result, Err(ClientError::Protocol));
    server.abort();
}

#[tokio::test]
async fn unsupported_content_encoding_is_rejected() {
    let canned = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n".to_vec();
    let (endpoint, server) = spawn_canned(canned).await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");

    let result = client.post_json(b"{}", deadline()).await;

    assert_eq!(result, Err(ClientError::Protocol));
    server.abort();
}

#[tokio::test]
async fn silent_server_times_out_before_the_deadline() {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind loopback listener");
    let endpoint = endpoint_at(listener.local_addr().expect("listener address").port());
    let server = tokio::spawn(async move {
        let (mut socket, _peer) = timeout(SERVER_WAIT, listener.accept())
            .await
            .expect("accept within the server bound")
            .expect("accept one connection");
        let _ = timeout(SERVER_WAIT, async {
            let mut scratch = [0u8; 1024];
            let _ = socket.read(&mut scratch).await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        })
        .await;
    });

    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");
    let started = Instant::now();
    let result = client
        .post_json(b"{}", Instant::now() + Duration::from_millis(200))
        .await;
    let elapsed = started.elapsed();

    assert_eq!(result, Err(ClientError::Timeout));
    assert!(
        elapsed < Duration::from_secs(2),
        "a 200 ms deadline must fail fast, but took {elapsed:?}"
    );
    server.abort();
}

#[tokio::test]
async fn refused_connection_is_reported() {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind loopback listener");
    let endpoint = endpoint_at(listener.local_addr().expect("listener address").port());
    drop(listener);

    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");
    let result = client.post_json(b"{}", deadline()).await;

    assert_eq!(result, Err(ClientError::Connect));
}

#[tokio::test]
async fn request_headers_and_bearer_token_match_the_contract() {
    let token = "local-token-abc123";
    let (endpoint, server) = spawn_canned(json_response(b"{}")).await;
    let port = endpoint.port();
    let client = HttpClient::new(
        endpoint.with_bearer(token).expect("bearer token"),
        RESPONSE_CAP,
    )
    .expect("client for loopback endpoint");

    client
        .post_json(b"{}", deadline())
        .await
        .expect("response for the header probe");

    let request = server.await.expect("fake server task");
    let lines = request_head_lines(&request);
    assert_eq!(
        lines.first().map(String::as_str),
        Some("POST /v1/systemone HTTP/1.1")
    );
    assert_eq!(lines.len(), 7, "unexpected request headers: {lines:?}");
    assert!(lines.contains(&format!("Host: 127.0.0.1:{port}")));
    assert!(lines.contains(&"Content-Type: application/json".to_owned()));
    assert!(lines.contains(&"Accept: application/json".to_owned()));
    assert!(lines.contains(&"Content-Length: 2".to_owned()));
    assert!(lines.contains(&"Connection: close".to_owned()));
    assert!(lines.contains(&format!("Authorization: Bearer {token}")));
    assert_eq!(request_body(&request), b"{}");
}

#[tokio::test]
async fn request_omits_authorization_without_bearer() {
    let (endpoint, server) = spawn_canned(json_response(b"{}")).await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");

    client
        .post_json(b"{}", deadline())
        .await
        .expect("response for the header probe");

    let request = server.await.expect("fake server task");
    let lines = request_head_lines(&request);
    assert_eq!(lines.len(), 6, "unexpected request headers: {lines:?}");
    assert!(
        !lines
            .iter()
            .any(|line| line.to_ascii_lowercase().starts_with("authorization:")),
        "a client without a bearer must not send Authorization"
    );
}

#[tokio::test]
async fn utf8_json_body_round_trips_byte_for_byte() {
    let body = "{\"subject\":\"Grüße aus 東京 🌍\",\"body\":\"Ça va? — très bien\"}"
        .as_bytes()
        .to_vec();
    let (endpoint, server) = spawn_server(|request| {
        let received = request_body(request).to_vec();
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
            received.len()
        )
        .into_bytes();
        response.extend_from_slice(&received);
        response
    })
    .await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");

    let response = client
        .post_json(&body, deadline())
        .await
        .expect("echoed UTF-8 JSON");

    assert_eq!(response.status, 200);
    assert_eq!(response.body, body);
    assert_eq!(
        String::from_utf8(response.body).expect("valid UTF-8 response body"),
        String::from_utf8(body.clone()).expect("valid UTF-8 request body")
    );

    let request = server.await.expect("fake server task");
    let lines = request_head_lines(&request);
    assert!(
        lines.contains(&format!("Content-Length: {}", body.len())),
        "Content-Length must count bytes, not characters: {lines:?}"
    );
    assert_eq!(request_body(&request), body.as_slice());
}

#[tokio::test]
async fn constructor_rejects_invalid_limits_and_unsafe_endpoint_bytes() {
    let endpoint = endpoint_at(9);

    assert_eq!(
        HttpClient::new(endpoint.clone(), 0).expect_err("zero response cap"),
        ClientError::InvalidEndpoint
    );
    assert_eq!(
        HttpClient::new(endpoint.clone(), 4 * 1024 * 1024 + 1).expect_err("oversized response cap"),
        ClientError::InvalidEndpoint
    );
    assert!(
        HttpClient::new(endpoint.clone(), 4 * 1024 * 1024).is_ok(),
        "4 MiB is the inclusive response cap"
    );

    // `HttpClient::new` repeats the header-safety check defensively, but only
    // `SidecarEndpoint::parse` / `with_bearer` can supply host, path or token
    // bytes. Those constructors are the reachable guard: a control byte must
    // never produce an endpoint, and an accepted endpoint must stay clean.
    for token in [
        "token\rwith-cr",
        "token\nwith-lf",
        "token\0with-nul",
        "token with-space",
    ] {
        assert!(
            endpoint.clone().with_bearer(token).is_err(),
            "token {token:?} could split the request head"
        );
    }

    for raw in [
        "http://127.0.0.1\0:9/v1/systemone",
        "http://127.0.0.1:9/v1/sys\0tem",
        "http://127.0.0.1:9/v1/system\r\nInjected: 1",
        "http://exa\rmple:9/v1/systemone",
        "http://exa\nmple:9/v1/systemone",
    ] {
        if let Ok(parsed) = SidecarEndpoint::parse(raw) {
            for value in [parsed.host(), parsed.path()] {
                assert!(
                    !value.chars().any(|c| matches!(c, '\r' | '\n' | '\0')),
                    "endpoint kept an unsafe byte for {raw:?}: {value:?}"
                );
            }
            assert!(
                HttpClient::new(parsed, RESPONSE_CAP).is_ok(),
                "an accepted endpoint must always build a client: {raw:?}"
            );
        }
    }
}

#[tokio::test]
async fn oversized_request_body_is_rejected() {
    let (endpoint, server) = spawn_canned(json_response(b"{}")).await;
    let client = HttpClient::new(endpoint, RESPONSE_CAP).expect("client for loopback endpoint");
    let body = vec![b'x'; 1024 * 1024 + 1];

    let result = client.post_json(&body, deadline()).await;

    assert_eq!(result, Err(ClientError::TooLarge));
    server.abort();
}
