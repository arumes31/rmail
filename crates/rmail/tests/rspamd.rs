//! Integration tests for the bounded Rspamd `/checkv2` client.
//!
//! Every test uses a loopback `tokio::net::TcpListener` fake server. No
//! external network access and no running Rspamd instance are required.

use rmail::rspamd::{
    CheckRequest, RspamdClient, RspamdConfig, RspamdConfigError, RspamdError, RspamdPolicy,
    RspamdResult,
};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

const SERVER_DEADLINE: Duration = Duration::from_secs(5);

fn client_for(address: SocketAddr, configure: impl FnOnce(&mut RspamdConfig)) -> RspamdClient {
    let mut config = RspamdConfig {
        host: address.ip().to_string(),
        port: address.port(),
        connect_timeout: Duration::from_millis(500),
        request_timeout: Duration::from_secs(2),
        ..RspamdConfig::default()
    };
    configure(&mut config);
    RspamdClient::new(config).expect("test configuration must be valid")
}

async fn serve_once(response: Vec<u8>) -> (SocketAddr, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;
        // The client may drop the connection early after detecting an
        // oversized or malformed response; ignore the resulting write error.
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
        request
    });
    (address, handle)
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = header_end(&request) {
            let expected = end + declared_content_length(&request[..end - 4]);
            if request.len() >= expected {
                request.truncate(expected);
                return request;
            }
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return request,
            Ok(read) => request.extend_from_slice(&chunk[..read]),
        }
    }
}

fn header_end(request: &[u8]) -> Option<usize> {
    request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

fn declared_content_length(head: &[u8]) -> usize {
    String::from_utf8_lossy(head)
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if !name.eq_ignore_ascii_case("content-length") {
                return None;
            }
            value.trim().parse().ok()
        })
        .unwrap_or(0)
}

fn json_response(body: &str) -> Vec<u8> {
    let body = body.as_bytes();
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

async fn check_json(body: &str) -> RspamdResult {
    let (address, server) = serve_once(json_response(body)).await;
    let client = client_for(address, |_| {});
    let result = client
        .check(&CheckRequest::new(b"Subject: test\r\n\r\nbody\r\n"))
        .await
        .unwrap();
    timeout(SERVER_DEADLINE, server).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn posts_to_checkv2_and_parses_response() {
    let response = json_response(
        r#"{
            "score": 6.5,
            "required_score": 15.0,
            "action": "add header",
            "symbols": {
                "TEST_SYMBOL": {"name": "TEST_SYMBOL", "score": 6.5},
                "OTHER": {"score": 0.5}
            },
            "messages": {"TEST_SYMBOL": "matched local test rule"}
        }"#,
    );
    let (address, server) = serve_once(response).await;
    let client = client_for(address, |_| {});
    let message = b"From: sender@example.test\r\nSubject: test\r\n\r\nbody\r\n";
    let recipients = ["rcpt@example.test"];
    let request = CheckRequest {
        hostname: Some("mail-out.example.test"),
        message,
        sender: Some("sender@example.test"),
        recipients: &recipients,
        helo: Some("mx.example.test"),
        client_ip: Some("192.0.2.10".parse().unwrap()),
        user: Some("alice@example.test"),
    };

    let result = client.check(&request).await.unwrap();
    assert_eq!(result.score, 6.5);
    assert_eq!(result.required_score, 15.0);
    assert_eq!(result.action, RspamdPolicy::AddHeader);
    assert_eq!(result.effective_policy(), RspamdPolicy::AddHeader);
    assert!(!result.score_at_or_above_required());
    assert_eq!(result.symbols.len(), 2);
    assert!(
        result
            .symbols
            .iter()
            .any(|symbol| symbol.name == "TEST_SYMBOL" && symbol.score == 6.5)
    );
    assert!(result.messages.iter().any(|message| {
        message.symbol == "TEST_SYMBOL" && message.message == "matched local test rule"
    }));

    let raw = timeout(SERVER_DEADLINE, server).await.unwrap().unwrap();
    let body_start = header_end(&raw).unwrap();
    let head = String::from_utf8_lossy(&raw[..body_start - 4]);
    assert!(head.starts_with("POST /checkv2 HTTP/1.1\r\n"), "{head}");
    assert!(head.contains(&format!("\r\nHost: {address}")), "{head}");
    assert!(
        head.contains(&format!("\r\nContent-Length: {}\r\n", message.len())),
        "{head}"
    );
    assert!(head.contains("\r\nConnection: close\r\n"), "{head}");
    assert!(head.contains("\r\nFrom: sender@example.test\r\n"), "{head}");
    assert!(head.contains("\r\nRcpt: rcpt@example.test\r\n"), "{head}");
    assert!(head.contains("\r\nHelo: mx.example.test\r\n"), "{head}");
    assert!(head.contains("\r\nIP: 192.0.2.10\r\n"), "{head}");
    assert!(
        head.contains("\r\nHostname: mail-out.example.test\r\n"),
        "{head}"
    );
    assert!(head.contains("\r\nUser: alice@example.test\r\n"), "{head}");
    assert!(head.contains("\r\nQueue-Id: "), "{head}");
    assert_eq!(&raw[body_start..], message);
}

#[tokio::test]
async fn malformed_json_is_rejected() {
    let (address, server) = serve_once(json_response("{\"score\": 1.0,")).await;
    let client = client_for(address, |_| {});
    let error = client
        .check(&CheckRequest::new(b"Subject: test\r\n\r\nbody\r\n"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, RspamdError::MalformedResponse(_)),
        "{error:?}"
    );
    timeout(SERVER_DEADLINE, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn oversized_response_is_rejected() {
    let (address, server) = serve_once(json_response(&"x".repeat(4096))).await;
    let client = client_for(address, |config| {
        config.max_response_bytes = 256;
        config.max_header_bytes = 128;
    });
    let error = client
        .check(&CheckRequest::new(b"message"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, RspamdError::ResponseTooLarge { limit: 256 }),
        "{error:?}"
    );
    timeout(SERVER_DEADLINE, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn slow_response_times_out() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request(&mut stream).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let client = client_for(address, |config| {
        config.connect_timeout = Duration::from_millis(100);
        config.request_timeout = Duration::from_millis(250);
    });
    let error = client
        .check(&CheckRequest::new(b"message"))
        .await
        .unwrap_err();
    assert!(matches!(error, RspamdError::RequestTimeout), "{error:?}");
    server.abort();
}

#[tokio::test]
async fn connection_failure_is_unavailable() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);

    let client = client_for(address, |_| {});
    let error = client
        .check(&CheckRequest::new(b"message"))
        .await
        .unwrap_err();
    assert!(matches!(error, RspamdError::Connect(_)), "{error:?}");
    assert_eq!(
        client.check_policy(&CheckRequest::new(b"message")).await,
        RspamdPolicy::Unavailable
    );
}

#[tokio::test]
async fn unknown_and_malformed_actions_fail_closed() {
    for body in [
        r#"{"score": 20.0, "required_score": 15.0, "action": "quarantine"}"#,
        r#"{"score": 20.0, "required_score": 15.0, "action": 7}"#,
        r#"{"score": 20.0, "required_score": 15.0}"#,
    ] {
        let result = check_json(body).await;
        assert_eq!(result.action, RspamdPolicy::Unavailable, "{body}");
        assert_eq!(
            result.effective_policy(),
            RspamdPolicy::Unavailable,
            "{body}"
        );
    }
}

#[tokio::test]
async fn score_boundaries_are_inclusive_and_contradictions_fail_closed() {
    let below =
        check_json(r#"{"score": 14.999, "required_score": 15.0, "action": "no action"}"#).await;
    assert_eq!(below.action, RspamdPolicy::Accept);
    assert!(!below.score_at_or_above_required());
    assert_eq!(below.effective_policy(), RspamdPolicy::Accept);

    let at_threshold =
        check_json(r#"{"score": 15.0, "required_score": 15.0, "action": "reject"}"#).await;
    assert!(at_threshold.score_at_or_above_required());
    assert_eq!(at_threshold.action, RspamdPolicy::Reject);
    assert_eq!(at_threshold.effective_policy(), RspamdPolicy::Reject);

    let contradictory =
        check_json(r#"{"score": 15.0, "required_score": 15.0, "action": "add header"}"#).await;
    assert_eq!(contradictory.action, RspamdPolicy::AddHeader);
    assert_eq!(contradictory.effective_policy(), RspamdPolicy::Unavailable);
}

#[tokio::test]
async fn oversized_request_is_rejected_before_network_io() {
    let config = RspamdConfig {
        max_request_bytes: 64,
        ..RspamdConfig::default()
    };
    let client = RspamdClient::new(config).unwrap();
    let message = [b'x'; 128];
    let error = client
        .check(&CheckRequest::new(&message))
        .await
        .unwrap_err();
    assert!(
        matches!(error, RspamdError::RequestTooLarge { limit: 64, .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn control_characters_in_context_headers_are_rejected() {
    let client = RspamdClient::new(RspamdConfig::default()).unwrap();
    let request = CheckRequest {
        hostname: None,
        message: b"message",
        sender: Some("sender@example.test\r\nX-Injected: 1"),
        recipients: &[],
        helo: None,
        client_ip: None,
        user: None,
    };
    let error = client.check(&request).await.unwrap_err();
    assert!(
        matches!(error, RspamdError::InvalidRequestHeader { field: "From" }),
        "{error:?}"
    );
}

#[tokio::test]
async fn response_header_count_is_bounded() {
    let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
    for index in 0..16 {
        response.extend_from_slice(format!("X-Test-{index}: value\r\n").as_bytes());
    }
    response.extend_from_slice(b"Content-Length: 2\r\n\r\n{}");

    let (address, server) = serve_once(response).await;
    let client = client_for(address, |config| config.max_headers = 4);
    let error = client
        .check(&CheckRequest::new(b"message"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, RspamdError::TooManyHeaders { limit: 4 }),
        "{error:?}"
    );
    timeout(SERVER_DEADLINE, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn response_header_block_size_is_bounded() {
    let response = format!(
        "HTTP/1.1 200 OK\r\nX-Padding: {}\r\nContent-Length: 2\r\n\r\n{{}}",
        "a".repeat(512)
    );
    let (address, server) = serve_once(response.into_bytes()).await;
    let client = client_for(address, |config| {
        config.max_response_bytes = 1024;
        config.max_header_bytes = 128;
    });
    let error = client
        .check(&CheckRequest::new(b"message"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, RspamdError::HeaderBlockTooLarge { limit: 128 }),
        "{error:?}"
    );
    timeout(SERVER_DEADLINE, server).await.unwrap().unwrap();
}

#[test]
fn configuration_validation_rejects_invalid_values() {
    let valid = RspamdConfig::default();
    assert_eq!(valid.validate(), Ok(()));

    let mut config = valid.clone();
    config.host.clear();
    assert_eq!(config.validate(), Err(RspamdConfigError::EmptyHost));

    let mut config = valid.clone();
    config.host = "a".repeat(254);
    assert_eq!(config.validate(), Err(RspamdConfigError::HostTooLong));

    let mut config = valid.clone();
    config.host = "bad host".to_owned();
    assert_eq!(config.validate(), Err(RspamdConfigError::InvalidHost));

    let mut config = valid.clone();
    config.host = "example.test\r\nX-Injected: 1".to_owned();
    assert_eq!(config.validate(), Err(RspamdConfigError::InvalidHost));

    let mut config = valid.clone();
    config.host = "-leading.test".to_owned();
    assert_eq!(config.validate(), Err(RspamdConfigError::InvalidHost));

    let mut config = valid.clone();
    config.port = 0;
    assert_eq!(config.validate(), Err(RspamdConfigError::InvalidPort));

    let mut config = valid.clone();
    config.path = "checkv2".to_owned();
    assert_eq!(config.validate(), Err(RspamdConfigError::InvalidPath));

    let mut config = valid.clone();
    config.path = "/check v2".to_owned();
    assert_eq!(config.validate(), Err(RspamdConfigError::InvalidPath));

    let mut config = valid.clone();
    config.connect_timeout = Duration::ZERO;
    assert_eq!(
        config.validate(),
        Err(RspamdConfigError::ZeroTimeout {
            field: "connect_timeout"
        })
    );

    let mut config = valid.clone();
    config.request_timeout = Duration::ZERO;
    assert_eq!(
        config.validate(),
        Err(RspamdConfigError::ZeroTimeout {
            field: "request_timeout"
        })
    );

    let mut config = valid.clone();
    config.connect_timeout = Duration::from_secs(6);
    config.request_timeout = Duration::from_secs(5);
    assert_eq!(
        config.validate(),
        Err(RspamdConfigError::ConnectTimeoutExceedsRequest)
    );

    let mut config = valid.clone();
    config.request_timeout = Duration::from_secs(301);
    assert_eq!(
        config.validate(),
        Err(RspamdConfigError::TimeoutLimitExceeded {
            field: "request_timeout"
        })
    );

    let mut config = valid.clone();
    config.max_request_bytes = 0;
    assert_eq!(
        config.validate(),
        Err(RspamdConfigError::ZeroLimit {
            field: "max_request_bytes"
        })
    );

    let mut config = valid.clone();
    config.max_request_bytes = 64 * 1024 * 1024 + 1;
    assert_eq!(
        config.validate(),
        Err(RspamdConfigError::LimitExceeded {
            field: "max_request_bytes"
        })
    );

    let mut config = valid.clone();
    config.max_response_bytes = 0;
    assert_eq!(
        config.validate(),
        Err(RspamdConfigError::ZeroLimit {
            field: "max_response_bytes"
        })
    );

    let mut config = valid.clone();
    config.max_header_bytes = 0;
    assert_eq!(
        config.validate(),
        Err(RspamdConfigError::ZeroLimit {
            field: "max_header_bytes"
        })
    );

    let mut config = valid.clone();
    config.max_response_bytes = 1024;
    config.max_header_bytes = 2048;
    assert_eq!(
        config.validate(),
        Err(RspamdConfigError::HeaderBudgetExceedsResponse)
    );

    let mut config = valid.clone();
    config.max_headers = 0;
    assert_eq!(
        config.validate(),
        Err(RspamdConfigError::ZeroLimit {
            field: "max_headers"
        })
    );

    let mut config = valid;
    config.max_headers = 257;
    assert_eq!(
        config.validate(),
        Err(RspamdConfigError::LimitExceeded {
            field: "max_headers"
        })
    );
}
