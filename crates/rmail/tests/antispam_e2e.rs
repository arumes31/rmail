//! End-to-end integration coverage for the local antispam pipeline.
//!
//! Each async test binds a loopback `TcpListener` that serves the real
//! `/v1/systemone` and `/completion` wire shapes on exactly one connection, and
//! then drives `rmail::antispam::evaluate` against it. The fake servers are
//! bounded by a wall-clock join timeout (or aborted explicitly) so a bug cannot
//! stall the suite.
//!
//! A separate, non-networked test parses `lab/antispam/corpus.jsonl` and proves
//! that every record maps to a bounded `MessageSnapshot`. That test checks
//! mechanics and provenance only; it makes no claim about model accuracy.
//!
//! The single `#[ignore]`d test evaluates the same corpus against real local
//! sidecars when `RMAIL_ANTISPAM_CLASSIFIER_URL` is set. It never runs in the
//! normal suite.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use rmail::antispam::{
    AntispamConfig, AntispamError, AttachmentDescriptor, Disposition, Limits, MessageSnapshot,
    ReasonCode, SidecarEndpoint, SnapshotParts, Thresholds, Tier, UnavailableReason, Verdict,
    evaluate,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::sleep;
use url::{Host, Url};

/// Path served by the fake Jev/Laya classifier.
const CLASSIFIER_PATH: &str = "/v1/systemone";
/// Path served by the fake llama.cpp completion endpoint.
const LLM_PATH: &str = "/completion";
/// Upper bound for one fake-server wait. Every evaluated deadline is shorter.
const SERVER_WAIT: Duration = Duration::from_secs(5);
/// Bound on a request body read by the fake server.
const FAKE_REQUEST_CAP: usize = 2 * 1024 * 1024;
/// Corpus location relative to `CARGO_MANIFEST_DIR` (`crates/rmail`).
const CORPUS_RELATIVE_PATH: &str = "../../lab/antispam/corpus.jsonl";
/// The corpus contract fixes the record count for this version.
const CORPUS_RECORD_COUNT: usize = 80;
/// SPDX identifier required for every corpus record.
const CORPUS_LICENSE: &str = "CC0-1.0";
const CORPUS_LABELS: [&str; 5] = ["ham", "spam", "phishing", "bulk", "auto_reply"];
const CORPUS_LANGUAGES: [&str; 2] = ["de", "en"];

// ---------------------------------------------------------------------------
// Fake sidecars
// ---------------------------------------------------------------------------

/// A canned HTTP response, optionally delayed to exercise the deadline.
#[derive(Clone)]
struct FakeReply {
    status: u16,
    body: Vec<u8>,
    delay: Duration,
}

impl FakeReply {
    fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            body: body.into(),
            delay: Duration::ZERO,
        }
    }

    fn status(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            body: body.into(),
            delay: Duration::ZERO,
        }
    }

    fn slow(delay: Duration, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            body: body.into(),
            delay,
        }
    }
}

/// Spawn a loopback server for `path` that answers `connections` requests and
/// then exits. Every accepted socket is read to completion before the reply is
/// written, so the client never sees a reset caused by unread request bytes.
async fn spawn_sidecar(
    path: &str,
    reply: FakeReply,
    connections: usize,
) -> (SidecarEndpoint, JoinHandle<()>) {
    assert!(
        connections > 0,
        "a fake sidecar needs at least one connection"
    );
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind fake sidecar");
    let port = listener
        .local_addr()
        .expect("fake sidecar listener address")
        .port();
    let endpoint = SidecarEndpoint::parse(&format!("http://127.0.0.1:{port}{path}"))
        .expect("fake sidecar endpoint parses");
    let handle = tokio::spawn(async move {
        for _ in 0..connections {
            let Ok((mut socket, _peer)) = listener.accept().await else {
                return;
            };
            let _ = tokio::time::timeout(SERVER_WAIT, read_request(&mut socket)).await;
            if !reply.delay.is_zero() {
                sleep(reply.delay).await;
            }
            let response = http_response(reply.status, &reply.body);
            let _ = socket.write_all(&response).await;
            let _ = socket.flush().await;
            let _ = socket.shutdown().await;
        }
    });
    (endpoint, handle)
}

/// A classifier that serves one realistic Laya response with caller-chosen
/// spam and phishing probabilities.
async fn spawn_classifier(spam: f32, phishing: f32) -> (SidecarEndpoint, JoinHandle<()>) {
    spawn_sidecar(
        CLASSIFIER_PATH,
        FakeReply::ok(classifier_response(spam, phishing)),
        1,
    )
    .await
}

/// One tier-2 answer. The default is the canonical fixture
/// `{"is_spam":true,"is_phishing":false,"risk":2,"reason":"bulk"}`; tests that
/// need the highest score band override `risk`.
#[derive(Clone, Copy)]
struct LlmFixture {
    is_spam: bool,
    is_phishing: bool,
    risk: u8,
    reason: &'static str,
}

impl Default for LlmFixture {
    fn default() -> Self {
        Self {
            is_spam: true,
            is_phishing: false,
            risk: 2,
            reason: "bulk",
        }
    }
}

impl LlmFixture {
    fn content(self) -> String {
        let is_spam = self.is_spam;
        let is_phishing = self.is_phishing;
        let risk = self.risk;
        let reason = self.reason;
        format!(
            r#"{{"is_spam":{is_spam},"is_phishing":{is_phishing},"risk":{risk},"reason":"{reason}"}}"#
        )
    }
}

/// A llama.cpp completion endpoint that returns one answer object in
/// `content`.
async fn spawn_llm(fixture: LlmFixture) -> (SidecarEndpoint, JoinHandle<()>) {
    let envelope = json!({ "content": fixture.content() })
        .to_string()
        .into_bytes();
    spawn_sidecar(LLM_PATH, FakeReply::ok(envelope), 1).await
}

/// An endpoint on a port with no listener. A connection attempt is refused
/// immediately on loopback.
async fn closed_endpoint(path: &str) -> SidecarEndpoint {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind temporary listener");
    let port = listener
        .local_addr()
        .expect("temporary listener address")
        .port();
    drop(listener);
    SidecarEndpoint::parse(&format!("http://127.0.0.1:{port}{path}"))
        .expect("closed endpoint parses")
}

/// Join a fake server, failing the test instead of hanging if it never exits.
async fn wait_for_server(handle: JoinHandle<()>) {
    tokio::time::timeout(SERVER_WAIT, handle)
        .await
        .expect("fake sidecar finishes within the bound")
        .expect("fake sidecar task does not panic");
}

/// A realistic Laya `/v1/systemone` answer with usage and routing metadata.
fn classifier_response(spam: f32, phishing: f32) -> Vec<u8> {
    json!({
        "model": "laya-rl-agent",
        "answers": {
            "is_spam": { "type": "noul", "noul": spam },
            "is_phishing": { "type": "noul", "noul": phishing },
            "is_bulk": { "type": "noul", "noul": 0.10_f32 },
            "is_auto_reply": { "type": "noul", "noul": 0.02_f32 },
            "risk": {
                "type": "score",
                "score": 1.0_f32,
                "probabilities": {
                    "0": 0.05_f32,
                    "1": 0.55_f32,
                    "2": 0.30_f32,
                    "3": 0.10_f32
                },
                "confidence": 0.82_f32
            }
        },
        "usage": {
            "prompt_tokens": 640,
            "completion_tokens": 8,
            "reasoning_tokens": 0
        },
        "routing": {
            "agent": "laya",
            "policy": "default",
            "model": "multilingual"
        }
    })
    .to_string()
    .into_bytes()
}

fn http_response(status: u16, body: &[u8]) -> Vec<u8> {
    let reason = if status == 200 { "OK" } else { "Error" };
    let mut response = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

fn request_head_end(request: &[u8]) -> Option<usize> {
    request.windows(4).position(|window| window == b"\r\n\r\n")
}

fn request_total_len(request: &[u8], head_end: usize) -> Option<usize> {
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

async fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut scratch = [0u8; 4096];
    loop {
        let complete = request_head_end(&request).is_some_and(|head_end| {
            request_total_len(&request, head_end).is_some_and(|total| request.len() >= total)
        });
        if complete {
            return request;
        }
        if request.len() > FAKE_REQUEST_CAP {
            return request;
        }
        match socket.read(&mut scratch).await {
            Ok(0) | Err(_) => return request,
            Ok(read) => request.extend_from_slice(&scratch[..read]),
        }
    }
}

// ---------------------------------------------------------------------------
// Configuration and snapshot fixtures
// ---------------------------------------------------------------------------

fn config_with(
    classifier: Option<SidecarEndpoint>,
    llm: Option<SidecarEndpoint>,
) -> AntispamConfig {
    config_with_limits(classifier, llm, Limits::default())
}

fn config_with_limits(
    classifier: Option<SidecarEndpoint>,
    llm: Option<SidecarEndpoint>,
    limits: Limits,
) -> AntispamConfig {
    AntispamConfig::new(classifier, llm, Thresholds::default(), limits)
        .expect("valid antispam config")
}

/// A short, fully aligned message. Its heuristics score is exactly `-0.30`
/// (the aligned-authentication bonus), which keeps every verdict deterministic.
fn clean_snapshot() -> MessageSnapshot {
    MessageSnapshot::build(
        SnapshotParts {
            helo: Some("mx.example.com".to_owned()),
            peer_ip: Some("192.0.2.10".parse().expect("peer ip")),
            mail_from: Some("alice@example.com".to_owned()),
            rcpt_count: 1,
            from: vec!["Alice <alice@example.com>".to_owned()],
            return_path: vec!["bounce@example.com".to_owned()],
            reply_to: Vec::new(),
            subject: Some("Project status".to_owned()),
            message_id: Some("<20261108.100000.001@example.com>".to_owned()),
            date: Some("Sun, 8 Nov 2026 10:00:00 +0000".to_owned()),
            received: vec![
                "from mx.example.com (mx.example.com [192.0.2.10]) by mx.example.com \
                 with ESMTPS id 4Xk2p1 for <alice@example.com>; \
                 Sun, 8 Nov 2026 10:00:00 +0000"
                    .to_owned(),
            ],
            auth_results: vec![
                "mx.example.com; spf=pass smtp.mailfrom=example.com; \
                 dkim=pass header.d=example.com; dmarc=pass header.from=example.com"
                    .to_owned(),
            ],
            auth_results_trusted: true,
            body_text: Some(
                "Hi Alice, the report is attached. See you at the meeting on Monday.".to_owned(),
            ),
            urls: Vec::new(),
            attachments: Vec::new(),
            html_only: false,
        },
        &Limits::default(),
    )
    .expect("clean snapshot builds")
}

// ---------------------------------------------------------------------------
// Pipeline tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn clean_classifier_without_llm_is_delivered() {
    let snapshot = clean_snapshot();
    let (classifier, server) = spawn_classifier(0.05, 0.0).await;
    let config = config_with(Some(classifier), None);

    let outcome = evaluate(&config, &snapshot).await.expect("evaluate");

    assert_eq!(outcome.verdict, Verdict::Clean);
    assert_eq!(outcome.verdict.disposition(), Disposition::Deliver);
    assert!(!outcome.evidence.tier2_invoked);
    assert!(!outcome.evidence.degraded);
    assert_eq!(outcome.evidence.digest.len(), 32);
    assert_eq!(outcome.evidence.digest, snapshot.digest());
    assert!(outcome.evidence.snapshot_bytes > 0);
    assert_eq!(
        outcome.evidence.snapshot_bytes,
        snapshot.state_bytes().len()
    );
    assert!(outcome.evidence.llm.is_none());
    let classifier_evidence = outcome
        .evidence
        .classifier
        .expect("classifier evidence is present");
    assert_eq!(classifier_evidence.model, "laya-rl-agent");

    wait_for_server(server).await;
}

#[tokio::test]
async fn spam_classifier_without_llm_is_quarantined() {
    let snapshot = clean_snapshot();
    let (classifier, server) = spawn_classifier(0.95, 0.0).await;
    let config = config_with(Some(classifier), None);

    let outcome = evaluate(&config, &snapshot).await.expect("evaluate");

    assert_eq!(outcome.verdict, Verdict::Spam);
    assert_eq!(outcome.verdict.disposition(), Disposition::Quarantine);
    assert!(!outcome.evidence.tier2_invoked);
    assert!(!outcome.evidence.degraded);
    assert!(outcome.evidence.llm.is_none());

    wait_for_server(server).await;
}

#[tokio::test]
async fn gray_classifier_with_spam_llm_is_quarantined() {
    let snapshot = clean_snapshot();
    let (classifier, classifier_server) = spawn_classifier(0.65, 0.0).await;
    let (llm, llm_server) = spawn_llm(LlmFixture {
        risk: 3,
        ..LlmFixture::default()
    })
    .await;
    let config = config_with(Some(classifier), Some(llm));

    let outcome = evaluate(&config, &snapshot).await.expect("evaluate");

    assert_eq!(outcome.verdict, Verdict::Spam);
    assert_eq!(outcome.verdict.disposition(), Disposition::Quarantine);
    assert!(outcome.evidence.tier2_invoked);
    assert!(!outcome.evidence.degraded);
    let llm_evidence = outcome.evidence.llm.expect("LLM evidence is present");
    assert_eq!(llm_evidence.model, "qwen2.5-0.5b-instruct-q4_k_m");
    assert!(llm_evidence.is_spam);
    assert!(!llm_evidence.is_phishing);
    assert_eq!(llm_evidence.risk, 3);
    assert_eq!(llm_evidence.reason, ReasonCode::Bulk);

    wait_for_server(classifier_server).await;
    wait_for_server(llm_server).await;
}

#[tokio::test]
async fn gray_classifier_with_unreachable_llm_is_held_not_clean() {
    let snapshot = clean_snapshot();
    let (classifier, server) = spawn_classifier(0.50, 0.0).await;
    let llm = closed_endpoint(LLM_PATH).await;
    let config = config_with(Some(classifier), Some(llm));

    let outcome = evaluate(&config, &snapshot).await.expect("evaluate");

    // Not delivered on the tier-1 score alone: the caller holds and retries.
    assert!(matches!(
        outcome.verdict,
        Verdict::Unavailable {
            tier: Tier::Llm,
            ..
        }
    ));
    assert!(outcome.evidence.tier2_invoked);
    assert!(outcome.evidence.degraded);
    assert!(outcome.evidence.llm.is_none());
    assert!(outcome.evidence.classifier.is_some());

    wait_for_server(server).await;
}

#[tokio::test]
async fn gray_classifier_with_a_broken_llm_answer_is_suspect_not_held() {
    let snapshot = clean_snapshot();
    let (classifier, classifier_server) = spawn_classifier(0.50, 0.0).await;
    let (llm, llm_server) =
        spawn_sidecar(LLM_PATH, FakeReply::ok(b"{\"content\":\"no\"}".to_vec()), 1).await;
    let config = config_with(Some(classifier), Some(llm));

    let outcome = evaluate(&config, &snapshot).await.expect("evaluate");

    // A retry would get the same answer: delivered on the tier-1 score.
    assert_eq!(outcome.verdict, Verdict::Suspect);
    assert!(outcome.evidence.degraded);
    assert!(outcome.evidence.tier2_invoked);

    wait_for_server(classifier_server).await;
    wait_for_server(llm_server).await;
}

#[tokio::test]
async fn degraded_low_gray_edge_never_becomes_clean() {
    let snapshot = clean_snapshot();
    let (classifier, server) = spawn_classifier(0.35, 0.0).await;
    let llm = closed_endpoint(LLM_PATH).await;
    let config = config_with(Some(classifier), Some(llm));

    let outcome = evaluate(&config, &snapshot).await.expect("evaluate");

    assert!(matches!(
        outcome.verdict,
        Verdict::Unavailable {
            tier: Tier::Llm,
            ..
        }
    ));
    assert!(outcome.evidence.degraded);
    assert!(outcome.evidence.tier2_invoked);

    wait_for_server(server).await;
}

#[tokio::test]
async fn unreachable_classifier_is_unavailable() {
    let snapshot = clean_snapshot();
    let classifier = closed_endpoint(CLASSIFIER_PATH).await;
    let config = config_with(Some(classifier), None);

    let outcome = evaluate(&config, &snapshot).await.expect("evaluate");

    assert_eq!(
        outcome.verdict,
        Verdict::Unavailable {
            tier: Tier::Classifier,
            reason: UnavailableReason::Connect,
        }
    );
    assert_eq!(outcome.verdict.disposition(), Disposition::Unavailable);
    assert!(outcome.evidence.classifier.is_none());
    assert!(!outcome.evidence.tier2_invoked);
    assert!(!outcome.evidence.degraded);
}

#[tokio::test]
async fn classifier_status_500_is_unavailable() {
    let snapshot = clean_snapshot();
    let (classifier, server) =
        spawn_sidecar(CLASSIFIER_PATH, FakeReply::status(500, b"boom".to_vec()), 1).await;
    let config = config_with(Some(classifier), None);

    let outcome = evaluate(&config, &snapshot).await.expect("evaluate");

    assert_eq!(
        outcome.verdict,
        Verdict::Unavailable {
            tier: Tier::Classifier,
            reason: UnavailableReason::Status(500),
        }
    );
    assert_eq!(outcome.verdict.disposition(), Disposition::Unavailable);
    assert!(outcome.evidence.classifier.is_none());

    wait_for_server(server).await;
}

#[tokio::test]
async fn classifier_invalid_json_is_unavailable() {
    let snapshot = clean_snapshot();
    let (classifier, server) = spawn_sidecar(
        CLASSIFIER_PATH,
        FakeReply::ok(b"this is not a classifier answer".to_vec()),
        1,
    )
    .await;
    let config = config_with(Some(classifier), None);

    let outcome = evaluate(&config, &snapshot).await.expect("evaluate");

    assert_eq!(
        outcome.verdict,
        Verdict::Unavailable {
            tier: Tier::Classifier,
            reason: UnavailableReason::InvalidAnswer,
        }
    );
    assert_eq!(outcome.verdict.disposition(), Disposition::Unavailable);
    assert!(outcome.evidence.classifier.is_none());

    wait_for_server(server).await;
}

#[tokio::test]
async fn slow_classifier_hits_the_timeout() {
    let snapshot = clean_snapshot();
    let (classifier, server) = spawn_sidecar(
        CLASSIFIER_PATH,
        FakeReply::slow(Duration::from_secs(2), classifier_response(0.10, 0.0)),
        1,
    )
    .await;
    let limits = Limits {
        classifier_timeout: Duration::from_millis(100),
        ..Limits::default()
    };
    let config = config_with_limits(Some(classifier), None, limits);

    let outcome = evaluate(&config, &snapshot).await.expect("evaluate");

    assert_eq!(
        outcome.verdict,
        Verdict::Unavailable {
            tier: Tier::Classifier,
            reason: UnavailableReason::Timeout,
        }
    );
    assert_eq!(outcome.verdict.disposition(), Disposition::Unavailable);
    assert!(outcome.evidence.classifier.is_none());

    // The fake server is still sleeping; abort it so the test ends promptly.
    server.abort();
    let _ = server.await;
}

#[test]
fn llm_fixture_matches_the_wire_contract() {
    assert_eq!(
        LlmFixture::default().content(),
        r#"{"is_spam":true,"is_phishing":false,"risk":2,"reason":"bulk"}"#
    );
}

#[test]
fn llm_without_classifier_is_invalid_config() {
    let llm = SidecarEndpoint::parse("http://127.0.0.1:9/completion").expect("llm endpoint parses");

    let result = AntispamConfig::new(None, Some(llm), Thresholds::default(), Limits::default());

    assert!(matches!(result, Err(AntispamError::InvalidConfig)));
}

// ---------------------------------------------------------------------------
// Corpus contract
// ---------------------------------------------------------------------------

fn corpus_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(CORPUS_RELATIVE_PATH)
}

/// Read `corpus.jsonl` and parse every non-empty line as one JSON object.
fn load_corpus() -> Vec<Value> {
    let text = std::fs::read_to_string(corpus_path()).expect("read corpus.jsonl");
    let mut records = Vec::new();
    for (index, line) in text.lines().enumerate() {
        assert!(
            !line.trim().is_empty(),
            "corpus line {} must not be blank",
            index + 1
        );
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|_| panic!("corpus line {} is not valid JSON", index + 1));
        records.push(value);
    }
    assert_eq!(
        records.len(),
        CORPUS_RECORD_COUNT,
        "the corpus contract fixes the record count"
    );
    records
}

fn optional_text(parts: &Value, key: &str) -> Option<String> {
    parts.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn text_list(parts: &Value, key: &str) -> Vec<String> {
    parts
        .get(key)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("parts.{key} must be an array"))
        .iter()
        .map(|item| {
            item.as_str()
                .unwrap_or_else(|| panic!("parts.{key} entries must be strings"))
                .to_owned()
        })
        .collect()
}

fn attachments_from(parts: &Value) -> Vec<AttachmentDescriptor> {
    parts
        .get("attachments")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("parts.attachments must be an array"))
        .iter()
        .map(|item| AttachmentDescriptor {
            name: item
                .get("name")
                .and_then(Value::as_str)
                .expect("attachment name")
                .to_owned(),
            media_type: item
                .get("media_type")
                .and_then(Value::as_str)
                .expect("attachment media type")
                .to_owned(),
            size: item
                .get("size")
                .and_then(Value::as_u64)
                .expect("attachment size"),
            sha256: item
                .get("sha256")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
        .collect()
}

fn snapshot_from_record(record: &Value) -> MessageSnapshot {
    let parts = record.get("parts").expect("record parts");
    snapshot_from_parts(parts)
}

fn snapshot_from_parts(parts: &Value) -> MessageSnapshot {
    let rcpt_count = parts
        .get("rcpt_count")
        .and_then(Value::as_u64)
        .expect("rcpt_count");
    let built = SnapshotParts {
        helo: optional_text(parts, "helo"),
        peer_ip: parts
            .get("peer_ip")
            .and_then(Value::as_str)
            .map(|value| value.parse::<IpAddr>().expect("peer_ip is an IP address")),
        mail_from: optional_text(parts, "mail_from"),
        rcpt_count: usize::try_from(rcpt_count).expect("rcpt_count fits usize"),
        from: text_list(parts, "from"),
        return_path: text_list(parts, "return_path"),
        reply_to: text_list(parts, "reply_to"),
        subject: optional_text(parts, "subject"),
        message_id: optional_text(parts, "message_id"),
        date: optional_text(parts, "date"),
        received: text_list(parts, "received"),
        auth_results: text_list(parts, "auth_results"),
        // Corpus auth data is synthetic and untrusted by construction.
        auth_results_trusted: false,
        body_text: optional_text(parts, "body_text"),
        urls: text_list(parts, "urls"),
        attachments: attachments_from(parts),
        html_only: parts
            .get("html_only")
            .and_then(Value::as_bool)
            .expect("html_only is a boolean"),
    };
    MessageSnapshot::build(built, &Limits::default())
        .unwrap_or_else(|error| panic!("corpus record snapshot rejected: {error:?}"))
}

fn assert_bounded_snapshot(snapshot: &MessageSnapshot) {
    let limits = Limits::default();
    assert!(!snapshot.state_bytes().is_empty());
    assert!(snapshot.state_bytes().len() <= limits.max_state_bytes);
    assert!(snapshot.urls().len() <= limits.max_urls);
    assert!(snapshot.attachments().len() <= limits.max_attachments);
    assert!(snapshot.received().len() <= limits.max_received);
    assert!(snapshot.auth_results().len() <= limits.max_auth_results);
    assert!(
        snapshot
            .body_text()
            .is_none_or(|body| body.chars().count() <= limits.max_body_chars)
    );
    assert_eq!(snapshot.digest().len(), 32);
}

enum CorpusUrlHost {
    Domain(String),
    Ip,
}

fn find_scheme(text: &str) -> Option<usize> {
    match (text.find("http://"), text.find("https://")) {
        (Some(http), Some(https)) => Some(http.min(https)),
        (Some(http), None) => Some(http),
        (None, Some(https)) => Some(https),
        (None, None) => None,
    }
}

/// Collect URL hosts from arbitrary text. Unparsable URL-looking substrings
/// are ignored here; the structured `urls` list is checked strictly.
fn url_hosts(text: &str) -> Vec<CorpusUrlHost> {
    let mut hosts = Vec::new();
    let mut remainder = text;
    while let Some(start) = find_scheme(remainder) {
        let Some(candidate) = remainder.get(start..) else {
            break;
        };
        let end = candidate
            .find(|character: char| {
                character.is_ascii_whitespace() || matches!(character, '<' | '>' | '"' | '\'')
            })
            .unwrap_or(candidate.len());
        let Some(raw) = candidate.get(..end) else {
            break;
        };
        let raw = raw.trim_end_matches(['.', ',', ';', ')', ']']);
        if let Ok(url) = Url::parse(raw) {
            match url.host() {
                Some(Host::Domain(domain)) => {
                    hosts.push(CorpusUrlHost::Domain(domain.to_owned()));
                }
                Some(Host::Ipv4(_) | Host::Ipv6(_)) => hosts.push(CorpusUrlHost::Ip),
                None => {}
            }
        }
        let Some(rest) = candidate.get(end..) else {
            break;
        };
        if rest.is_empty() {
            break;
        }
        remainder = rest;
    }
    hosts
}

fn domains_after_at(text: &str) -> Vec<String> {
    let mut domains = Vec::new();
    let mut remainder = text;
    while let Some(index) = remainder.find('@') {
        let Some(after) = remainder.get(index + 1..) else {
            break;
        };
        let end = after
            .find(|character: char| {
                !(character.is_ascii_alphanumeric() || character == '.' || character == '-')
            })
            .unwrap_or(after.len());
        let Some(domain) = after.get(..end) else {
            break;
        };
        if !domain.is_empty() {
            domains.push(domain.to_owned());
        }
        let Some(next) = after.get(end..) else {
            break;
        };
        if next.is_empty() {
            break;
        }
        remainder = next;
    }
    domains
}

fn assert_allowed_domain(record_id: &str, domain: &str) {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let allowed = normalized == "example.com"
        || normalized == "example.de"
        || normalized == "example.org"
        || normalized.ends_with(".example.com")
        || normalized.ends_with(".example.de")
        || normalized.ends_with(".example.org")
        || normalized.ends_with(".invalid");
    assert!(
        allowed,
        "record {record_id} uses a domain outside the corpus policy: {normalized}"
    );
}

fn assert_corpus_url(record_id: &str, raw: &str) {
    let url =
        Url::parse(raw).unwrap_or_else(|_| panic!("record {record_id} has an unparsable URL"));
    match url.host() {
        Some(Host::Domain(domain)) => assert_allowed_domain(record_id, domain),
        Some(Host::Ipv4(_) | Host::Ipv6(_)) => {}
        None => panic!("record {record_id} has a URL without a host"),
    }
}

fn assert_text_domains(record_id: &str, text: &str) {
    for domain in domains_after_at(text) {
        assert_allowed_domain(record_id, &domain);
    }
    for host in url_hosts(text) {
        match host {
            CorpusUrlHost::Domain(domain) => assert_allowed_domain(record_id, &domain),
            CorpusUrlHost::Ip => {}
        }
    }
}

fn is_hostname_candidate(token: &str) -> bool {
    if token.len() < 3 || !token.contains('.') {
        return false;
    }
    if !token
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-'))
    {
        return false;
    }
    match token.rsplit_once('.') {
        Some((_, last)) => {
            last.len() >= 2
                && last
                    .chars()
                    .all(|character| character.is_ascii_alphabetic())
        }
        None => false,
    }
}

/// Check the hostnames that appear in `Received` and `Authentication-Results`
/// values, where a domain is not necessarily preceded by `@` or a scheme.
fn assert_header_hostnames(record_id: &str, header: &str) {
    for raw in header.split(|character: char| {
        character.is_ascii_whitespace()
            || matches!(character, ';' | '(' | ')' | ',' | '<' | '>' | '"')
    }) {
        let candidate = raw.split('=').next_back().unwrap_or(raw).trim_matches('.');
        if is_hostname_candidate(candidate) {
            assert_allowed_domain(record_id, candidate);
        }
    }
}

fn assert_corpus_domains(record_id: &str, parts: &Value) {
    for key in [
        "helo",
        "mail_from",
        "subject",
        "message_id",
        "date",
        "body_text",
    ] {
        if let Some(text) = parts.get(key).and_then(Value::as_str) {
            assert_text_domains(record_id, text);
        }
    }
    for key in [
        "from",
        "return_path",
        "reply_to",
        "received",
        "auth_results",
    ] {
        for text in text_list(parts, key) {
            assert_text_domains(record_id, &text);
        }
    }
    for raw in text_list(parts, "urls") {
        assert_corpus_url(record_id, &raw);
    }
    for key in ["received", "auth_results"] {
        for header in text_list(parts, key) {
            assert_header_hostnames(record_id, &header);
        }
    }
    if let Some(helo) = parts.get("helo").and_then(Value::as_str) {
        assert_allowed_domain(record_id, helo);
    }
}

#[test]
fn corpus_records_satisfy_the_contract() {
    let records = load_corpus();
    let mut ids = HashSet::new();

    for (index, record) in records.iter().enumerate() {
        let position = index + 1;
        let object = record.as_object().expect("corpus record is an object");
        assert_eq!(object.len(), 6, "record {position} top-level field count");
        for key in ["id", "label", "language", "source", "license", "parts"] {
            assert!(
                object.contains_key(key),
                "record {position} is missing top-level field {key}"
            );
        }

        let id = record.get("id").and_then(Value::as_str).expect("record id");
        assert!(ids.insert(id.to_owned()), "duplicate corpus id {id}");

        let label = record
            .get("label")
            .and_then(Value::as_str)
            .expect("record label");
        assert!(
            CORPUS_LABELS.contains(&label),
            "record {id} has an unknown label {label}"
        );

        let language = record
            .get("language")
            .and_then(Value::as_str)
            .expect("record language");
        assert!(
            CORPUS_LANGUAGES.contains(&language),
            "record {id} has an unknown language {language}"
        );

        assert_eq!(
            record.get("source").and_then(Value::as_str),
            Some("synthetic"),
            "record {id} source"
        );
        assert_eq!(
            record.get("license").and_then(Value::as_str),
            Some(CORPUS_LICENSE),
            "record {id} license"
        );

        let parts = record
            .get("parts")
            .and_then(Value::as_object)
            .expect("record parts object");
        assert_eq!(parts.len(), 16, "record {id} parts field count");
        for key in [
            "helo",
            "peer_ip",
            "mail_from",
            "rcpt_count",
            "from",
            "return_path",
            "reply_to",
            "subject",
            "message_id",
            "date",
            "received",
            "auth_results",
            "body_text",
            "urls",
            "attachments",
            "html_only",
        ] {
            assert!(
                parts.contains_key(key),
                "record {id} is missing parts field {key}"
            );
        }

        assert_corpus_domains(id, record.get("parts").expect("record parts"));
        let snapshot = snapshot_from_record(record);
        assert_bounded_snapshot(&snapshot);
    }

    assert_eq!(ids.len(), CORPUS_RECORD_COUNT);
}

/// Real-sidecar smoke test. It is ignored by default and also skips when the
/// classifier URL is unset. No accuracy assertion is made.
#[tokio::test]
#[ignore = "requires real local antispam sidecars"]
async fn real_sidecars_evaluate_the_corpus() {
    let Ok(classifier_url) = std::env::var("RMAIL_ANTISPAM_CLASSIFIER_URL") else {
        return;
    };
    if classifier_url.trim().is_empty() {
        return;
    }
    let classifier = SidecarEndpoint::parse(classifier_url.trim()).expect("classifier URL parses");
    let llm = match std::env::var("RMAIL_ANTISPAM_LLM_URL") {
        Ok(value) if !value.trim().is_empty() => {
            Some(SidecarEndpoint::parse(value.trim()).expect("LLM URL parses"))
        }
        _ => None,
    };
    let config = AntispamConfig::new(
        Some(classifier),
        llm,
        Thresholds::default(),
        Limits::default(),
    )
    .expect("real sidecar config");

    let records = load_corpus();
    let mut evaluated = 0usize;
    for record in &records {
        let snapshot = snapshot_from_record(record);
        let outcome = evaluate(&config, &snapshot)
            .await
            .expect("evaluate corpus record");
        assert_eq!(outcome.evidence.digest, snapshot.digest());
        assert_eq!(
            outcome.evidence.snapshot_bytes,
            snapshot.state_bytes().len()
        );
        assert!(outcome.evidence.snapshot_bytes > 0);
        evaluated += 1;
    }
    assert_eq!(evaluated, CORPUS_RECORD_COUNT);
}
