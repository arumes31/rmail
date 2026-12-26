//! Observe mode: the LLM reviews delivered mail in the background.
//!
//! A CPU LLM on a shared host needs minutes for a full message, far past what
//! an SMTP client should wait, so observe mode never asks it inline. Delivery
//! queues the message here instead; one worker asks the LLM with a long
//! deadline and appends the answer to `<data>/log/antispam-llm.log` (one JSON
//! object per line) together with the classifier's scores, to be compared with
//! what users do before the LLM may decide anything.

use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::json;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{AntispamConfig, HttpClient, MessageSnapshot, SnapshotParts, heuristics, llm};

/// Messages waiting for review; more are dropped (and counted) rather than
/// held in memory without bound.
const QUEUE: usize = 500;
/// One review: a long message on a busy CPU can take several minutes.
const REVIEW_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// What the log line says about the message besides the LLM answer.
pub struct ReviewMeta {
    pub message_id: String,
    pub sender: String,
    pub recipient: String,
    pub subject: String,
    pub classifier_spam: Option<f32>,
    pub classifier_phishing: Option<f32>,
}

/// A review ready to queue: the bounded LLM request (at most ~12 KiB), never
/// the raw message parts, so a queue full of large messages stays small.
pub struct Pending {
    request: Vec<u8>,
    meta: ReviewMeta,
}

static SENDER: OnceLock<mpsc::Sender<Pending>> = OnceLock::new();
static DROPPED: AtomicU64 = AtomicU64::new(0);

/// Build the review of a scanned message; `None` without an LLM endpoint or
/// when no request can be built. Queue it with [`enqueue`] once delivered.
pub fn prepare(config: &AntispamConfig, parts: SnapshotParts, meta: ReviewMeta) -> Option<Pending> {
    config.llm.as_ref()?;
    let snapshot = MessageSnapshot::build(parts, &config.limits).ok()?;
    let report = heuristics::analyze(&snapshot);
    let request = llm::build_request(&snapshot, &report, config.limits.max_llm_tokens).ok()?;
    Some(Pending { request, meta })
}

/// Queue a delivered message's review. Never waits; with a full queue the
/// message is skipped and counted.
pub fn enqueue(config: &AntispamConfig, pending: Pending) {
    let sender = SENDER.get_or_init(|| {
        let (tx, rx) = mpsc::channel(QUEUE);
        tokio::spawn(worker(config.clone(), rx, log_path()));
        tx
    });
    if sender.try_send(pending).is_err() {
        let dropped = DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
        if dropped.is_power_of_two() {
            eprintln!("antispam LLM review queue full: {dropped} messages not reviewed");
        }
    }
}

fn log_path() -> PathBuf {
    let root = std::env::var("RMAIL_DATA_DIR")
        .or_else(|_| std::env::var("DATA_DIR"))
        .unwrap_or_else(|_| "/data".into());
    PathBuf::from(root).join("log").join("antispam-llm.log")
}

const MAX_REVIEW_LOG_BYTES: u64 = 5 * 1024 * 1024;

async fn worker(config: AntispamConfig, mut rx: mpsc::Receiver<Pending>, path: PathBuf) {
    while let Some(job) = rx.recv().await {
        let started = Instant::now();
        let answer = review(&config, &job.request, started + REVIEW_TIMEOUT).await;
        let line = log_line(&job.meta, answer, started.elapsed());
        let log_path = path.clone();
        let written = tokio::task::spawn_blocking(move || {
            if std::fs::metadata(&log_path).is_ok_and(|meta| meta.len() >= MAX_REVIEW_LOG_BYTES) {
                let mut rotated = log_path.clone().into_os_string();
                rotated.push(".1");
                let _ = std::fs::rename(&log_path, rotated);
            }
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .and_then(|mut file| writeln!(file, "{line}"))
        })
        .await;
        if let Ok(Err(error)) = written {
            eprintln!("cannot write the antispam LLM review log: {error}");
        }
    }
}

async fn review(
    config: &AntispamConfig,
    request: &[u8],
    deadline: Instant,
) -> Result<llm::LlmAnswer, &'static str> {
    let endpoint = config.llm.clone().ok_or("no_llm")?;
    let client =
        HttpClient::new(endpoint, config.limits.max_response_bytes).map_err(|_| "client")?;
    // The inline tier-2 path shares this single-slot LLM; enforce mode never queues here.
    let _slot = config
        .llm_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| "closed")?;
    let response = tokio::time::timeout_at(deadline, client.post_json(request, deadline))
        .await
        .map_err(|_| "timeout")?
        .map_err(|_| "unavailable")?;
    llm::parse_response(&response.body).map_err(|_| "invalid_answer")
}

fn log_line(
    meta: &ReviewMeta,
    answer: Result<llm::LlmAnswer, &'static str>,
    elapsed: Duration,
) -> String {
    let mut line = json!({
        "at_ms": crate::failure_throttle::now_ms(),
        "message_id": meta.message_id,
        "sender": meta.sender,
        "recipient": meta.recipient,
        "subject": meta.subject,
        "model": llm::model_name(),
        "classifier_spam": meta.classifier_spam,
        "classifier_phishing": meta.classifier_phishing,
        "elapsed_ms": u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
    });
    match answer {
        Ok(answer) => {
            line["is_spam"] = json!(answer.is_spam);
            line["is_phishing"] = json!(answer.is_phishing);
            line["risk"] = json!(answer.risk);
            line["reason"] = json!(answer.reason);
        }
        Err(error) => line["error"] = json!(error),
    }
    line.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> ReviewMeta {
        ReviewMeta {
            message_id: "<a@example.test>".into(),
            sender: "a@example.test".into(),
            recipient: "b@example.test".into(),
            subject: "hi".into(),
            classifier_spam: Some(0.5),
            classifier_phishing: None,
        }
    }

    #[test]
    fn log_line_records_the_answer_or_the_error() {
        let answer = llm::LlmAnswer {
            is_spam: false,
            is_phishing: true,
            risk: 3,
            reason: llm::ReasonCode::Phishing,
        };
        let ok: serde_json::Value =
            serde_json::from_str(&log_line(&meta(), Ok(answer), Duration::from_secs(2))).unwrap();
        assert_eq!(ok["is_phishing"], true);
        assert_eq!(ok["reason"], "phishing");
        assert_eq!(ok["elapsed_ms"], 2000);
        assert!(ok.get("error").is_none());
        let failed: serde_json::Value =
            serde_json::from_str(&log_line(&meta(), Err("timeout"), Duration::ZERO)).unwrap();
        assert_eq!(failed["error"], "timeout");
        assert!(failed.get("is_spam").is_none());
    }
}
