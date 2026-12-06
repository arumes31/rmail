//! Local, bounded antispam classification.
//!
//! A Jev-compatible local decision model scores a bounded message snapshot, an
//! optional CPU LLM reviews only the uncertain band, and a pure policy turns the
//! evidence into a disposition. This module does not mutate headers, choose an
//! SMTP reply, or publish a queue job; it is a library building block for the
//! later `data_post` stage. See `docs/plans/2026-11-08-antispam-local-design.md`.
//!
//! Failure is explicit: a scanner that cannot answer yields
//! [`Verdict::Unavailable`], never `Clean`. Message content is never logged; the
//! audit value is the snapshot SHA-256 digest.

pub mod client;
pub mod data_post;
pub mod heuristics;
pub mod llm;
pub mod mime;
pub mod policy;
pub mod protocol;
pub mod snapshot;
pub mod tls;

pub use client::{ClientError, HttpClient, HttpResponse};
pub use heuristics::{
    AuthResult, HeuristicReport, HeuristicSignals, analyze as analyze_heuristics,
};
pub use llm::{
    GRAMMAR, LlmAnswer, LlmError, ReasonCode, build_request as build_llm_request,
    model_name as llm_model_name, parse_response as parse_llm_response,
};
pub use policy::{PolicyError, PolicyInput, decide as decide_policy, needs_llm};
pub use protocol::{
    ChoiceAnswer, ClassifierAnswer, NoulAnswer, ProtocolError, Question, QuestionSet, ScoreAnswer,
    encode_request, parse_response as parse_classifier_response, spam_questions,
};
pub use snapshot::{AttachmentDescriptor, MessageSnapshot, SnapshotError, SnapshotParts};
pub use tls::SidecarTls;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::Instant;

/// Server configuration from the environment; `None` when
/// `ANTISPAM_CLASSIFIER_URL` is unset.
///
/// ```text
/// ANTISPAM_CLASSIFIER_URL=http://laya:8080/v1/systemone   tier 1 (required)
/// ANTISPAM_LLM_URL=http://llama:8080/completion           tier 2 (optional)
/// ANTISPAM_TOKEN_FILE=/run/secrets/laya-token             classifier bearer
/// ANTISPAM_CA_FILE / ANTISPAM_CLIENT_CERT_FILE / ANTISPAM_CLIENT_KEY_FILE   https
/// ANTISPAM_GRAY_BAND=0.35-0.65                            scores the LLM reviews
/// ANTISPAM_SUSPECT_THRESHOLD / _SPAM_ / _PHISHING_THRESHOLD   0..1, ascending
/// ANTISPAM_MODE=enforce|observe                           observe: stamp only
/// ```
pub fn config_from_lookup(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<AntispamConfig>, &'static str> {
    let Some(classifier_url) = lookup("ANTISPAM_CLASSIFIER_URL").filter(|v| !v.trim().is_empty())
    else {
        return Ok(None);
    };
    let read = |key: &str| -> Result<Option<Vec<u8>>, &'static str> {
        let Some(path) = lookup(key).filter(|v| !v.trim().is_empty()) else {
            return Ok(None);
        };
        let metadata =
            std::fs::metadata(path.trim()).map_err(|_| "cannot read an ANTISPAM_* file")?;
        if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 1024 * 1024 {
            return Err("ANTISPAM_* files must be non-empty regular files up to 1 MiB");
        }
        std::fs::read(path.trim())
            .map(Some)
            .map_err(|_| "cannot read an ANTISPAM_* file")
    };
    let tls = match (
        read("ANTISPAM_CA_FILE")?,
        read("ANTISPAM_CLIENT_CERT_FILE")?,
        read("ANTISPAM_CLIENT_KEY_FILE")?,
    ) {
        (None, None, None) => None,
        (Some(ca), cert, key) if cert.is_some() == key.is_some() => Some(
            SidecarTls::from_pem(&ca, cert.as_deref(), key.as_deref())
                .map_err(|_| "invalid ANTISPAM TLS files")?,
        ),
        _ => return Err("ANTISPAM client cert/key need ANTISPAM_CA_FILE and each other"),
    };
    let endpoint = |raw: &str| -> Result<SidecarEndpoint, &'static str> {
        let raw = raw.trim();
        if raw.starts_with("https://") {
            let tls = tls
                .clone()
                .ok_or("an https ANTISPAM endpoint needs ANTISPAM_CA_FILE")?;
            SidecarEndpoint::parse_tls(raw, tls).map_err(|_| "invalid ANTISPAM endpoint URL")
        } else {
            SidecarEndpoint::parse(raw).map_err(|_| "invalid ANTISPAM endpoint URL")
        }
    };
    // Mail content and verdicts on plain http to a public host can be read
    // and answered by anyone on the path; warn, existing setups keep working.
    let endpoint = |raw: &str| {
        endpoint(raw).inspect(|endpoint| {
            if endpoint.tls().is_none() && !private_host(endpoint.host()) {
                eprintln!(
                    "antispam: plain-http sidecar on non-private host {}; use https",
                    endpoint.host()
                );
            }
        })
    };
    let mut classifier = endpoint(&classifier_url)?;
    if let Some(token) = read("ANTISPAM_TOKEN_FILE")? {
        // A bearer over plain http may only travel to a local sidecar.
        if classifier.tls().is_none() && !private_host(classifier.host()) {
            return Err("ANTISPAM_TOKEN_FILE needs https unless the classifier host is private");
        }
        let token = String::from_utf8(token).map_err(|_| "ANTISPAM_TOKEN_FILE is not UTF-8")?;
        classifier = classifier
            .with_bearer(token.trim().trim_start_matches('\u{feff}'))
            .map_err(|_| "invalid ANTISPAM_TOKEN_FILE token")?;
    }
    let llm = match lookup("ANTISPAM_LLM_URL").filter(|v| !v.trim().is_empty()) {
        Some(url) => Some(endpoint(&url)?),
        None => None,
    };
    let observe = match lookup("ANTISPAM_MODE").as_deref().map(str::trim) {
        None | Some("") | Some("enforce") => false,
        Some("observe") => true,
        Some(_) => return Err("ANTISPAM_MODE must be enforce or observe"),
    };
    let mut config = AntispamConfig::new(
        Some(classifier),
        llm,
        thresholds(&lookup)?,
        Limits::default(),
    )
    .map_err(|_| "invalid antispam configuration")?;
    config.observe = observe;
    Ok(Some(config))
}

/// [`gray_band`] plus the `ANTISPAM_*_THRESHOLD` overrides, validated.
fn thresholds(lookup: &impl Fn(&str) -> Option<String>) -> Result<Thresholds, &'static str> {
    let mut thresholds = gray_band(lookup("ANTISPAM_GRAY_BAND").as_deref())?;
    for (key, slot) in [
        ("ANTISPAM_SUSPECT_THRESHOLD", &mut thresholds.suspect),
        ("ANTISPAM_SPAM_THRESHOLD", &mut thresholds.spam),
        ("ANTISPAM_PHISHING_THRESHOLD", &mut thresholds.phishing),
    ] {
        if let Some(value) = lookup(key).filter(|v| !v.trim().is_empty()) {
            *slot = value
                .trim()
                .parse()
                .map_err(|_| "ANTISPAM_*_THRESHOLD must be a number between 0 and 1")?;
        }
    }
    thresholds
        .validate()
        .map_err(|_| "ANTISPAM thresholds must satisfy 0 <= suspect < spam < phishing <= 1")?;
    Ok(thresholds)
}

/// Loopback or private IP, or a single-label (compose service) name.
fn private_host(host: &str) -> bool {
    match host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            let [first, second, ..] = ip.octets();
            // 100.64.0.0/10: carrier-grade NAT, also used by overlay networks.
            let shared = first == 100 && second & 0xC0 == 64;
            ip.is_loopback() || ip.is_private() || ip.is_link_local() || shared
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
        }
        Err(_) => {
            let name = host.trim_end_matches('.').to_ascii_lowercase();
            !name.contains('.')
                || [".internal", ".local", ".lan", ".home.arpa"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
        }
    }
}

/// Default thresholds with the uncertain band from `ANTISPAM_GRAY_BAND`
/// (`low-high`, 0..1); a wider band sends more mail to the LLM.
fn gray_band(value: Option<&str>) -> Result<Thresholds, &'static str> {
    let mut thresholds = Thresholds::default();
    if let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) {
        let (low, high) = value
            .split_once('-')
            .and_then(|(l, h)| Some((l.trim().parse::<f32>().ok()?, h.trim().parse::<f32>().ok()?)))
            .ok_or("ANTISPAM_GRAY_BAND must be low-high, e.g. 0.35-0.65")?;
        thresholds.gray_low = low;
        thresholds.gray_high = high;
        thresholds
            .validate()
            .map_err(|_| "ANTISPAM_GRAY_BAND must satisfy 0 <= low < high <= 1")?;
    }
    Ok(thresholds)
}

/// One local sidecar endpoint. Plain HTTP unless a [`SidecarTls`] is attached;
/// the sidecars live on an `internal: true` network and no redirect or proxy is
/// followed.
#[derive(Clone)]
pub struct SidecarEndpoint {
    host: String,
    port: u16,
    path: String,
    bearer: Option<Arc<str>>,
    tls: Option<Arc<SidecarTls>>,
}

impl SidecarEndpoint {
    /// Parse an `http://host:port/path` endpoint. HTTPS, userinfo, query
    /// strings, fragments and non-ASCII hosts are rejected.
    pub fn parse(raw: &str) -> Result<Self, AntispamError> {
        Self::parse_scheme(raw, "http")
    }

    /// Parse an `https://host:port/path` endpoint with a validated TLS client
    /// configuration. The scheme must be `https`; `http` endpoints use
    /// [`Self::parse`].
    pub fn parse_tls(raw: &str, tls: SidecarTls) -> Result<Self, AntispamError> {
        let mut endpoint = Self::parse_scheme(raw, "https")?;
        endpoint.tls = Some(Arc::new(tls));
        Ok(endpoint)
    }

    fn parse_scheme(raw: &str, scheme: &str) -> Result<Self, AntispamError> {
        if raw.len() > 1024 {
            return Err(AntispamError::InvalidConfig);
        }
        let url = url::Url::parse(raw).map_err(|_| AntispamError::InvalidConfig)?;
        if url.scheme() != scheme
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(AntispamError::InvalidConfig);
        }
        let host = url.host_str().ok_or(AntispamError::InvalidConfig)?;
        if host.is_empty()
            || host.len() > 253
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        {
            return Err(AntispamError::InvalidConfig);
        }
        let port = url
            .port_or_known_default()
            .ok_or(AntispamError::InvalidConfig)?;
        if port == 0 {
            return Err(AntispamError::InvalidConfig);
        }
        let path = url.path();
        if path.is_empty() || path == "/" || path.len() > 512 || !path.starts_with('/') {
            return Err(AntispamError::InvalidConfig);
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            path: path.to_owned(),
            bearer: None,
            tls: None,
        })
    }

    /// Attach a bearer token. The token is never printed by `Debug`.
    pub fn with_bearer(mut self, token: impl Into<Arc<str>>) -> Result<Self, AntispamError> {
        let token = token.into();
        if token.is_empty()
            || token.len() > 512
            || token.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err(AntispamError::InvalidConfig);
        }
        self.bearer = Some(token);
        Ok(self)
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub(crate) fn bearer(&self) -> Option<&str> {
        self.bearer.as_deref()
    }

    pub(crate) fn tls(&self) -> Option<&SidecarTls> {
        self.tls.as_deref()
    }
}

impl fmt::Debug for SidecarEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarEndpoint")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("path", &self.path)
            .field("bearer", &self.bearer.as_ref().map(|_| "<redacted>"))
            .field("tls", &self.tls.is_some())
            .finish()
    }
}

/// Decision thresholds. Construction validates the ordering.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Thresholds {
    pub suspect: f32,
    pub spam: f32,
    pub phishing: f32,
    pub gray_low: f32,
    pub gray_high: f32,
    pub heuristic_weight: f32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            suspect: 0.35,
            spam: 0.65,
            phishing: 0.90,
            gray_low: 0.35,
            gray_high: 0.65,
            heuristic_weight: 0.20,
        }
    }
}

impl Thresholds {
    /// Operating point fitted on the 80-record synthetic corpus on 2026-11-08.
    ///
    /// This is **not** a production calibration. The offline sweep at
    /// `spam = 0.97` / `phishing = 0.98` reached precision 0.909, recall 0.833
    /// and FPR 0.088; the live CLI run reached 0.882 / 0.833 / 0.118 with one
    /// transient `Unavailable`. It must be re-fitted on real labeled mail.
    pub fn calibrated_synthetic_v1() -> Self {
        Self {
            spam: 0.97,
            phishing: 0.98,
            ..Self::default()
        }
    }

    pub(crate) fn validate(&self) -> Result<(), AntispamError> {
        let values = [
            self.suspect,
            self.spam,
            self.phishing,
            self.gray_low,
            self.gray_high,
            self.heuristic_weight,
        ];
        if values.iter().any(|v| !v.is_finite())
            || self.suspect < 0.0
            || self.suspect >= self.spam
            || self.spam >= self.phishing
            || self.phishing > 1.0
            || self.gray_low < 0.0
            || self.gray_low >= self.gray_high
            || self.gray_high > 1.0
            || self.heuristic_weight < 0.0
            || self.heuristic_weight > 0.5
        {
            return Err(AntispamError::InvalidConfig);
        }
        Ok(())
    }
}

/// Hard resource bounds. Every field has a positive, checked upper bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_state_bytes: usize,
    pub max_response_bytes: usize,
    pub classifier_timeout: Duration,
    pub llm_timeout: Duration,
    pub total_timeout: Duration,
    pub max_body_chars: usize,
    pub max_header_bytes: usize,
    pub max_urls: usize,
    pub max_attachments: usize,
    pub max_received: usize,
    pub max_auth_results: usize,
    pub max_questions: usize,
    pub max_llm_tokens: u32,
    pub permits: usize,
    /// Separate admission for the single-slot CPU LLM. It must not exceed the
    /// llama.cpp `--parallel` value; the default of 1 matches the lab image.
    pub llm_permits: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_state_bytes: 96 * 1024,
            max_response_bytes: 256 * 1024,
            // A sender waits up to 10 minutes for the DATA reply (RFC 5321
            // 4.5.3.2.6); a slow verdict beats a deferred message.
            classifier_timeout: Duration::from_secs(30),
            llm_timeout: Duration::from_secs(30),
            total_timeout: Duration::from_secs(60),
            max_body_chars: 64 * 1024,
            max_header_bytes: 16 * 1024,
            max_urls: 32,
            max_attachments: 16,
            max_received: 16,
            max_auth_results: 16,
            max_questions: 8,
            max_llm_tokens: 128,
            permits: 4,
            llm_permits: 1,
        }
    }
}

impl Limits {
    fn validate(&self) -> Result<(), AntispamError> {
        if self.max_state_bytes == 0
            || self.max_state_bytes > 1024 * 1024
            || self.max_response_bytes == 0
            || self.max_response_bytes > 4 * 1024 * 1024
            || self.classifier_timeout.is_zero()
            || self.llm_timeout.is_zero()
            || self.total_timeout.is_zero()
            || self.classifier_timeout > Duration::from_secs(30)
            || self.llm_timeout > Duration::from_secs(60)
            || self.total_timeout > Duration::from_secs(60)
            || self.classifier_timeout > self.total_timeout
            || self.llm_timeout > self.total_timeout
            || self.max_body_chars == 0
            || self.max_body_chars > 1024 * 1024
            || self.max_header_bytes == 0
            || self.max_header_bytes > 64 * 1024
            || self.max_header_bytes > self.max_state_bytes
            || self.max_urls == 0
            || self.max_urls > 256
            || self.max_attachments == 0
            || self.max_attachments > 256
            || self.max_received == 0
            || self.max_received > 256
            || self.max_auth_results == 0
            || self.max_auth_results > 256
            || self.max_questions < protocol::spam_questions().len()
            || self.max_questions > 64
            || self.max_llm_tokens == 0
            || self.max_llm_tokens > 512
            || self.permits == 0
            || self.permits > 64
            || self.llm_permits == 0
            || self.llm_permits > 16
        {
            return Err(AntispamError::InvalidConfig);
        }
        Ok(())
    }
}

/// Which local tier produced or failed an observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    Classifier,
    Llm,
}

/// Why the pipeline could not produce a model-backed verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnavailableReason {
    Disabled,
    Busy,
    Timeout,
    Connect,
    Status(u16),
    Protocol,
    TooLarge,
    InvalidAnswer,
}

/// The model-backed outcome. `Unavailable` is never a clean verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    Suspect,
    Spam,
    Phishing,
    Unavailable {
        tier: Tier,
        reason: UnavailableReason,
    },
}

/// What a later `data_post` stage may do. This module performs none of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Deliver,
    StampOnly,
    Quarantine,
    QuarantineAndFlag,
    Unavailable,
}

impl Verdict {
    pub fn disposition(self) -> Disposition {
        match self {
            Self::Clean => Disposition::Deliver,
            Self::Suspect => Disposition::StampOnly,
            Self::Spam => Disposition::Quarantine,
            Self::Phishing => Disposition::QuarantineAndFlag,
            Self::Unavailable { .. } => Disposition::Unavailable,
        }
    }
}

/// One classifier observation. No message content is retained.
#[derive(Clone, Debug, PartialEq)]
pub struct ClassifierEvidence {
    pub model: String,
    pub spam: f32,
    pub phishing: f32,
    pub bulk: f32,
    pub auto_reply: f32,
    pub risk: f32,
    pub latency_ms: u64,
}

/// One CPU-LLM observation. No prompt or message content is retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LlmEvidence {
    pub model: String,
    pub is_spam: bool,
    pub is_phishing: bool,
    pub risk: u8,
    pub reason: ReasonCode,
    pub latency_ms: u64,
}

/// Audit evidence for one evaluation. Safe to persist or log.
#[derive(Clone, Debug, PartialEq)]
pub struct Evidence {
    pub digest: [u8; 32],
    pub snapshot_bytes: usize,
    pub heuristics: HeuristicReport,
    pub classifier: Option<ClassifierEvidence>,
    pub llm: Option<LlmEvidence>,
    pub tier2_invoked: bool,
    pub degraded: bool,
    pub elapsed_ms: u64,
}

/// The complete result consumed by the future `data_post` stage.
#[derive(Clone, Debug, PartialEq)]
pub struct AntispamOutcome {
    pub verdict: Verdict,
    pub evidence: Evidence,
}

/// Invalid configuration or an invariant breach. Scanner failures are a
/// `Verdict::Unavailable`, not an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AntispamError {
    InvalidConfig,
    Resource,
}

impl fmt::Display for AntispamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfig => "invalid antispam configuration",
            Self::Resource => "antispam resource budget exceeded",
        })
    }
}

impl std::error::Error for AntispamError {}

/// Bounded, cloneable runtime configuration.
#[derive(Clone)]
pub struct AntispamConfig {
    pub(crate) classifier: Option<SidecarEndpoint>,
    pub(crate) llm: Option<SidecarEndpoint>,
    pub(crate) thresholds: Thresholds,
    pub(crate) limits: Limits,
    pub(crate) permits: Arc<Semaphore>,
    /// Bounds concurrent snapshot builds in `evaluate_parts`. A snapshot is
    /// much larger than its canonical JSON, so building outside any permit
    /// would scale memory with caller concurrency.
    pub(crate) build_permits: Arc<Semaphore>,
    pub(crate) llm_permits: Arc<Semaphore>,
    /// `ANTISPAM_MODE=observe`: verdicts only stamp information headers.
    pub(crate) observe: bool,
}

impl AntispamConfig {
    pub fn new(
        classifier: Option<SidecarEndpoint>,
        llm: Option<SidecarEndpoint>,
        thresholds: Thresholds,
        limits: Limits,
    ) -> Result<Self, AntispamError> {
        thresholds.validate()?;
        limits.validate()?;
        if classifier.is_none() && llm.is_some() {
            return Err(AntispamError::InvalidConfig);
        }
        Ok(Self {
            classifier,
            llm,
            thresholds,
            limits,
            permits: Arc::new(Semaphore::new(limits.permits)),
            build_permits: Arc::new(Semaphore::new(limits.permits)),
            llm_permits: Arc::new(Semaphore::new(limits.llm_permits)),
            observe: false,
        })
    }

    pub fn validate(&self) -> Result<(), AntispamError> {
        self.thresholds.validate()?;
        self.limits.validate()?;
        Ok(())
    }

    pub fn classifier(&self) -> Option<&SidecarEndpoint> {
        self.classifier.as_ref()
    }

    pub fn llm(&self) -> Option<&SidecarEndpoint> {
        self.llm.as_ref()
    }

    pub fn thresholds(&self) -> Thresholds {
        self.thresholds
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// `ANTISPAM_MODE=observe`: stamp verdicts, never junk, quarantine or hold.
    pub fn observe(&self) -> bool {
        self.observe
    }
}

impl fmt::Debug for AntispamConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AntispamConfig")
            .field("classifier", &self.classifier)
            .field("llm", &self.llm)
            .field("thresholds", &self.thresholds)
            .field("limits", &self.limits)
            .field("observe", &self.observe)
            .field("available_permits", &self.permits.available_permits())
            .field(
                "available_build_permits",
                &self.build_permits.available_permits(),
            )
            .field(
                "available_llm_permits",
                &self.llm_permits.available_permits(),
            )
            .finish()
    }
}

/// Score one bounded snapshot with the configured local sidecars.
///
/// The call is bounded by `limits.total_timeout`, acquires one of
/// `limits.permits` permits, and never performs I/O other than the two
/// configured HTTP requests. A tier-1 failure is `Unavailable`; a tier-2
/// outage (busy, timeout, connection, server error) is [`Verdict::Unavailable`]
/// for [`Tier::Llm`] with `degraded` set and the tier-1 evidence kept: the
/// caller holds and retries the message. A failure the message itself causes
/// (a bad answer, a refused request) keeps the tier-1 result, never Clean,
/// and sets `degraded`: retrying would fail the same way.
pub async fn evaluate(
    config: &AntispamConfig,
    snapshot: &MessageSnapshot,
) -> Result<AntispamOutcome, AntispamError> {
    config.validate()?;
    let started = Instant::now();
    let deadline = started
        .checked_add(config.limits.total_timeout)
        .ok_or(AntispamError::InvalidConfig)?;
    let permit =
        match tokio::time::timeout_at(deadline, config.permits.clone().acquire_owned()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) | Err(_) => {
                let heuristics = heuristics::analyze(snapshot);
                return Ok(unavailable(
                    snapshot,
                    heuristics,
                    Tier::Classifier,
                    UnavailableReason::Busy,
                    elapsed_millis(started),
                ));
            }
        };

    let heuristics = heuristics::analyze(snapshot);
    let Some(endpoint) = config.classifier.as_ref() else {
        drop(permit);
        return Ok(unavailable(
            snapshot,
            heuristics,
            Tier::Classifier,
            UnavailableReason::Disabled,
            elapsed_millis(started),
        ));
    };

    let questions = protocol::spam_questions();
    if questions.len() > config.limits.max_questions {
        drop(permit);
        return Err(AntispamError::InvalidConfig);
    }
    let request = match protocol::encode_request(&questions, snapshot.classifier_state()) {
        Ok(request) => request,
        Err(_) => {
            drop(permit);
            return Ok(unavailable(
                snapshot,
                heuristics,
                Tier::Classifier,
                UnavailableReason::TooLarge,
                elapsed_millis(started),
            ));
        }
    };
    let client = match HttpClient::new(endpoint.clone(), config.limits.max_response_bytes) {
        Ok(client) => client,
        Err(_) => {
            drop(permit);
            return Ok(unavailable(
                snapshot,
                heuristics,
                Tier::Classifier,
                UnavailableReason::Connect,
                elapsed_millis(started),
            ));
        }
    };
    let classifier_deadline = started
        .checked_add(config.limits.classifier_timeout)
        .ok_or(AntispamError::InvalidConfig)?
        .min(deadline);
    let classifier_started = Instant::now();
    let response = match tokio::time::timeout_at(
        classifier_deadline,
        client.post_json(&request, classifier_deadline),
    )
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            drop(permit);
            return Ok(unavailable(
                snapshot,
                heuristics,
                Tier::Classifier,
                reason_for_client_error(error),
                elapsed_millis(started),
            ));
        }
        Err(_) => {
            drop(permit);
            return Ok(unavailable(
                snapshot,
                heuristics,
                Tier::Classifier,
                UnavailableReason::Timeout,
                elapsed_millis(started),
            ));
        }
    };
    let classifier_latency = elapsed_millis(classifier_started);
    let answer = match protocol::parse_response(&response.body, &questions) {
        Ok(answer) => answer,
        Err(error) => {
            let reason = match error {
                protocol::ProtocolError::TooLarge => UnavailableReason::TooLarge,
                _ => UnavailableReason::InvalidAnswer,
            };
            drop(permit);
            return Ok(unavailable(
                snapshot,
                heuristics,
                Tier::Classifier,
                reason,
                elapsed_millis(started),
            ));
        }
    };
    let (Some(&spam), Some(&phishing)) = (
        answer.probability("is_spam"),
        answer.probability("is_phishing"),
    ) else {
        drop(permit);
        return Ok(unavailable(
            snapshot,
            heuristics,
            Tier::Classifier,
            UnavailableReason::InvalidAnswer,
            elapsed_millis(started),
        ));
    };
    let bulk = answer.probability("is_bulk").copied().unwrap_or(0.0);
    let auto_reply = answer.probability("is_auto_reply").copied().unwrap_or(0.0);
    let risk = answer.score_value("risk").unwrap_or(0.0);
    let classifier_evidence = ClassifierEvidence {
        model: answer.model.clone(),
        spam,
        phishing,
        bulk,
        auto_reply,
        risk,
        latency_ms: classifier_latency,
    };

    // Tier 1 is done: a queue for the one LLM slot must not hold its permits.
    drop(permit);

    let mut llm_answer = None;
    let mut llm_evidence = None;
    let mut tier2_invoked = false;
    let mut degraded = false;
    if policy::needs_llm(&config.thresholds, spam, phishing)
        && let Some(endpoint) = config.llm.as_ref()
    {
        tier2_invoked = true;
        let llm_started = Instant::now();
        let result = match llm_started
            .checked_add(config.limits.llm_timeout)
            .map(|value| value.min(deadline))
        {
            Some(llm_deadline) => {
                match tokio::time::timeout_at(
                    // Half the LLM timeout for the slot, the rest for the
                    // review: past that the message is held and retried.
                    (llm_started + config.limits.llm_timeout / 2).min(llm_deadline),
                    config.llm_permits.clone().acquire_owned(),
                )
                .await
                {
                    Ok(Ok(_llm_permit)) => {
                        match llm::build_request(
                            snapshot,
                            &heuristics,
                            config.limits.max_llm_tokens,
                        ) {
                            Ok(request) => {
                                match HttpClient::new(
                                    endpoint.clone(),
                                    config.limits.max_response_bytes,
                                ) {
                                    Ok(client) => match tokio::time::timeout_at(
                                        llm_deadline,
                                        client.post_json(&request, llm_deadline),
                                    )
                                    .await
                                    {
                                        Ok(Ok(response)) => {
                                            llm::parse_response(&response.body).map_err(llm_reason)
                                        }
                                        Ok(Err(error)) => Err(reason_for_client_error(error)),
                                        Err(_) => Err(UnavailableReason::Timeout),
                                    },
                                    Err(_) => Err(UnavailableReason::Connect),
                                }
                            }
                            Err(error) => Err(llm_reason(error)),
                        }
                    }
                    _ => Err(UnavailableReason::Busy),
                }
            }
            None => Err(UnavailableReason::Timeout),
        };
        match result {
            Ok(answer) => {
                llm_evidence = Some(LlmEvidence {
                    model: llm::model_name().to_owned(),
                    is_spam: answer.is_spam,
                    is_phishing: answer.is_phishing,
                    risk: answer.risk,
                    reason: answer.reason,
                    latency_ms: elapsed_millis(llm_started),
                });
                llm_answer = Some(answer);
            }
            // The same message would fail the same way on every retry
            // (a bad answer, a prompt the server refuses): no hold for it.
            Err(
                UnavailableReason::InvalidAnswer
                | UnavailableReason::Protocol
                | UnavailableReason::TooLarge
                | UnavailableReason::Status(400..=499),
            ) => degraded = true,
            // An outage: held and retried like one of tier 1.
            Err(reason) => {
                return Ok(AntispamOutcome {
                    verdict: Verdict::Unavailable {
                        tier: Tier::Llm,
                        reason,
                    },
                    evidence: Evidence {
                        digest: snapshot.digest(),
                        snapshot_bytes: snapshot.state_bytes().len(),
                        heuristics,
                        classifier: Some(classifier_evidence),
                        llm: None,
                        tier2_invoked,
                        degraded: true,
                        elapsed_ms: elapsed_millis(started),
                    },
                });
            }
        }
    }

    let mut verdict = policy::decide(PolicyInput {
        thresholds: &config.thresholds,
        heuristics: &heuristics,
        spam,
        phishing,
        llm: llm_answer.as_ref(),
    });
    // A gray-band case whose tier-2 review failed must not become Clean just
    // because the negative heuristic delta crossed the suspect boundary.
    if degraded && verdict == Verdict::Clean {
        verdict = Verdict::Suspect;
    }

    Ok(AntispamOutcome {
        verdict,
        evidence: Evidence {
            digest: snapshot.digest(),
            snapshot_bytes: snapshot.state_bytes().len(),
            heuristics,
            classifier: Some(classifier_evidence),
            llm: llm_evidence,
            tier2_invoked,
            degraded,
            elapsed_ms: elapsed_millis(started),
        },
    })
}

/// Build and score a snapshot from raw parts.
///
/// A message whose metadata alone cannot fit the configured state budget is a
/// scanner-input failure and yields `Verdict::Unavailable { reason: TooLarge }`,
/// never `Clean`. An invalid limit is a configuration error.
pub async fn evaluate_parts(
    config: &AntispamConfig,
    parts: SnapshotParts,
) -> Result<AntispamOutcome, AntispamError> {
    config.validate()?;
    let started = Instant::now();
    let deadline = started
        .checked_add(config.limits.total_timeout)
        .ok_or(AntispamError::InvalidConfig)?;
    let build_permit =
        match tokio::time::timeout_at(deadline, config.build_permits.clone().acquire_owned()).await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) | Err(_) => return Ok(empty_unavailable(UnavailableReason::Busy)),
        };
    let snapshot = match MessageSnapshot::build(parts, &config.limits) {
        Ok(snapshot) => snapshot,
        Err(SnapshotError::TooLarge) => {
            drop(build_permit);
            return Ok(empty_unavailable(UnavailableReason::TooLarge));
        }
        Err(SnapshotError::InvalidLimit) => {
            drop(build_permit);
            return Err(AntispamError::InvalidConfig);
        }
    };
    // Built: a message waiting for a sidecar must not hold up the builds.
    drop(build_permit);
    evaluate(config, &snapshot).await
}

fn empty_unavailable(reason: UnavailableReason) -> AntispamOutcome {
    AntispamOutcome {
        verdict: Verdict::Unavailable {
            tier: Tier::Classifier,
            reason,
        },
        evidence: Evidence {
            digest: [0u8; 32],
            snapshot_bytes: 0,
            heuristics: HeuristicReport {
                signals: HeuristicSignals::default(),
                delta: 0.0,
                reasons: vec!["snapshot_unavailable"],
            },
            classifier: None,
            llm: None,
            tier2_invoked: false,
            degraded: false,
            elapsed_ms: 0,
        },
    }
}

/// Convert an elapsed duration to `u64` milliseconds without truncating.
fn elapsed_millis(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Every [`llm::LlmError`] comes from this message: retrying fails the same way.
fn llm_reason(error: llm::LlmError) -> UnavailableReason {
    match error {
        llm::LlmError::TooLarge => UnavailableReason::TooLarge,
        llm::LlmError::InvalidPrompt => UnavailableReason::Protocol,
        llm::LlmError::InvalidResponse => UnavailableReason::InvalidAnswer,
    }
}

fn reason_for_client_error(error: ClientError) -> UnavailableReason {
    match error {
        ClientError::InvalidEndpoint => UnavailableReason::Connect,
        ClientError::Connect | ClientError::Io => UnavailableReason::Connect,
        ClientError::Timeout => UnavailableReason::Timeout,
        ClientError::Status(code) => UnavailableReason::Status(code),
        ClientError::Protocol => UnavailableReason::Protocol,
        ClientError::TooLarge => UnavailableReason::TooLarge,
        ClientError::Tls => UnavailableReason::Connect,
    }
}

fn unavailable(
    snapshot: &MessageSnapshot,
    heuristics: HeuristicReport,
    tier: Tier,
    reason: UnavailableReason,
    elapsed_ms: u64,
) -> AntispamOutcome {
    AntispamOutcome {
        verdict: Verdict::Unavailable { tier, reason },
        evidence: Evidence {
            digest: snapshot.digest(),
            snapshot_bytes: snapshot.state_bytes().len(),
            heuristics,
            classifier: None,
            llm: None,
            tier2_invoked: false,
            degraded: false,
            elapsed_ms,
        },
    }
}

/// Score a snapshot with a caller-supplied classifier answer, without HTTP.
/// Used by tests and by the future `data_post` stage where the answer is
/// already available from a shared scan.
pub fn decide(
    thresholds: &Thresholds,
    snapshot: &MessageSnapshot,
    answer: &ClassifierAnswer,
    llm: Option<&LlmAnswer>,
) -> Result<AntispamOutcome, AntispamError> {
    thresholds.validate()?;
    let heuristics = heuristics::analyze(snapshot);
    let Some(&spam) = answer.probability("is_spam") else {
        return Ok(unavailable(
            snapshot,
            heuristics,
            Tier::Classifier,
            UnavailableReason::InvalidAnswer,
            0,
        ));
    };
    let Some(&phishing) = answer.probability("is_phishing") else {
        return Ok(unavailable(
            snapshot,
            heuristics,
            Tier::Classifier,
            UnavailableReason::InvalidAnswer,
            0,
        ));
    };
    // Match `evaluate`: a caller-supplied LLM answer outside the gray band is
    // ignored, so the synchronous helper cannot produce a policy the live path
    // would never produce.
    let llm = llm.filter(|_| policy::needs_llm(thresholds, spam, phishing));
    let verdict = policy::decide(PolicyInput {
        thresholds,
        heuristics: &heuristics,
        spam,
        phishing,
        llm,
    });
    Ok(AntispamOutcome {
        verdict,
        evidence: Evidence {
            digest: snapshot.digest(),
            snapshot_bytes: snapshot.state_bytes().len(),
            heuristics,
            classifier: Some(ClassifierEvidence {
                model: answer.model.clone(),
                spam,
                phishing,
                bulk: answer.probability("is_bulk").copied().unwrap_or(0.0),
                auto_reply: answer.probability("is_auto_reply").copied().unwrap_or(0.0),
                risk: answer.score_value("risk").unwrap_or(0.0),
                latency_ms: 0,
            }),
            llm: llm.map(|answer| LlmEvidence {
                model: "caller-supplied".to_owned(),
                is_spam: answer.is_spam,
                is_phishing: answer.is_phishing,
                risk: answer.risk,
                reason: answer.reason,
                latency_ms: 0,
            }),
            tier2_invoked: llm.is_some(),
            degraded: false,
            elapsed_ms: 0,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gray_band_comes_from_the_environment() {
        assert_eq!(gray_band(None).unwrap(), Thresholds::default());
        let wide = gray_band(Some("0.01 - 0.99")).unwrap();
        assert_eq!((wide.gray_low, wide.gray_high), (0.01, 0.99));
        assert!(policy::needs_llm(&wide, 0.05, 0.02));
        assert!(!policy::needs_llm(&Thresholds::default(), 0.05, 0.02));
        for bad in ["0.7-0.3", "x-1", "0.5", "-0.1-0.5", "0.2-1.5"] {
            assert!(gray_band(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn thresholds_come_from_the_environment() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert_eq!(thresholds(&env(&[])).unwrap(), Thresholds::default());
        let set = thresholds(&env(&[
            ("ANTISPAM_SUSPECT_THRESHOLD", "0.5"),
            ("ANTISPAM_SPAM_THRESHOLD", " 0.95 "),
            ("ANTISPAM_PHISHING_THRESHOLD", "0.99"),
        ]))
        .unwrap();
        assert_eq!((set.suspect, set.spam, set.phishing), (0.5, 0.95, 0.99));
        for bad in [
            &[("ANTISPAM_SPAM_THRESHOLD", "0.95")][..],
            &[("ANTISPAM_SPAM_THRESHOLD", "x")],
            &[("ANTISPAM_PHISHING_THRESHOLD", "1.5")],
            &[("ANTISPAM_SUSPECT_THRESHOLD", "0.7")],
        ] {
            assert!(thresholds(&env(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn mode_comes_from_the_environment() {
        let config = |mode: Option<&'static str>| {
            config_from_lookup(move |key| match key {
                "ANTISPAM_CLASSIFIER_URL" => Some("http://laya:8080/v1/systemone".to_owned()),
                "ANTISPAM_MODE" => mode.map(str::to_owned),
                _ => None,
            })
        };
        let observe = |mode| config(mode).unwrap().unwrap().observe();
        assert!(!observe(None));
        assert!(!observe(Some("enforce")));
        assert!(observe(Some(" observe ")));
        assert!(config(Some("off")).is_err());
    }

    #[test]
    fn plain_http_token_needs_a_private_host() {
        for host in [
            "laya",
            "localhost",
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.2",
            "[::1]",
            "[fd00::1]",
            "[fe80::1]",
            "100.64.0.1",
            "100.127.255.254",
            "host.docker.internal",
            "laya.svc.cluster.local",
            "laya.LAN",
            "nas.home.arpa.",
        ] {
            assert!(private_host(host), "{host}");
        }
        for host in [
            "laya.example.com",
            "8.8.8.8",
            "100.128.0.1",
            "[2001:db8::1]",
            "evil-local.example",
            "lan.example.com",
        ] {
            assert!(!private_host(host), "{host}");
        }
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "secret").unwrap();
        let token = token.to_str().unwrap().to_owned();
        let config = |url: &'static str| {
            let token = token.clone();
            config_from_lookup(move |key| match key {
                "ANTISPAM_CLASSIFIER_URL" => Some(url.to_owned()),
                "ANTISPAM_TOKEN_FILE" => Some(token.clone()),
                _ => None,
            })
        };
        assert!(config("http://laya:8080/v1/systemone").is_ok());
        assert!(config("http://laya.example.com:8080/v1/systemone").is_err());
        // Without a token a public plain-http host only logs a warning.
        let config = |classifier: &'static str, llm: &'static str| {
            config_from_lookup(move |key| match key {
                "ANTISPAM_CLASSIFIER_URL" => Some(classifier.to_owned()),
                "ANTISPAM_LLM_URL" => Some(llm.to_owned()),
                _ => None,
            })
        };
        assert!(
            config(
                "http://laya:8080/v1/systemone",
                "http://llama:8080/completion"
            )
            .is_ok()
        );
        assert!(config("http://8.8.8.8:8080/v1/systemone", "").is_ok());
        assert!(
            config(
                "http://laya:8080/v1/systemone",
                "http://llm.example.com/completion"
            )
            .is_ok()
        );
    }

    #[test]
    fn config_rejects_limits_below_the_question_set() {
        let limits = Limits {
            max_questions: protocol::spam_questions().len().saturating_sub(1),
            ..Limits::default()
        };
        assert!(matches!(
            AntispamConfig::new(None, None, Thresholds::default(), limits),
            Err(AntispamError::InvalidConfig)
        ));
    }

    #[test]
    fn calibrated_synthetic_thresholds_are_valid_and_stricter() {
        let thresholds = Thresholds::calibrated_synthetic_v1();
        assert!(thresholds.validate().is_ok());
        assert!(thresholds.spam > Thresholds::default().spam);
        assert!(thresholds.phishing > Thresholds::default().phishing);
    }

    #[test]
    fn decide_ignores_llm_outside_the_gray_band() {
        use std::collections::BTreeMap;

        let snapshot = MessageSnapshot::build(
            SnapshotParts {
                body_text: Some("hello".to_owned()),
                ..SnapshotParts::default()
            },
            &Limits::default(),
        )
        .expect("snapshot");
        let answer = ClassifierAnswer {
            model: "test".to_owned(),
            nouls: BTreeMap::from([
                ("is_spam".to_owned(), 0.95),
                ("is_phishing".to_owned(), 0.0),
            ]),
            scores: BTreeMap::new(),
            choices: BTreeMap::new(),
        };
        let llm = LlmAnswer {
            is_spam: false,
            is_phishing: false,
            risk: 0,
            reason: ReasonCode::None,
        };
        let outcome =
            decide(&Thresholds::default(), &snapshot, &answer, Some(&llm)).expect("outcome");
        assert_eq!(outcome.verdict, Verdict::Spam);
        assert!(!outcome.evidence.tier2_invoked);
        assert!(outcome.evidence.llm.is_none());
    }

    #[tokio::test]
    async fn too_large_snapshot_is_unavailable_not_clean() {
        let limits = Limits {
            max_state_bytes: 16,
            max_header_bytes: 16,
            ..Limits::default()
        };
        let config =
            AntispamConfig::new(None, None, Thresholds::default(), limits).expect("valid config");
        let parts = SnapshotParts {
            subject: Some("x".repeat(1024)),
            ..SnapshotParts::default()
        };
        let outcome = evaluate_parts(&config, parts).await.expect("outcome");
        assert_eq!(
            outcome.verdict,
            Verdict::Unavailable {
                tier: Tier::Classifier,
                reason: UnavailableReason::TooLarge,
            }
        );
        assert_eq!(outcome.verdict.disposition(), Disposition::Unavailable);
        assert_eq!(outcome.evidence.snapshot_bytes, 0);
    }
}
