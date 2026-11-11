//! Local antispam corpus evaluation tool.
//!
//! `antispam-eval` scores a JSONL corpus with the exact
//! `rmail::antispam` pipeline that the future SMTP `data_post` stage will
//! use, and prints aggregate quality and latency metrics. It is an offline lab
//! tool: it does not run inside the mail path, does not mutate the corpus, and
//! is not a production scoring path.
//!
//! The corpus is a UTF-8 JSONL file of `{id,label,language,source,license,parts}`
//! records where `parts` matches [`SnapshotParts`]. The file is bounded to
//! 32 MiB and 10,000 non-blank records; every snapshot is bounded again by
//! `Limits`.
//!
//! Output never contains message content. Only record identifiers, labels,
//! language tags, verdict-derived dispositions and aggregate numbers are
//! printed. Scoring happens through [`rmail::antispam::evaluate`]; this
//! binary performs no network I/O itself. `--bearer-file` authenticates the
//! classifier sidecar; the local llama.cpp sidecar is left unauthenticated.
//!
//! Denominators for the label, disposition, gray-band and tier-2 rates are the
//! records that produced an outcome. Snapshot and evaluation failures are
//! counted, but excluded from those denominators and from the confusion matrix.
//! `gray_band_rate` is derived from the tier-1 `is_spam`/`is_phishing`
//! probabilities with `needs_llm`, so it is reported whether or not `--llm` is
//! configured; `tier2_rate` remains the actual invocation rate.
//!
//! Binary metrics treat `spam` and `phishing` (and the documented aliases in
//! `POSITIVE_LABELS`) as positives, `ham` and `auto_reply` (and the other
//! aliases in `NEGATIVE_LABELS`) as negatives, and `bulk` (legitimate
//! marketing, per the lab corpus) as excluded. The excluded records are
//! reported separately and never enter the confusion matrix. Unknown labels
//! are rejected instead of being silently counted as good mail. A record whose
//! scan is `Unavailable` is counted as not quarantined, because a failed scan
//! cannot be credited with stopping the message. Snapshot and evaluation
//! failures are reported separately and never enter the confusion matrix.

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use rmail::antispam::{
    AntispamConfig, AntispamOutcome, AttachmentDescriptor, Disposition, Limits, MessageSnapshot,
    SidecarEndpoint, SidecarTls, SnapshotParts, Thresholds, evaluate, needs_llm,
};
use serde::{Deserialize, Serialize};

/// Largest accepted corpus file.
const MAX_CORPUS_BYTES: usize = 32 * 1024 * 1024;
/// Largest accepted number of non-blank corpus records.
const MAX_RECORDS: usize = 10_000;
/// Largest accepted bearer file; the endpoint itself caps the token at 512 B.
const MAX_BEARER_BYTES: u64 = 4 * 1024;
/// Largest accepted record identifier, in bytes.
const MAX_ID_BYTES: usize = 128;
/// Largest accepted label, in bytes.
const MAX_LABEL_BYTES: usize = 32;
/// Largest accepted language tag, in bytes.
const MAX_LANGUAGE_BYTES: usize = 35;
/// Identifier bytes shown in a diagnostic.
const DISPLAY_ID_BYTES: usize = 64;

/// Labels counted as spam for the binary metrics.
const POSITIVE_LABELS: [&str; 7] = ["spam", "phishing", "junk", "malware", "bad", "1", "true"];
/// Labels counted as good mail for the binary metrics. `auto_reply` covers
/// machine acknowledgements in the lab corpus.
const NEGATIVE_LABELS: [&str; 13] = [
    "ham",
    "clean",
    "legit",
    "benign",
    "normal",
    "good",
    "not-spam",
    "non-spam",
    "ok",
    "0",
    "false",
    "auto_reply",
    "auto-reply",
];
/// Labels excluded from the binary abuse view; `bulk` is legitimate marketing.
const EXCLUDED_LABELS: [&str; 1] = ["bulk"];
/// Canonical abuse positives reported in the metrics.
const BINARY_POSITIVE_LABELS: [&str; 2] = ["spam", "phishing"];
/// Canonical abuse negatives reported in the metrics.
const BINARY_NEGATIVE_LABELS: [&str; 2] = ["ham", "auto_reply"];

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let options = match parse_args(env::args_os().skip(1)) {
        Ok(Some(options)) => options,
        Ok(None) => return Ok(()),
        Err(message) => {
            eprintln!("antispam-eval: {message}");
            print_usage();
            std::process::exit(2);
        }
    };
    run(options).await
}

async fn run(options: Options) -> Result<(), Box<dyn Error>> {
    let Options {
        corpus,
        classifier,
        llm,
        bearer_file,
        ca_file,
        client_cert_file,
        client_key_file,
        json,
        per_record,
        calibrated_synthetic,
        suspect_threshold,
        spam_threshold,
        phishing_threshold,
    } = options;

    let classifier_url = match classifier {
        Some(url) => Some(url),
        None => env_url("RMAIL_ANTISPAM_CLASSIFIER_URL")?,
    };
    let Some(classifier_url) = classifier_url else {
        eprintln!(
            "antispam-eval: no classifier endpoint; pass --classifier URL or set \
             RMAIL_ANTISPAM_CLASSIFIER_URL"
        );
        std::process::exit(2);
    };
    let llm_url = match llm {
        Some(url) => Some(url),
        None => env_url("RMAIL_ANTISPAM_LLM_URL")?,
    };
    let bearer_file = match bearer_file {
        Some(path) => Some(path),
        None => env_url("RMAIL_ANTISPAM_BEARER_FILE")?.map(PathBuf::from),
    };
    let ca_file = match ca_file {
        Some(path) => Some(path),
        None => env_url("RMAIL_ANTISPAM_CA_FILE")?.map(PathBuf::from),
    };
    let client_cert_file = match client_cert_file {
        Some(path) => Some(path),
        None => env_url("RMAIL_ANTISPAM_CLIENT_CERT_FILE")?.map(PathBuf::from),
    };
    let client_key_file = match client_key_file {
        Some(path) => Some(path),
        None => env_url("RMAIL_ANTISPAM_CLIENT_KEY_FILE")?.map(PathBuf::from),
    };
    let tls = match build_tls(
        ca_file.as_deref(),
        client_cert_file.as_deref(),
        client_key_file.as_deref(),
    ) {
        Ok(tls) => tls,
        Err(message) => {
            eprintln!("antispam-eval: {message}");
            std::process::exit(2);
        }
    };

    let mut thresholds = if calibrated_synthetic {
        Thresholds::calibrated_synthetic_v1()
    } else {
        Thresholds::default()
    };
    if let Some(value) = suspect_threshold {
        thresholds.suspect = value;
    }
    if let Some(value) = spam_threshold {
        thresholds.spam = value;
    }
    if let Some(value) = phishing_threshold {
        thresholds.phishing = value;
    }
    let config = match build_config(
        &classifier_url,
        llm_url.as_deref(),
        bearer_file.as_deref(),
        tls.as_ref(),
        thresholds,
    ) {
        Ok(config) => config,
        Err(message) => {
            eprintln!("antispam-eval: {message}");
            std::process::exit(2);
        }
    };

    let cases = load_cases(&corpus)?;
    let records = u64::try_from(cases.len()).unwrap_or(u64::MAX);
    let limits = config.limits();
    let thresholds = config.thresholds();
    let mut tally = Tally::new();

    for case in cases {
        let Case {
            id,
            label,
            kind,
            language,
            parts,
        } = case;
        let snapshot = match MessageSnapshot::build(parts, &limits) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                tally.snapshot_errors = tally.snapshot_errors.saturating_add(1);
                eprintln!(
                    "antispam-eval: id={} label={label}: snapshot rejected: {error}",
                    display_id(&id)
                );
                continue;
            }
        };
        let outcome = match evaluate(&config, &snapshot).await {
            Ok(outcome) => outcome,
            Err(error) => {
                tally.evaluation_errors = tally.evaluation_errors.saturating_add(1);
                eprintln!(
                    "antispam-eval: id={} label={label}: evaluation failed: {error}",
                    display_id(&id)
                );
                continue;
            }
        };
        tally.observe(&id, &label, kind, &language, &outcome, &thresholds);
    }

    let metrics = build_metrics(&tally, records, per_record);
    if json {
        let encoded =
            serde_json::to_string_pretty(&metrics).map_err(|_| "cannot serialize metrics")?;
        println!("{encoded}");
    } else {
        print_human(&metrics);
    }
    Ok(())
}

#[derive(Debug)]
struct Options {
    corpus: PathBuf,
    classifier: Option<String>,
    llm: Option<String>,
    bearer_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
    client_cert_file: Option<PathBuf>,
    client_key_file: Option<PathBuf>,
    json: bool,
    per_record: bool,
    calibrated_synthetic: bool,
    suspect_threshold: Option<f32>,
    spam_threshold: Option<f32>,
    phishing_threshold: Option<f32>,
}

fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<Option<Options>, String> {
    let mut corpus = None;
    let mut classifier = None;
    let mut llm = None;
    let mut bearer_file = None;
    let mut ca_file = None;
    let mut client_cert_file = None;
    let mut client_key_file = None;
    let mut json = false;
    let mut per_record = false;
    let mut calibrated_synthetic = false;
    let mut suspect_threshold = None;
    let mut spam_threshold = None;
    let mut phishing_threshold = None;

    while let Some(argument) = args.next() {
        match argument.to_str() {
            Some("--classifier") => classifier = Some(next_url(&mut args, "--classifier")?),
            Some("--llm") => llm = Some(next_url(&mut args, "--llm")?),
            Some("--bearer-file") => bearer_file = Some(next_path(&mut args, "--bearer-file")?),
            Some("--ca-file") => ca_file = Some(next_path(&mut args, "--ca-file")?),
            Some("--client-cert-file") => {
                client_cert_file = Some(next_path(&mut args, "--client-cert-file")?)
            }
            Some("--client-key-file") => {
                client_key_file = Some(next_path(&mut args, "--client-key-file")?)
            }
            Some("--json") => json = true,
            Some("--per-record") => per_record = true,
            Some("--calibrated-synthetic") => calibrated_synthetic = true,
            Some("--suspect-threshold") => {
                suspect_threshold = Some(next_f32(&mut args, "--suspect-threshold")?)
            }
            Some("--spam-threshold") => {
                spam_threshold = Some(next_f32(&mut args, "--spam-threshold")?)
            }
            Some("--phishing-threshold") => {
                phishing_threshold = Some(next_f32(&mut args, "--phishing-threshold")?)
            }
            Some("-h" | "--help") => {
                print_usage();
                return Ok(None);
            }
            Some(flag) if flag.starts_with('-') && flag != "-" => {
                return Err(format!("unknown option {flag}"));
            }
            _ => {
                if corpus.is_some() {
                    return Err("unexpected extra argument".to_owned());
                }
                corpus = Some(PathBuf::from(argument.as_os_str()));
            }
        }
    }

    let Some(corpus) = corpus else {
        return Err("missing <corpus.jsonl>".to_owned());
    };
    Ok(Some(Options {
        corpus,
        classifier,
        llm,
        bearer_file,
        ca_file,
        client_cert_file,
        client_key_file,
        json,
        per_record,
        calibrated_synthetic,
        suspect_threshold,
        spam_threshold,
        phishing_threshold,
    }))
}

fn next_f32(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<f32, String> {
    let value = match args.next() {
        Some(value) => value
            .into_string()
            .map_err(|_| format!("{flag} must be valid Unicode"))?,
        None => return Err(format!("{flag} requires a number")),
    };
    value
        .parse::<f32>()
        .map_err(|_| format!("{flag} requires a finite number"))
}

fn next_url(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<String, String> {
    match args.next() {
        Some(value) => value
            .into_string()
            .map_err(|_| format!("{flag} must be valid Unicode")),
        None => Err(format!("{flag} requires a URL")),
    }
}

fn next_path(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<PathBuf, String> {
    match args.next() {
        Some(value) => Ok(PathBuf::from(value)),
        None => Err(format!("{flag} requires a path")),
    }
}

fn print_usage() {
    println!(
        "usage: antispam-eval <corpus.jsonl> [--classifier URL] [--llm URL] \
         [--bearer-file PATH] [--ca-file PATH] [--client-cert-file PATH] \
         [--client-key-file PATH] [--json] [--per-record] [--calibrated-synthetic] \
         [--suspect-threshold N] [--spam-threshold N] [--phishing-threshold N]"
    );
    println!();
    println!("Environment fallbacks (command-line flags win):");
    println!("  RMAIL_ANTISPAM_CLASSIFIER_URL");
    println!("  RMAIL_ANTISPAM_LLM_URL");
    println!("  RMAIL_ANTISPAM_BEARER_FILE");
    println!("  RMAIL_ANTISPAM_CA_FILE");
    println!("  RMAIL_ANTISPAM_CLIENT_CERT_FILE");
    println!("  RMAIL_ANTISPAM_CLIENT_KEY_FILE");
}

fn env_url(name: &str) -> Result<Option<String>, String> {
    match env::var(name) {
        Ok(value) => {
            let value = value.trim();
            if value.is_empty() {
                Ok(None)
            } else {
                Ok(Some(value.to_owned()))
            }
        }
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(format!("{name} must be valid Unicode")),
    }
}

/// Hard cap for each TLS PEM input; the loader enforces the same cap.
const MAX_TLS_FILE_BYTES: u64 = 64 * 1024;

fn build_tls(
    ca_file: Option<&Path>,
    client_cert_file: Option<&Path>,
    client_key_file: Option<&Path>,
) -> Result<Option<SidecarTls>, String> {
    match (ca_file, client_cert_file, client_key_file) {
        (None, None, None) => Ok(None),
        (None, _, _) => Err("client certificate/key require --ca-file".to_owned()),
        (Some(ca), None, None) => {
            let ca = read_tls_file(ca, "CA")?;
            SidecarTls::from_pem(&ca, None, None)
                .map(Some)
                .map_err(|error| format!("invalid TLS configuration: {error}"))
        }
        (Some(ca), Some(cert), Some(key)) => {
            let ca = read_tls_file(ca, "CA")?;
            let cert = read_tls_file(cert, "client certificate")?;
            let key = read_tls_file(key, "client key")?;
            SidecarTls::from_pem(&ca, Some(&cert), Some(&key))
                .map(Some)
                .map_err(|error| format!("invalid TLS configuration: {error}"))
        }
        _ => Err("client certificate and key must be provided together".to_owned()),
    }
}

fn read_tls_file(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let metadata = fs::metadata(path)
        .map_err(|_| format!("cannot read {label} file metadata: {}", path.display()))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_TLS_FILE_BYTES {
        return Err(format!(
            "{label} file must be a non-empty regular file of at most {MAX_TLS_FILE_BYTES} bytes"
        ));
    }
    fs::read(path).map_err(|_| format!("cannot read {label} file: {}", path.display()))
}

fn build_endpoint(
    raw: &str,
    tls: Option<&SidecarTls>,
    label: &str,
) -> Result<SidecarEndpoint, String> {
    if raw.starts_with("https://") {
        let tls = tls.ok_or_else(|| format!("{label} https endpoint requires --ca-file"))?;
        SidecarEndpoint::parse_tls(raw, tls.clone())
            .map_err(|error| format!("invalid {label} endpoint: {error}"))
    } else {
        SidecarEndpoint::parse(raw).map_err(|error| format!("invalid {label} endpoint: {error}"))
    }
}

fn build_config(
    classifier_url: &str,
    llm_url: Option<&str>,
    bearer_file: Option<&Path>,
    tls: Option<&SidecarTls>,
    thresholds: Thresholds,
) -> Result<AntispamConfig, String> {
    let classifier = build_endpoint(classifier_url, tls, "classifier")?;
    let classifier = match read_bearer(bearer_file)? {
        Some(token) => classifier
            .with_bearer(token)
            .map_err(|error| format!("invalid classifier bearer token: {error}"))?,
        None => classifier,
    };
    let llm = match llm_url {
        Some(url) => Some(build_endpoint(url, tls, "LLM")?),
        None => None,
    };
    AntispamConfig::new(Some(classifier), llm, thresholds, Limits::default())
        .map_err(|error| format!("invalid antispam configuration: {error}"))
}

fn read_bearer(path: Option<&Path>) -> Result<Option<String>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    let metadata =
        fs::metadata(path).map_err(|error| format!("cannot read bearer file metadata: {error}"))?;
    if metadata.len() > MAX_BEARER_BYTES {
        return Err("bearer file is too large".to_owned());
    }
    let bytes = fs::read(path).map_err(|error| format!("cannot read bearer file: {error}"))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_BEARER_BYTES {
        return Err("bearer file is too large".to_owned());
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| "bearer file is not valid UTF-8".to_owned())?;
    let token = text.trim().trim_start_matches('\u{feff}');
    if token.is_empty() {
        return Err("bearer file is empty".to_owned());
    }
    if token.len() > 512 || token.chars().any(|ch| ch.is_control() || ch == ' ') {
        return Err(
            "bearer token must be 1..=512 bytes without spaces or control characters".to_owned(),
        );
    }
    Ok(Some(token.to_owned()))
}

fn load_cases(path: &Path) -> Result<Vec<Case>, Box<dyn Error>> {
    let metadata = fs::metadata(path).map_err(|error| format!("cannot stat corpus: {error}"))?;
    if metadata.len() > MAX_CORPUS_BYTES as u64 {
        return Err(format!("corpus exceeds {MAX_CORPUS_BYTES} bytes").into());
    }
    let bytes = fs::read(path).map_err(|error| format!("cannot read corpus: {error}"))?;
    if bytes.len() > MAX_CORPUS_BYTES {
        return Err(format!("corpus exceeds {MAX_CORPUS_BYTES} bytes").into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "corpus is not valid UTF-8")?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    let mut cases = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line_number = index.saturating_add(1);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if cases.len() >= MAX_RECORDS {
            return Err(format!("corpus contains more than {MAX_RECORDS} records").into());
        }
        let record: CorpusRecord = serde_json::from_str(trimmed)
            .map_err(|error| corpus_line_error(line_number, &error))?;
        cases.push(prepare_case(record, line_number)?);
    }
    if cases.is_empty() {
        return Err("corpus contains no records".into());
    }
    Ok(cases)
}

fn corpus_line_error(line_number: usize, error: &serde_json::Error) -> String {
    format!("corpus line {line_number}: {}", describe_json_error(error))
}

fn describe_json_error(error: &serde_json::Error) -> String {
    if error.is_syntax() {
        format!("invalid JSON syntax: {error}")
    } else if error.is_eof() {
        "unexpected end of JSON record".to_owned()
    } else {
        format!(
            "record has the wrong shape or type at column {}",
            error.column()
        )
    }
}

fn prepare_case(record: CorpusRecord, line_number: usize) -> Result<Case, String> {
    if record.id.is_empty()
        || record.id.len() > MAX_ID_BYTES
        || record.id.chars().any(char::is_control)
    {
        return Err(format!(
            "corpus line {line_number}: id must be 1..={MAX_ID_BYTES} bytes without control chars"
        ));
    }
    let Some((label, kind)) = normalize_label(&record.label) else {
        return Err(format!(
            "corpus line {line_number}: unsupported label; expected {POSITIVE_LABELS:?}, \
             {NEGATIVE_LABELS:?} or {EXCLUDED_LABELS:?}"
        ));
    };
    let Some(language) = normalize_language(&record.language) else {
        return Err(format!(
            "corpus line {line_number}: language must be 1..={MAX_LANGUAGE_BYTES} ASCII letters, \
             digits, '-' or '_'"
        ));
    };
    Ok(Case {
        id: record.id,
        label,
        kind,
        language,
        parts: record.parts.into_parts(),
    })
}

fn normalize_label(value: &str) -> Option<(String, LabelKind)> {
    let value = value.trim();
    if value.is_empty() || value.len() > MAX_LABEL_BYTES || !label_characters_valid(value) {
        return None;
    }
    let normalized = value.to_ascii_lowercase();
    let kind = if POSITIVE_LABELS.contains(&normalized.as_str()) {
        LabelKind::Positive
    } else if NEGATIVE_LABELS.contains(&normalized.as_str()) {
        LabelKind::Negative
    } else if EXCLUDED_LABELS.contains(&normalized.as_str()) {
        LabelKind::Excluded
    } else {
        return None;
    };
    Some((normalized, kind))
}

fn normalize_language(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > MAX_LANGUAGE_BYTES || !language_characters_valid(value) {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

fn label_characters_valid(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'+'))
}

fn language_characters_valid(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn display_id(id: &str) -> String {
    let mut shown = String::new();
    for character in id.chars() {
        if shown.len().saturating_add(character.len_utf8()) > DISPLAY_ID_BYTES {
            break;
        }
        if character.is_control() {
            shown.push('?');
        } else {
            shown.push(character);
        }
    }
    shown
}

#[derive(Deserialize)]
struct CorpusRecord {
    id: String,
    label: String,
    language: String,
    #[serde(default, rename = "source")]
    _source: Option<String>,
    #[serde(default, rename = "license")]
    _license: Option<String>,
    parts: PartsRecord,
}

#[derive(Deserialize)]
struct PartsRecord {
    #[serde(default)]
    helo: Option<String>,
    #[serde(default)]
    peer_ip: Option<IpAddr>,
    #[serde(default)]
    mail_from: Option<String>,
    #[serde(default)]
    rcpt_count: usize,
    #[serde(default)]
    from: Vec<String>,
    #[serde(default)]
    return_path: Vec<String>,
    #[serde(default)]
    reply_to: Vec<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    message_id: Option<String>,
    #[serde(default)]
    date: Option<String>,
    #[serde(default)]
    received: Vec<String>,
    #[serde(default)]
    auth_results: Vec<String>,
    #[serde(default)]
    body_text: Option<String>,
    #[serde(default)]
    urls: Vec<String>,
    #[serde(default)]
    attachments: Vec<AttachmentRecord>,
    #[serde(default)]
    html_only: bool,
}

#[derive(Deserialize)]
struct AttachmentRecord {
    name: String,
    media_type: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    sha256: Option<String>,
}

impl PartsRecord {
    fn into_parts(self) -> SnapshotParts {
        SnapshotParts {
            helo: self.helo,
            peer_ip: self.peer_ip,
            mail_from: self.mail_from,
            rcpt_count: self.rcpt_count,
            from: self.from,
            return_path: self.return_path,
            reply_to: self.reply_to,
            subject: self.subject,
            message_id: self.message_id,
            date: self.date,
            received: self.received,
            auth_results: self.auth_results,
            // The corpus carries synthetic, sender-supplied auth data. It must
            // never earn the trusted-auth bonus in the evaluator.
            auth_results_trusted: false,
            body_text: self.body_text,
            urls: self.urls,
            attachments: self
                .attachments
                .into_iter()
                .map(AttachmentRecord::into_descriptor)
                .collect(),
            html_only: self.html_only,
        }
    }
}

impl AttachmentRecord {
    fn into_descriptor(self) -> AttachmentDescriptor {
        AttachmentDescriptor {
            name: self.name,
            media_type: self.media_type,
            size: self.size,
            sha256: self.sha256,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LabelKind {
    Positive,
    Negative,
    Excluded,
}

struct Case {
    id: String,
    label: String,
    kind: LabelKind,
    language: String,
    parts: SnapshotParts,
}

struct Tally {
    evaluated: u64,
    snapshot_errors: u64,
    evaluation_errors: u64,
    labels: BTreeMap<String, u64>,
    dispositions: [u64; 5],
    true_positives: u64,
    false_positives: u64,
    true_negatives: u64,
    false_negatives: u64,
    excluded: u64,
    excluded_quarantined: u64,
    degraded: u64,
    gray_band: u64,
    tier2_invoked: u64,
    latencies_ms: Vec<u64>,
    snapshot_bytes_sum: u64,
    snapshot_bytes_max: Option<usize>,
    languages: BTreeMap<String, LanguageTally>,
    outcomes: Vec<RecordOutcome>,
}

impl Tally {
    fn new() -> Self {
        Self {
            evaluated: 0,
            snapshot_errors: 0,
            evaluation_errors: 0,
            labels: BTreeMap::new(),
            dispositions: [0; 5],
            true_positives: 0,
            false_positives: 0,
            true_negatives: 0,
            false_negatives: 0,
            excluded: 0,
            excluded_quarantined: 0,
            degraded: 0,
            gray_band: 0,
            tier2_invoked: 0,
            latencies_ms: Vec::new(),
            snapshot_bytes_sum: 0,
            snapshot_bytes_max: None,
            languages: BTreeMap::new(),
            outcomes: Vec::new(),
        }
    }

    fn observe(
        &mut self,
        id: &str,
        label: &str,
        kind: LabelKind,
        language: &str,
        outcome: &AntispamOutcome,
        thresholds: &Thresholds,
    ) {
        self.evaluated = self.evaluated.saturating_add(1);
        let label_slot = self.labels.entry(label.to_owned()).or_insert(0);
        *label_slot = label_slot.saturating_add(1);

        // The gray-band load is a property of the tier-1 probabilities, not of
        // whether a tier-2 endpoint is configured. An Unavailable outcome has no
        // classifier evidence and therefore cannot enter the band.
        if let Some(classifier) = outcome.evidence.classifier.as_ref()
            && needs_llm(thresholds, classifier.spam, classifier.phishing)
        {
            self.gray_band = self.gray_band.saturating_add(1);
        }

        let disposition = outcome.verdict.disposition();
        let classifier = outcome.evidence.classifier.as_ref();
        let llm = outcome.evidence.llm.as_ref();
        self.outcomes.push(RecordOutcome {
            id: id.to_owned(),
            label: label.to_owned(),
            language: language.to_owned(),
            disposition: disposition_name(disposition).to_owned(),
            spam: classifier.map(|value| value.spam),
            phishing: classifier.map(|value| value.phishing),
            risk: classifier.map(|value| value.risk),
            heuristic_delta: outcome.evidence.heuristics.delta,
            degraded: outcome.evidence.degraded,
            unavailable: disposition == Disposition::Unavailable,
            llm_invoked: outcome.evidence.tier2_invoked,
            llm_is_spam: llm.map(|value| value.is_spam),
            llm_is_phishing: llm.map(|value| value.is_phishing),
            llm_risk: llm.map(|value| value.risk),
        });
        let index = disposition_index(disposition);
        if let Some(slot) = self.dispositions.get_mut(index) {
            *slot = slot.saturating_add(1);
        }
        let quarantined = matches!(
            disposition,
            Disposition::Quarantine | Disposition::QuarantineAndFlag
        );
        match kind {
            LabelKind::Positive | LabelKind::Negative => {
                let positive = kind == LabelKind::Positive;
                match (positive, quarantined) {
                    (true, true) => self.true_positives = self.true_positives.saturating_add(1),
                    (true, false) => self.false_negatives = self.false_negatives.saturating_add(1),
                    (false, true) => self.false_positives = self.false_positives.saturating_add(1),
                    (false, false) => self.true_negatives = self.true_negatives.saturating_add(1),
                }
            }
            LabelKind::Excluded => {
                self.excluded = self.excluded.saturating_add(1);
                if quarantined {
                    self.excluded_quarantined = self.excluded_quarantined.saturating_add(1);
                }
            }
        }
        if outcome.evidence.degraded {
            self.degraded = self.degraded.saturating_add(1);
        }
        if outcome.evidence.tier2_invoked {
            self.tier2_invoked = self.tier2_invoked.saturating_add(1);
        }
        self.latencies_ms.push(outcome.evidence.elapsed_ms);
        let bytes = outcome.evidence.snapshot_bytes;
        self.snapshot_bytes_sum = self
            .snapshot_bytes_sum
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        self.snapshot_bytes_max = Some(match self.snapshot_bytes_max {
            Some(current) => current.max(bytes),
            None => bytes,
        });

        let entry = self.languages.entry(language.to_owned()).or_default();
        entry.records = entry.records.saturating_add(1);
        match kind {
            LabelKind::Positive => entry.spam = entry.spam.saturating_add(1),
            LabelKind::Negative => entry.ham = entry.ham.saturating_add(1),
            LabelKind::Excluded => entry.excluded = entry.excluded.saturating_add(1),
        }
        if quarantined {
            entry.quarantined = entry.quarantined.saturating_add(1);
            if kind == LabelKind::Positive {
                entry.true_positives = entry.true_positives.saturating_add(1);
            }
        }
    }
}

fn disposition_index(disposition: Disposition) -> usize {
    match disposition {
        Disposition::Deliver => 0,
        Disposition::StampOnly => 1,
        Disposition::Quarantine => 2,
        Disposition::QuarantineAndFlag => 3,
        Disposition::Unavailable => 4,
    }
}

fn disposition_name(disposition: Disposition) -> &'static str {
    match disposition {
        Disposition::Deliver => "Deliver",
        Disposition::StampOnly => "StampOnly",
        Disposition::Quarantine => "Quarantine",
        Disposition::QuarantineAndFlag => "QuarantineAndFlag",
        Disposition::Unavailable => "Unavailable",
    }
}

#[derive(Clone, Serialize)]
struct RecordOutcome {
    id: String,
    label: String,
    language: String,
    disposition: String,
    spam: Option<f32>,
    phishing: Option<f32>,
    risk: Option<f32>,
    heuristic_delta: f32,
    degraded: bool,
    unavailable: bool,
    llm_invoked: bool,
    llm_is_spam: Option<bool>,
    llm_is_phishing: Option<bool>,
    llm_risk: Option<u8>,
}

#[derive(Clone, Copy, Default)]
struct LanguageTally {
    records: u64,
    spam: u64,
    ham: u64,
    excluded: u64,
    quarantined: u64,
    true_positives: u64,
}

#[derive(Serialize)]
struct Metrics {
    records: u64,
    evaluated: u64,
    errors: ErrorMetrics,
    labels: BTreeMap<String, u64>,
    dispositions: DispositionMetrics,
    binary: BinaryMetrics,
    excluded: ExcludedMetrics,
    unavailable: u64,
    degraded: u64,
    gray_band: u64,
    gray_band_rate: Option<f64>,
    tier2_invoked: u64,
    tier2_rate: Option<f64>,
    latency_ms: LatencyMetrics,
    snapshot_bytes: SnapshotByteMetrics,
    languages: BTreeMap<String, LanguageMetrics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    per_record: Option<Vec<RecordOutcome>>,
}

#[derive(Serialize)]
struct ErrorMetrics {
    snapshot: u64,
    evaluation: u64,
}

#[derive(Serialize)]
struct DispositionMetrics {
    #[serde(rename = "Deliver")]
    deliver: u64,
    #[serde(rename = "StampOnly")]
    stamp_only: u64,
    #[serde(rename = "Quarantine")]
    quarantine: u64,
    #[serde(rename = "QuarantineAndFlag")]
    quarantine_and_flag: u64,
    #[serde(rename = "Unavailable")]
    unavailable: u64,
}

impl DispositionMetrics {
    fn from_counts(counts: &[u64; 5]) -> Self {
        let count = |index: usize| counts.get(index).copied().unwrap_or(0);
        Self {
            deliver: count(0),
            stamp_only: count(1),
            quarantine: count(2),
            quarantine_and_flag: count(3),
            unavailable: count(4),
        }
    }

    fn entries(&self) -> [(&'static str, u64); 5] {
        [
            ("Deliver", self.deliver),
            ("StampOnly", self.stamp_only),
            ("Quarantine", self.quarantine),
            ("QuarantineAndFlag", self.quarantine_and_flag),
            ("Unavailable", self.unavailable),
        ]
    }
}

#[derive(Serialize)]
struct ExcludedMetrics {
    labels: Vec<&'static str>,
    records: u64,
    quarantined: u64,
}

#[derive(Serialize)]
struct BinaryMetrics {
    positive_labels: Vec<&'static str>,
    negative_labels: Vec<&'static str>,
    excluded_labels: Vec<&'static str>,
    quarantine_dispositions: Vec<&'static str>,
    #[serde(rename = "tp")]
    true_positives: u64,
    #[serde(rename = "fp")]
    false_positives: u64,
    #[serde(rename = "tn")]
    true_negatives: u64,
    #[serde(rename = "fn")]
    false_negatives: u64,
    precision: Option<f64>,
    recall: Option<f64>,
    #[serde(rename = "fpr")]
    false_positive_rate: Option<f64>,
}

#[derive(Serialize)]
struct LatencyMetrics {
    p50: Option<u64>,
    p95: Option<u64>,
}

#[derive(Serialize)]
struct SnapshotByteMetrics {
    max: Option<u64>,
    mean: Option<f64>,
}

#[derive(Serialize)]
struct LanguageMetrics {
    records: u64,
    spam: u64,
    ham: u64,
    excluded: u64,
    quarantined: u64,
    recall: Option<f64>,
}

fn build_metrics(tally: &Tally, records: u64, per_record: bool) -> Metrics {
    let mut latencies = tally.latencies_ms.clone();
    latencies.sort_unstable();
    let disposition_counts = DispositionMetrics::from_counts(&tally.dispositions);
    let unavailable = disposition_counts.unavailable;
    let snapshot_max = tally
        .snapshot_bytes_max
        .map(|value| u64::try_from(value).unwrap_or(u64::MAX));
    let snapshot_mean = if tally.evaluated == 0 {
        None
    } else {
        Some(tally.snapshot_bytes_sum as f64 / tally.evaluated as f64)
    };
    let precision_denominator = tally.true_positives.saturating_add(tally.false_positives);
    let recall_denominator = tally.true_positives.saturating_add(tally.false_negatives);
    let false_positive_denominator = tally.false_positives.saturating_add(tally.true_negatives);
    let languages = tally
        .languages
        .iter()
        .map(|(language, values)| {
            let recall = if values.spam > 0 && values.ham > 0 {
                ratio(values.true_positives, values.spam)
            } else {
                None
            };
            (
                language.to_owned(),
                LanguageMetrics {
                    records: values.records,
                    spam: values.spam,
                    ham: values.ham,
                    excluded: values.excluded,
                    quarantined: values.quarantined,
                    recall,
                },
            )
        })
        .collect::<BTreeMap<_, _>>();

    Metrics {
        records,
        evaluated: tally.evaluated,
        errors: ErrorMetrics {
            snapshot: tally.snapshot_errors,
            evaluation: tally.evaluation_errors,
        },
        labels: tally.labels.clone(),
        dispositions: disposition_counts,
        binary: BinaryMetrics {
            positive_labels: BINARY_POSITIVE_LABELS.to_vec(),
            negative_labels: BINARY_NEGATIVE_LABELS.to_vec(),
            excluded_labels: EXCLUDED_LABELS.to_vec(),
            quarantine_dispositions: vec!["Quarantine", "QuarantineAndFlag"],
            true_positives: tally.true_positives,
            false_positives: tally.false_positives,
            true_negatives: tally.true_negatives,
            false_negatives: tally.false_negatives,
            precision: ratio(tally.true_positives, precision_denominator),
            recall: ratio(tally.true_positives, recall_denominator),
            false_positive_rate: ratio(tally.false_positives, false_positive_denominator),
        },
        excluded: ExcludedMetrics {
            labels: EXCLUDED_LABELS.to_vec(),
            records: tally.excluded,
            quarantined: tally.excluded_quarantined,
        },
        unavailable,
        degraded: tally.degraded,
        gray_band: tally.gray_band,
        gray_band_rate: ratio(tally.gray_band, tally.evaluated),
        tier2_invoked: tally.tier2_invoked,
        tier2_rate: ratio(tally.tier2_invoked, tally.evaluated),
        latency_ms: LatencyMetrics {
            p50: percentile(&latencies, 50),
            p95: percentile(&latencies, 95),
        },
        snapshot_bytes: SnapshotByteMetrics {
            max: snapshot_max,
            mean: snapshot_mean,
        },
        languages,
        per_record: per_record.then(|| tally.outcomes.clone()),
    }
}

fn ratio(numerator: u64, denominator: u64) -> Option<f64> {
    if denominator == 0 {
        None
    } else {
        Some(numerator as f64 / denominator as f64)
    }
}

fn percentile(sorted: &[u64], percent: usize) -> Option<u64> {
    let length = sorted.len();
    if length == 0 || percent == 0 || percent > 100 {
        return None;
    }
    let rank = length.checked_mul(percent)?.checked_add(99)? / 100;
    let index = rank.saturating_sub(1).min(length.saturating_sub(1));
    sorted.get(index).copied()
}

fn print_human(metrics: &Metrics) {
    println!(
        "antispam-eval: records={} evaluated={} snapshot_errors={} evaluation_errors={}",
        metrics.records, metrics.evaluated, metrics.errors.snapshot, metrics.errors.evaluation
    );
    println!();
    println!("{:<24}{:>8}", "label", "count");
    for (label, count) in &metrics.labels {
        println!("{label:<24}{count:>8}");
    }
    println!();
    println!("{:<24}{:>8}", "disposition", "count");
    for (name, count) in metrics.dispositions.entries() {
        println!("{name:<24}{count:>8}");
    }
    println!();
    println!("binary (bulk excluded): positive=spam|phishing negative=ham|auto_reply");
    println!("  quarantine=Quarantine|QuarantineAndFlag");
    println!(
        "  tp={} fp={} tn={} fn={}",
        metrics.binary.true_positives,
        metrics.binary.false_positives,
        metrics.binary.true_negatives,
        metrics.binary.false_negatives
    );
    println!(
        "  precision={} recall={} fpr={}",
        format_ratio(metrics.binary.precision),
        format_ratio(metrics.binary.recall),
        format_ratio(metrics.binary.false_positive_rate)
    );
    println!();
    println!(
        "excluded (bulk): records={} quarantined={}",
        metrics.excluded.records, metrics.excluded.quarantined
    );
    println!(
        "unavailable={} degraded={} gray_band={} gray_band_rate={}",
        metrics.unavailable,
        metrics.degraded,
        metrics.gray_band,
        format_ratio(metrics.gray_band_rate)
    );
    println!(
        "tier2_invoked={} tier2_rate={}",
        metrics.tier2_invoked,
        format_ratio(metrics.tier2_rate)
    );
    println!(
        "latency_ms p50={} p95={}",
        format_optional_u64(metrics.latency_ms.p50),
        format_optional_u64(metrics.latency_ms.p95)
    );
    println!(
        "snapshot_bytes max={} mean={}",
        format_optional_u64(metrics.snapshot_bytes.max),
        format_optional_f64(metrics.snapshot_bytes.mean)
    );
    if !metrics.languages.is_empty() {
        println!();
        println!(
            "{:<16}{:>9}{:>7}{:>7}{:>9}{:>13}{:>9}",
            "language", "records", "spam", "ham", "excluded", "quarantined", "recall"
        );
        for (language, values) in &metrics.languages {
            println!(
                "{language:<16}{:>9}{:>7}{:>7}{:>9}{:>13}{:>9}",
                values.records,
                values.spam,
                values.ham,
                values.excluded,
                values.quarantined,
                format_ratio(values.recall)
            );
        }
    }
}

fn format_ratio(value: Option<f64>) -> String {
    match value {
        Some(value) => format!("{value:.4}"),
        None => "n/a".to_owned(),
    }
}

fn format_optional_u64(value: Option<u64>) -> String {
    match value {
        Some(value) => value.to_string(),
        None => "n/a".to_owned(),
    }
}

fn format_optional_f64(value: Option<f64>) -> String {
    match value {
        Some(value) => format!("{value:.1}"),
        None => "n/a".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmail::antispam::{
        ClassifierEvidence, Evidence, HeuristicReport, HeuristicSignals, Verdict,
    };

    fn outcome(spam: f32, phishing: f32, classifier: bool) -> AntispamOutcome {
        AntispamOutcome {
            verdict: Verdict::Clean,
            evidence: Evidence {
                digest: [0u8; 32],
                snapshot_bytes: 0,
                heuristics: HeuristicReport {
                    signals: HeuristicSignals::default(),
                    delta: 0.0,
                    reasons: Vec::new(),
                },
                classifier: classifier.then(|| ClassifierEvidence {
                    model: "test".to_owned(),
                    spam,
                    phishing,
                    bulk: 0.0,
                    auto_reply: 0.0,
                    risk: 0.0,
                    latency_ms: 0,
                }),
                llm: None,
                tier2_invoked: false,
                degraded: false,
                elapsed_ms: 0,
            },
        }
    }

    #[test]
    fn gray_band_is_reported_independently_of_llm_configuration() {
        let thresholds = Thresholds::default();
        let mut tally = Tally::new();
        // Gray through is_spam, gray through is_phishing, outside the band, and
        // no classifier evidence at all.
        tally.observe(
            "r1",
            "ham",
            LabelKind::Negative,
            "en",
            &outcome(0.50, 0.10, true),
            &thresholds,
        );
        tally.observe(
            "r2",
            "spam",
            LabelKind::Positive,
            "en",
            &outcome(0.10, 0.50, true),
            &thresholds,
        );
        tally.observe(
            "r3",
            "ham",
            LabelKind::Negative,
            "en",
            &outcome(0.10, 0.10, true),
            &thresholds,
        );
        tally.observe(
            "r4",
            "ham",
            LabelKind::Negative,
            "en",
            &outcome(0.50, 0.50, false),
            &thresholds,
        );

        assert_eq!(tally.evaluated, 4);
        assert_eq!(tally.gray_band, 2, "two tier-1 outcomes are in the band");
        assert_eq!(tally.tier2_invoked, 0, "no LLM call was configured");
        assert_eq!(tally.outcomes.len(), 4);

        let metrics = build_metrics(&tally, 4, false);
        assert_eq!(metrics.gray_band, 2);
        assert_eq!(metrics.gray_band_rate, Some(0.5));
        assert_eq!(metrics.tier2_rate, Some(0.0));
        assert!(metrics.per_record.is_none());
    }
}
