//! Tier 0 deterministic message analysis.
//!
//! Every check is local and derives only from the frozen
//! [`MessageSnapshot`]. The result is an additive score in `[-1.0, 1.0]` plus a
//! list of fixed reason codes: no message content is retained, no I/O is
//! performed, and every scan is bounded.

use url::{Host, Url};

use super::snapshot::MessageSnapshot;

/// Longest prefix of one `Authentication-Results` value that is scanned.
const AUTH_SCAN_BYTES: usize = 16 * 1024;
/// Longest prefix of a display name that is inspected.
const DISPLAY_NAME_SCAN_BYTES: usize = 512;

/// Exact URL hosts treated as link shorteners.
const SHORTENER_HOSTS: &[&str] = &[
    "bit.ly",
    "t.co",
    "tinyurl.com",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
];

/// Extensions that make an attachment directly dangerous to open.
const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta",
    "jar", "msi", "ps1", "lnk", "reg", "iso", "img", "docm", "xlsm", "pptm",
];

/// Extensions commonly used in a disguised double-extension name.
const SUSPICIOUS_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv", "html", "htm", "xml",
    "jpg", "jpeg", "png", "gif", "bmp", "svg", "webp", "zip", "rar", "7z", "tar", "gz", "exe",
    "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "jar",
    "msi", "ps1", "lnk", "reg", "iso", "img", "docm", "xlsm", "pptm",
];

/// One authentication method result reported by `Authentication-Results`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthResult {
    Pass,
    Fail,
    None,
    /// The method was absent or reported a state outside the known set.
    #[default]
    Unknown,
}

/// Deterministic signals extracted from one snapshot.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HeuristicSignals {
    pub spf: AuthResult,
    pub dkim: AuthResult,
    pub dmarc: AuthResult,
    /// Whether these auth results came from the local verifier. Sender-supplied
    /// `Authentication-Results` headers are untrusted and are ignored.
    pub auth_results_trusted: bool,
    pub from_return_path_mismatch: bool,
    pub from_reply_to_mismatch: bool,
    pub display_name_address_mismatch: bool,
    pub punycode_domain: bool,
    pub ip_literal_url: bool,
    pub shortener_url: bool,
    pub executable_attachment: bool,
    pub double_extension_attachment: bool,
    pub html_only: bool,
    pub missing_message_id: bool,
    pub missing_date: bool,
    pub received_empty: bool,
    pub url_count: u32,
    pub attachment_count: u32,
    pub auth_failure_count: u8,
}

/// Tier 0 result: the raw signals, a bounded additive score, and fixed reason
/// codes for the signals that fired.
#[derive(Debug, Clone, PartialEq)]
pub struct HeuristicReport {
    pub signals: HeuristicSignals,
    pub delta: f32,
    pub reasons: Vec<&'static str>,
}

/// Analyze one bounded snapshot without network, disk, or model access.
pub fn analyze(snapshot: &MessageSnapshot) -> HeuristicReport {
    let mut results = [AuthResult::Unknown; 3];
    if snapshot.auth_results_trusted() {
        for header in snapshot.auth_results() {
            scan_auth_header(header, &mut results);
        }
    }
    let [spf, dkim, dmarc] = results;

    let from_domain = snapshot
        .from_addresses()
        .first()
        .and_then(|value| address_domain(value));
    let return_path_domain = snapshot
        .return_paths()
        .first()
        .and_then(|value| address_domain(value));
    let reply_to_domain = snapshot
        .reply_to()
        .first()
        .and_then(|value| address_domain(value));

    let from_return_path_mismatch =
        domains_differ(from_domain.as_deref(), return_path_domain.as_deref());
    let from_reply_to_mismatch = domains_differ(from_domain.as_deref(), reply_to_domain.as_deref());
    let display_name_address_mismatch = snapshot
        .from_addresses()
        .first()
        .is_some_and(|value| display_name_mismatch(value, from_domain.as_deref()));

    let punycode_domain = snapshot
        .from_addresses()
        .iter()
        .chain(snapshot.return_paths())
        .chain(snapshot.reply_to())
        .filter_map(|value| address_domain(value))
        .any(|domain| domain.contains("xn--"));

    let mut ip_literal_url = false;
    let mut shortener_url = false;
    for value in snapshot.urls() {
        let Ok(url) = Url::parse(value) else {
            continue;
        };
        ip_literal_url |= matches!(url.host(), Some(Host::Ipv4(_) | Host::Ipv6(_)));
        shortener_url |= url.host_str().is_some_and(host_is_shortener);
    }

    let executable_attachment = snapshot
        .attachments()
        .iter()
        .any(|attachment| has_executable_extension(&attachment.name));
    let double_extension_attachment = snapshot
        .attachments()
        .iter()
        .any(|attachment| has_double_extension(&attachment.name));

    let mut auth_failure_count = 0_u8;
    for result in [spf, dkim, dmarc] {
        if result == AuthResult::Fail {
            auth_failure_count = auth_failure_count.saturating_add(1);
        }
    }

    let signals = HeuristicSignals {
        spf,
        dkim,
        dmarc,
        auth_results_trusted: snapshot.auth_results_trusted(),
        from_return_path_mismatch,
        from_reply_to_mismatch,
        display_name_address_mismatch,
        punycode_domain,
        ip_literal_url,
        shortener_url,
        executable_attachment,
        double_extension_attachment,
        html_only: snapshot.html_only(),
        missing_message_id: snapshot
            .message_id()
            .is_none_or(|value| value.trim().is_empty()),
        missing_date: snapshot.date().is_none_or(|value| value.trim().is_empty()),
        received_empty: snapshot.received().is_empty(),
        url_count: count_as_u32(snapshot.urls().len()),
        attachment_count: count_as_u32(snapshot.attachments().len()),
        auth_failure_count,
    };

    let (delta, reasons) = score(&signals);
    HeuristicReport {
        signals,
        delta,
        reasons,
    }
}

/// Convert a snapshot-bounded list length to the report's counter type.
fn count_as_u32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// Add the weighted signals, then apply the aligned-authentication bonus and
/// clamp the result.
fn score(signals: &HeuristicSignals) -> (f32, Vec<&'static str>) {
    let mut delta = 0.0_f32;
    let mut reasons = Vec::new();

    if signals.dmarc == AuthResult::Fail {
        delta += 0.45;
        reasons.push("dmarc_fail");
    }
    if signals.spf == AuthResult::Fail {
        delta += 0.20;
        reasons.push("spf_fail");
    }
    if signals.dkim == AuthResult::Fail {
        delta += 0.15;
        reasons.push("dkim_fail");
    }
    if signals.from_return_path_mismatch {
        delta += 0.25;
        reasons.push("from_return_path_mismatch");
    }
    if signals.from_reply_to_mismatch {
        delta += 0.10;
        reasons.push("from_reply_to_mismatch");
    }
    if signals.display_name_address_mismatch {
        delta += 0.15;
        reasons.push("display_name_address_mismatch");
    }
    if signals.punycode_domain {
        delta += 0.10;
        reasons.push("punycode_domain");
    }
    if signals.ip_literal_url {
        delta += 0.25;
        reasons.push("ip_literal_url");
    }
    if signals.shortener_url {
        delta += 0.10;
        reasons.push("shortener_url");
    }
    if signals.executable_attachment {
        delta += 0.50;
        reasons.push("executable_attachment");
    }
    if signals.double_extension_attachment {
        delta += 0.35;
        reasons.push("double_extension_attachment");
    }
    if signals.html_only {
        delta += 0.10;
        reasons.push("html_only");
    }
    if signals.missing_message_id {
        delta += 0.05;
        reasons.push("missing_message_id");
    }
    if signals.missing_date {
        delta += 0.05;
        reasons.push("missing_date");
    }
    if signals.received_empty {
        delta += 0.10;
        reasons.push("received_empty");
    }
    if signals.url_count > 10 {
        delta += 0.10;
        reasons.push("many_urls");
    }
    if signals.auth_failure_count > 1 {
        delta += 0.10;
        reasons.push("multiple_auth_failures");
    }

    let aligned = signals.auth_aligned();
    if aligned {
        delta -= 0.30;
        reasons.push("auth_aligned");
    }

    (delta.clamp(-1.0, 1.0), reasons)
}

impl HeuristicSignals {
    /// True when every authentication method passed and no sender-identity or
    /// executable-attachment signal contradicts the aligned result.
    fn auth_aligned(&self) -> bool {
        self.dmarc == AuthResult::Pass
            && self.spf == AuthResult::Pass
            && self.dkim == AuthResult::Pass
            && !self.from_return_path_mismatch
            && !self.from_reply_to_mismatch
            && !self.display_name_address_mismatch
            && !self.executable_attachment
    }
}

/// Scan one header value for `spf=`, `dkim=`, and `dmarc=` results.
///
/// Tokens are split on whitespace, `;`, and `,`; only the leading result word
/// after `=` is mapped. Later observations merge into the accumulator with a
/// fixed precedence so a single `Fail` survives any number of `Pass` values.
fn scan_auth_header(header: &str, results: &mut [AuthResult; 3]) {
    for token in scan_prefix(header, AUTH_SCAN_BYTES)
        .split(|character: char| character.is_ascii_whitespace() || matches!(character, ';' | ','))
    {
        let Some((name, value)) = token.split_once('=') else {
            continue;
        };
        let Some(index) = auth_method_index(name.trim()) else {
            continue;
        };
        let candidate = auth_result_from_token(value);
        if let Some(slot) = results.get_mut(index) {
            *slot = merge_auth_result(*slot, candidate);
        }
    }
}

fn auth_method_index(name: &str) -> Option<usize> {
    if name.eq_ignore_ascii_case("spf") {
        Some(0)
    } else if name.eq_ignore_ascii_case("dkim") {
        Some(1)
    } else if name.eq_ignore_ascii_case("dmarc") {
        Some(2)
    } else {
        None
    }
}

/// Map the leading token of an authentication result word.
fn auth_result_from_token(value: &str) -> AuthResult {
    let token = value
        .trim()
        .split(|character: char| {
            !(character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
        })
        .next()
        .unwrap_or_default();
    if token.eq_ignore_ascii_case("pass") {
        AuthResult::Pass
    } else if token.eq_ignore_ascii_case("fail")
        || token.eq_ignore_ascii_case("softfail")
        || token.eq_ignore_ascii_case("permerror")
    {
        AuthResult::Fail
    } else if token.eq_ignore_ascii_case("none") {
        AuthResult::None
    } else {
        AuthResult::Unknown
    }
}

fn auth_result_rank(result: AuthResult) -> u8 {
    match result {
        AuthResult::Unknown => 0,
        AuthResult::None => 1,
        AuthResult::Pass => 2,
        AuthResult::Fail => 3,
    }
}

/// Keep the observation with the strongest precedence: Fail > Pass > None >
/// Unknown.
fn merge_auth_result(current: AuthResult, candidate: AuthResult) -> AuthResult {
    if auth_result_rank(candidate) > auth_result_rank(current) {
        candidate
    } else {
        current
    }
}

/// Borrow at most `max_bytes` bytes of `value`, stopping on a UTF-8 boundary.
fn scan_prefix(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value.get(..end).unwrap_or("")
}

/// Extract the domain of one address-like header value.
///
/// Domain of the address in a header value using quote/comment-aware parsing
/// (`"Brand <fake@evil.test>" <real@ok.test>` yields `ok.test`).
fn address_domain(value: &str) -> Option<String> {
    let address = crate::dkim::addr_spec(value.trim())?;
    let (_, domain) = address.trim().rsplit_once('@')?;
    normalize_domain(domain)
}

fn normalize_domain(raw: &str) -> Option<String> {
    let value = raw.trim();
    let has_forbidden_character = value
        .chars()
        .any(|character| character.is_whitespace() || character.is_control());
    if value.is_empty() || has_forbidden_character {
        return None;
    }
    let value = match value.strip_suffix('.') {
        Some(stripped) => stripped,
        None => value,
    };
    if value.is_empty() {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

/// Compare two optional domains; a missing side is never a mismatch.
fn domains_differ(left: Option<&str>, right: Option<&str>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => left != right,
        _ => false,
    }
}

/// Position of the first `<` outside quotes and comments.
fn unquoted_angle_open(value: &str) -> Option<usize> {
    let (mut quoted, mut escaped, mut comment) = (false, false, 0usize);
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if quoted || comment > 0 => escaped = true,
            '"' if comment == 0 => quoted = !quoted,
            '(' if !quoted => comment += 1,
            ')' if !quoted && comment > 0 => comment -= 1,
            '<' if !quoted && comment == 0 => return Some(index),
            _ => {}
        }
    }
    None
}

/// True when the From display name looks like an email address whose domain
/// differs from the From address domain.
fn display_name_mismatch(value: &str, address_domain: Option<&str>) -> bool {
    let Some(address_domain) = address_domain else {
        return false;
    };
    let bounded = scan_prefix(value, DISPLAY_NAME_SCAN_BYTES);
    let Some(start) = unquoted_angle_open(bounded) else {
        return false;
    };
    let Some(raw_name) = bounded.get(..start) else {
        return false;
    };
    let name = raw_name
        .trim()
        .trim_matches(|character| matches!(character, '"' | '\''))
        .trim();
    if !name.contains('@') {
        return false;
    }
    name.split(|c: char| {
        c.is_whitespace() || matches!(c, '<' | '>' | '(' | ')' | '"' | '\'' | ',' | ';')
    })
    .filter_map(|token| token.rsplit_once('@').map(|(_, domain)| domain))
    .filter_map(normalize_domain)
    .any(|display_domain| display_domain != address_domain)
}

fn host_is_shortener(host: &str) -> bool {
    SHORTENER_HOSTS
        .iter()
        .any(|candidate| host.eq_ignore_ascii_case(candidate))
}

/// Return the last two file extensions of an attachment name, ignoring any
/// directory prefix.
fn extensions(name: &str) -> (Option<&str>, Option<&str>) {
    let file = name.rsplit(['/', '\\']).next().unwrap_or("");
    // Windows drops trailing dots and spaces when it saves the file.
    let file = file.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    let Some((stem, last)) = file.rsplit_once('.') else {
        return (None, None);
    };
    // An empty segment (`a.pdf..zip`) does not separate the two extensions.
    let second = stem
        .trim_end_matches('.')
        .rsplit_once('.')
        .and_then(|(_, extension)| clean_extension(extension));
    (second, clean_extension(last))
}

fn clean_extension(raw: &str) -> Option<&str> {
    let extension = raw.trim();
    if extension.is_empty() || !extension.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }
    Some(extension)
}

fn has_executable_extension(name: &str) -> bool {
    let (_, last) = extensions(name);
    last.is_some_and(|extension| {
        EXECUTABLE_EXTENSIONS
            .iter()
            .any(|candidate| extension.eq_ignore_ascii_case(candidate))
    })
}

fn has_double_extension(name: &str) -> bool {
    match extensions(name) {
        (Some(first), Some(last)) => {
            extension_is_suspicious(first) && extension_is_suspicious(last)
        }
        _ => false,
    }
}

fn extension_is_suspicious(extension: &str) -> bool {
    SUSPICIOUS_EXTENSIONS
        .iter()
        .any(|candidate| extension.eq_ignore_ascii_case(candidate))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::antispam::{AttachmentDescriptor, Limits, SnapshotParts};

    fn build(parts: SnapshotParts) -> MessageSnapshot {
        match MessageSnapshot::build(parts, &Limits::default()) {
            Ok(snapshot) => snapshot,
            Err(error) => panic!("snapshot should build: {error}"),
        }
    }

    fn analyze_parts(parts: SnapshotParts) -> HeuristicReport {
        analyze(&build(parts))
    }

    fn attachment(name: &str) -> AttachmentDescriptor {
        AttachmentDescriptor {
            name: name.to_owned(),
            media_type: "application/octet-stream".to_owned(),
            size: 1,
            sha256: None,
        }
    }

    #[test]
    fn untrusted_auth_results_are_ignored() {
        let report = analyze_parts(SnapshotParts {
            auth_results: vec!["mx.test; spf=pass; dkim=pass; dmarc=pass".to_owned()],
            ..SnapshotParts::default()
        });
        assert_eq!(report.signals.spf, AuthResult::Unknown);
        assert_eq!(report.signals.dkim, AuthResult::Unknown);
        assert_eq!(report.signals.dmarc, AuthResult::Unknown);
        assert!(!report.signals.auth_results_trusted);
        assert!(!report.reasons.contains(&"auth_aligned"));
    }

    #[test]
    fn auth_results_use_failure_precedence_across_headers() {
        let report = analyze_parts(SnapshotParts {
            auth_results: vec![
                "mx.test; SPF=PASS smtp.mailfrom=a@example.test; dkim=fail header.d=example.test; dmarc=none"
                    .to_owned(),
                "mx.test; spf=fail smtp.mailfrom=a@example.test; dkim=pass; dmarc=pass".to_owned(),
            ],
            auth_results_trusted: true,
            ..SnapshotParts::default()
        });
        assert_eq!(report.signals.spf, AuthResult::Fail);
        assert_eq!(report.signals.dkim, AuthResult::Fail);
        assert_eq!(report.signals.dmarc, AuthResult::Pass);
        assert_eq!(report.signals.auth_failure_count, 2);
        assert!(report.reasons.contains(&"spf_fail"));
        assert!(report.reasons.contains(&"dkim_fail"));
        assert!(!report.reasons.contains(&"dmarc_fail"));
    }

    #[test]
    fn auth_tokens_map_to_the_documented_states() {
        let failing = analyze_parts(SnapshotParts {
            auth_results: vec!["mx.test; spf=softfail; dkim=permerror; dmarc=none".to_owned()],
            auth_results_trusted: true,
            ..SnapshotParts::default()
        });
        assert_eq!(failing.signals.spf, AuthResult::Fail);
        assert_eq!(failing.signals.dkim, AuthResult::Fail);
        assert_eq!(failing.signals.dmarc, AuthResult::None);
        assert_eq!(failing.signals.auth_failure_count, 2);

        let unknown = analyze_parts(SnapshotParts {
            auth_results: vec!["mx.test; spf=temperror; dkim=neutral; dmarc=missing".to_owned()],
            auth_results_trusted: true,
            ..SnapshotParts::default()
        });
        assert_eq!(unknown.signals.spf, AuthResult::Unknown);
        assert_eq!(unknown.signals.dkim, AuthResult::Unknown);
        assert_eq!(unknown.signals.dmarc, AuthResult::Unknown);
        assert_eq!(unknown.signals.auth_failure_count, 0);
    }

    #[test]
    fn address_domain_extracts_and_rejects_invalid_values() {
        assert_eq!(
            address_domain("Alice <alice@Example.COM>"),
            Some("example.com".to_owned())
        );
        assert_eq!(
            address_domain("  <bounce@example.com>  "),
            Some("example.com".to_owned())
        );
        assert_eq!(
            address_domain("alice@example.com."),
            Some("example.com".to_owned())
        );
        assert_eq!(address_domain("no-at-sign"), None);
        assert_eq!(address_domain("alice@exa mple.com"), None);
        assert_eq!(address_domain("alice@exa\tmple.com"), None);
        assert_eq!(address_domain(""), None);
        assert_eq!(address_domain("<alice@>"), None);
    }

    #[test]
    fn domain_mismatches_ignore_missing_sides() {
        let report = analyze_parts(SnapshotParts {
            from: vec!["Alice <alice@Example.COM>".to_owned()],
            return_path: vec!["bounce@other.test".to_owned()],
            reply_to: vec!["reply@example.com".to_owned()],
            ..SnapshotParts::default()
        });
        assert!(report.signals.from_return_path_mismatch);
        assert!(!report.signals.from_reply_to_mismatch);

        let report = analyze_parts(SnapshotParts {
            from: vec!["alice@example.com".to_owned()],
            ..SnapshotParts::default()
        });
        assert!(!report.signals.from_return_path_mismatch);
        assert!(!report.signals.from_reply_to_mismatch);
    }

    #[test]
    fn display_name_email_domain_mismatch_is_detected() {
        let spoofed = analyze_parts(SnapshotParts {
            from: vec!["\"billing@paypal.com\" <alice@evil.test>".to_owned()],
            ..SnapshotParts::default()
        });
        assert!(spoofed.signals.display_name_address_mismatch);

        let honest = analyze_parts(SnapshotParts {
            from: vec!["\"PayPal Billing\" <billing@paypal.com>".to_owned()],
            ..SnapshotParts::default()
        });
        assert!(!honest.signals.display_name_address_mismatch);
    }

    #[test]
    fn punycode_domains_are_detected_in_any_sender_field() {
        let report = analyze_parts(SnapshotParts {
            from: vec!["user@XN--BCHER-KVA.example".to_owned()],
            ..SnapshotParts::default()
        });
        assert!(report.signals.punycode_domain);

        let report = analyze_parts(SnapshotParts {
            from: vec!["user@example.test".to_owned()],
            return_path: vec!["bounce@xn--evil.example".to_owned()],
            ..SnapshotParts::default()
        });
        assert!(report.signals.punycode_domain);
    }

    #[test]
    fn ip_literals_and_shorteners_are_flagged_by_host_only() {
        let report = analyze_parts(SnapshotParts {
            urls: vec![
                "http://192.0.2.1/login".to_owned(),
                "https://[2001:db8::1]/".to_owned(),
                "https://bit.ly/abc".to_owned(),
                "https://example.test/192.0.2.1".to_owned(),
                "not a url".to_owned(),
                "https://example.test/".to_owned(),
            ],
            ..SnapshotParts::default()
        });
        assert!(report.signals.ip_literal_url);
        assert!(report.signals.shortener_url);
        assert_eq!(report.signals.url_count, 6);

        let lookalike = analyze_parts(SnapshotParts {
            urls: vec!["https://bit.ly.evil.test/abc".to_owned()],
            ..SnapshotParts::default()
        });
        assert!(!lookalike.signals.shortener_url);
        assert!(!lookalike.signals.ip_literal_url);
    }

    #[test]
    fn executable_and_double_extension_attachments_are_flagged() {
        let report = analyze_parts(SnapshotParts {
            attachments: vec![
                attachment("invoice.PDF.EXE"),
                attachment("photo.jpg.js"),
                attachment("notes.txt"),
            ],
            ..SnapshotParts::default()
        });
        assert!(report.signals.executable_attachment);
        assert!(report.signals.double_extension_attachment);
        assert_eq!(report.signals.attachment_count, 3);

        let safe = analyze_parts(SnapshotParts {
            attachments: vec![attachment("report.pdf"), attachment("archive.zip")],
            ..SnapshotParts::default()
        });
        assert!(!safe.signals.executable_attachment);
        assert!(!safe.signals.double_extension_attachment);

        for name in [
            "invoice.exe.",
            "invoice.pdf.exe. ",
            "invoice.pdf.exe . .",
            "invoice.exe.\t",
            "invoice.exe.\u{a0}",
        ] {
            let report = analyze_parts(SnapshotParts {
                attachments: vec![attachment(name)],
                ..SnapshotParts::default()
            });
            assert!(report.signals.executable_attachment, "{name}");
        }
        let report = analyze_parts(SnapshotParts {
            attachments: vec![attachment("invoice.pdf..zip")],
            ..SnapshotParts::default()
        });
        assert!(report.signals.double_extension_attachment);
    }

    #[test]
    fn delta_is_clamped_to_the_upper_bound() {
        let mut urls = vec![
            "http://192.0.2.1/".to_owned(),
            "https://bit.ly/x".to_owned(),
        ];
        for index in 0..9 {
            urls.push(format!("https://example.test/{index}"));
        }
        let report = analyze_parts(SnapshotParts {
            from: vec!["\"billing@paypal.com\" <alice@xn--pple-43d.example>".to_owned()],
            return_path: vec!["bounce@other.test".to_owned()],
            reply_to: vec!["reply@another.test".to_owned()],
            auth_results: vec!["mx.test; spf=fail; dkim=fail; dmarc=fail".to_owned()],
            auth_results_trusted: true,
            message_id: None,
            date: None,
            received: Vec::new(),
            urls,
            attachments: vec![attachment("invoice.pdf.exe"), attachment("photo.jpg.js")],
            html_only: true,
            ..SnapshotParts::default()
        });
        assert!(report.delta > 1.0 - f32::EPSILON);
        assert_eq!(report.delta, 1.0);
        assert_eq!(report.signals.auth_failure_count, 3);
        assert_eq!(report.signals.url_count, 11);
    }

    #[test]
    fn aligned_authenticated_message_scores_negative() {
        let report = analyze_parts(SnapshotParts {
            from: vec!["Alice <alice@example.com>".to_owned()],
            return_path: vec!["bounce@example.com".to_owned()],
            reply_to: vec!["reply@example.com".to_owned()],
            auth_results: vec![
                "mx.example; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass"
                    .to_owned(),
            ],
            auth_results_trusted: true,
            message_id: Some("<id@example.com>".to_owned()),
            date: Some("Sun, 08 Nov 2026 10:00:00 +0000".to_owned()),
            received: vec!["from mx.example by inbox.example".to_owned()],
            ..SnapshotParts::default()
        });
        assert!(report.delta < 0.0);
        assert!((report.delta + 0.30).abs() < 1e-6);
        assert_eq!(report.reasons, vec!["auth_aligned"]);
        assert_eq!(
            report.signals,
            HeuristicSignals {
                spf: AuthResult::Pass,
                dkim: AuthResult::Pass,
                dmarc: AuthResult::Pass,
                auth_results_trusted: true,
                ..HeuristicSignals::default()
            }
        );
    }

    #[test]
    fn aligned_auth_requires_matching_reply_to_and_display_name() {
        let report = analyze_parts(SnapshotParts {
            from: vec!["Alice <alice@example.com>".to_owned()],
            return_path: vec!["bounce@example.com".to_owned()],
            reply_to: vec!["reply@other.test".to_owned()],
            auth_results: vec!["mx.example; spf=pass; dkim=pass; dmarc=pass".to_owned()],
            auth_results_trusted: true,
            message_id: Some("<id@example.com>".to_owned()),
            date: Some("Sun, 08 Nov 2026 10:00:00 +0000".to_owned()),
            received: vec!["from mx.example by inbox.example".to_owned()],
            ..SnapshotParts::default()
        });
        assert!(report.signals.from_reply_to_mismatch);
        assert!(
            !report.reasons.contains(&"auth_aligned"),
            "a mismatched Reply-To must not earn the aligned bonus"
        );
    }

    #[test]
    fn quoted_angle_brackets_in_display_name_do_not_spoof_domain() {
        assert_eq!(
            address_domain("\"Brand <fake@evil.test>\" <real@ok.test>").as_deref(),
            Some("ok.test")
        );
        assert!(display_name_mismatch(
            "\"Brand <fake@evil.test>\" <real@ok.test>",
            Some("ok.test")
        ));
        assert!(!display_name_mismatch(
            "\"Brand <same@ok.test>\" <real@ok.test>",
            Some("ok.test")
        ));
        assert!(display_name_mismatch(
            "\"spoof@evil.test\" <real@ok.test>",
            Some("ok.test")
        ));
        assert!(display_name_mismatch(
            "\"support@paypal.com (Official)\" <phish@evil.test>",
            Some("evil.test")
        ));
        assert!(display_name_mismatch(
            "\"PayPal <billing@paypal.com> Support\" <phish@evil.test>",
            Some("evil.test")
        ));
    }
}
