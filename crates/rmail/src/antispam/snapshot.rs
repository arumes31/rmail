//! Bounded, canonical message snapshot for the antispam pipeline.
//!
//! [`MessageSnapshot::build`] copies only what the classifier and the
//! heuristic tier need, truncates every input-derived string on a UTF-8
//! character boundary, enforces the configured count/byte budgets, and freezes
//! the result as canonical JSON. The snapshot never carries more than
//! `limits.max_state_bytes`; its SHA-256 digest is the only audit value derived
//! from message content.
//!
//! Values that cannot be interpreted (an unparsable URL, an unknown media type,
//! an unusual address) are retained as bounded text instead of rejecting the
//! whole message. Only an unusable limit or an exceeded byte budget fails the
//! build.

use super::Limits;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use std::net::IpAddr;

/// Domain separator mixed into the snapshot digest.
const DIGEST_DOMAIN: &[u8] = b"rmail-antispam-snapshot-v1\0";
/// Maximum addresses retained from one address list.
const MAX_ADDRESSES: usize = 64;
/// Maximum bytes retained from one URL.
const MAX_URL_BYTES: usize = 2048;
/// Maximum bytes retained from one attachment name.
const MAX_ATTACHMENT_NAME_BYTES: usize = 512;
/// Maximum bytes retained from one attachment media type.
const MAX_MEDIA_TYPE_BYTES: usize = 255;
/// Maximum bytes retained from one attachment SHA-256 value.
const MAX_SHA256_BYTES: usize = 64;

/// One attachment as presented to the classifier.
///
/// `sha256` is optional because a caller may know only the size. The value is
/// bounded text, not a validated digest.
#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentDescriptor {
    pub name: String,
    pub media_type: String,
    pub size: u64,
    pub sha256: Option<String>,
}

impl std::fmt::Debug for AttachmentDescriptor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AttachmentDescriptor")
            .field("name", &"<redacted>")
            .field("media_type", &"<redacted>")
            .field("size", &self.size)
            .field("sha256", &self.sha256.as_ref().map(|_| "<set>"))
            .finish()
    }
}

/// Raw snapshot input. Every string is unbounded until
/// [`MessageSnapshot::build`] converts this into the canonical bounded form.
///
/// This is a plain data holder; it is never logged or persisted by the
/// antispam pipeline.
#[derive(Default, Clone, PartialEq)]
pub struct SnapshotParts {
    pub helo: Option<String>,
    pub peer_ip: Option<IpAddr>,
    pub mail_from: Option<String>,
    pub rcpt_count: usize,
    pub from: Vec<String>,
    pub return_path: Vec<String>,
    pub reply_to: Vec<String>,
    pub subject: Option<String>,
    pub message_id: Option<String>,
    pub date: Option<String>,
    pub received: Vec<String>,
    pub auth_results: Vec<String>,
    /// True only when `auth_results` were produced by the local MTA/verifier.
    /// Raw `Authentication-Results` headers supplied by the sender are
    /// untrusted and must leave this false; otherwise a forged header could
    /// earn the clean-auth bonus.
    pub auth_results_trusted: bool,
    pub body_text: Option<String>,
    pub urls: Vec<String>,
    pub attachments: Vec<AttachmentDescriptor>,
    pub html_only: bool,
}

impl std::fmt::Debug for SnapshotParts {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SnapshotParts")
            .field("helo", &self.helo.as_ref().map(|_| "<redacted>"))
            .field("peer_ip", &self.peer_ip.map(|_| "<redacted>"))
            .field("mail_from", &self.mail_from.as_ref().map(|_| "<redacted>"))
            .field("rcpt_count", &self.rcpt_count)
            .field("from_count", &self.from.len())
            .field("return_path_count", &self.return_path.len())
            .field("reply_to_count", &self.reply_to.len())
            .field("subject", &self.subject.as_ref().map(|_| "<redacted>"))
            .field(
                "message_id",
                &self.message_id.as_ref().map(|_| "<redacted>"),
            )
            .field("date", &self.date.as_ref().map(|_| "<redacted>"))
            .field("received_count", &self.received.len())
            .field("auth_results_count", &self.auth_results.len())
            .field("auth_results_trusted", &self.auth_results_trusted)
            .field("body_text", &self.body_text.as_ref().map(|_| "<redacted>"))
            .field("url_count", &self.urls.len())
            .field("attachment_count", &self.attachments.len())
            .field("html_only", &self.html_only)
            .finish()
    }
}

/// Immutable, bounded message view used by every antispam tier.
///
/// Construction enforces all limits, so the getters and
/// [`Self::state_json`] always describe the same bounded state. `Debug` exposes
/// only the digest, byte count and list counts, never message content.
pub struct MessageSnapshot {
    parts: SnapshotParts,
    canonical: Value,
    bytes: Vec<u8>,
    classifier_text: String,
    digest: [u8; 32],
}

impl MessageSnapshot {
    /// Bound `parts`, build the canonical JSON state, and enforce
    /// `limits.max_state_bytes`.
    ///
    /// The body text is shortened on a UTF-8 character boundary until the
    /// canonical state fits. Only a message whose non-body metadata alone
    /// exceeds the budget is rejected.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError::InvalidLimit`] when a required limit is zero
    /// and [`SnapshotError::TooLarge`] when the canonical state does not fit
    /// the configured byte budget even with an empty body.
    pub fn build(mut parts: SnapshotParts, limits: &Limits) -> Result<Self, SnapshotError> {
        validate_limits(limits)?;
        bound_parts(&mut parts, limits);
        let (canonical, bytes) = loop {
            let canonical = canonical_state(&parts);
            // A `Value` made only of strings, integers, booleans, arrays and
            // objects always serializes; fail closed if that invariant breaks.
            let bytes = serde_json::to_vec(&canonical).map_err(|_| SnapshotError::TooLarge)?;
            if bytes.len() <= limits.max_state_bytes {
                break (canonical, bytes);
            }
            let Some(body) = parts.body_text.as_mut() else {
                return Err(SnapshotError::TooLarge);
            };
            let chars = body.chars().count();
            if chars == 0 {
                return Err(SnapshotError::TooLarge);
            }
            let excess = bytes.len() - limits.max_state_bytes;
            // One removed character saves at least one JSON byte; the division
            // keeps the loop bounded for multi-byte text and JSON escapes.
            let drop_chars = (excess / 4 + 1).min(chars);
            let keep = chars - drop_chars;
            *body = body.chars().take(keep).collect();
        };
        let digest = snapshot_digest(&bytes);
        let classifier_text = classifier_text(&parts);
        Ok(Self {
            parts,
            canonical,
            bytes,
            classifier_text,
            digest,
        })
    }

    /// SHA-256 over the versioned domain separator followed by the exact
    /// canonical bytes.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Canonical JSON state with stable, sorted keys.
    pub fn state_json(&self) -> &Value {
        &self.canonical
    }

    /// Compact plain-text state for the Jev-compatible classifier.
    ///
    /// The model is a zero-shot decision encoder; the structured JSON state
    /// biased it toward `spam` for legitimate ham. This view keeps the sender,
    /// subject, trusted auth results and a bounded body excerpt. URLs and
    /// attachment descriptors stay in tier 0 and the full JSON in tier 2.
    pub fn classifier_state(&self) -> &str {
        &self.classifier_text
    }

    /// Exact canonical JSON bytes that were digested.
    pub fn state_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The bounded, truncated input view that produced this snapshot.
    pub fn parts(&self) -> &SnapshotParts {
        &self.parts
    }

    pub fn helo(&self) -> Option<&str> {
        self.parts.helo.as_deref()
    }

    /// Peer address, when the SMTP layer supplied a valid one.
    pub fn peer_ip(&self) -> Option<IpAddr> {
        self.parts.peer_ip
    }

    pub fn mail_from(&self) -> Option<&str> {
        self.parts.mail_from.as_deref()
    }

    pub fn rcpt_count(&self) -> usize {
        self.parts.rcpt_count
    }

    pub fn from_addresses(&self) -> &[String] {
        &self.parts.from
    }

    pub fn return_paths(&self) -> &[String] {
        &self.parts.return_path
    }

    pub fn reply_to(&self) -> &[String] {
        &self.parts.reply_to
    }

    pub fn subject(&self) -> Option<&str> {
        self.parts.subject.as_deref()
    }

    pub fn message_id(&self) -> Option<&str> {
        self.parts.message_id.as_deref()
    }

    pub fn date(&self) -> Option<&str> {
        self.parts.date.as_deref()
    }

    pub fn received(&self) -> &[String] {
        &self.parts.received
    }

    pub fn auth_results(&self) -> &[String] {
        &self.parts.auth_results
    }

    /// Whether the auth results came from the local verifier rather than a
    /// sender-supplied header.
    pub fn auth_results_trusted(&self) -> bool {
        self.parts.auth_results_trusted
    }

    pub fn body_text(&self) -> Option<&str> {
        self.parts.body_text.as_deref()
    }

    pub fn urls(&self) -> &[String] {
        &self.parts.urls
    }

    pub fn attachments(&self) -> &[AttachmentDescriptor] {
        &self.parts.attachments
    }

    pub fn html_only(&self) -> bool {
        self.parts.html_only
    }
}

impl fmt::Debug for MessageSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MessageSnapshot")
            .field("digest", &hex_digest(&self.digest))
            .field("state_bytes", &self.bytes.len())
            .field("urls", &self.parts.urls.len())
            .field("attachments", &self.parts.attachments.len())
            .finish_non_exhaustive()
    }
}

/// Snapshot construction failure. Carries no message content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    /// The canonical state would exceed the configured byte budget.
    TooLarge,
    /// A limit used by snapshot construction is zero.
    InvalidLimit,
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TooLarge => "antispam snapshot exceeds the state byte limit",
            Self::InvalidLimit => "antispam snapshot limit must be positive",
        })
    }
}

impl std::error::Error for SnapshotError {}

fn validate_limits(limits: &Limits) -> Result<(), SnapshotError> {
    if limits.max_state_bytes == 0
        || limits.max_header_bytes == 0
        || limits.max_body_chars == 0
        || limits.max_urls == 0
        || limits.max_attachments == 0
        || limits.max_received == 0
        || limits.max_auth_results == 0
    {
        return Err(SnapshotError::InvalidLimit);
    }
    Ok(())
}

fn bound_parts(parts: &mut SnapshotParts, limits: &Limits) {
    // Cumulative header budget, spent in priority order. The previous code
    // applied `max_header_bytes` to every string independently, so three
    // address lists of 64 entries could materialize megabytes before the
    // post-build state check.
    let mut header_budget = limits.max_header_bytes;
    cap_option(&mut parts.subject, &mut header_budget);
    cap_option(&mut parts.message_id, &mut header_budget);
    cap_option(&mut parts.date, &mut header_budget);
    cap_option(&mut parts.helo, &mut header_budget);
    cap_option(&mut parts.mail_from, &mut header_budget);
    cap_strings(
        &mut parts.from,
        MAX_ADDRESSES,
        usize::MAX,
        &mut header_budget,
    );
    cap_strings(
        &mut parts.return_path,
        MAX_ADDRESSES,
        usize::MAX,
        &mut header_budget,
    );
    cap_strings(
        &mut parts.reply_to,
        MAX_ADDRESSES,
        usize::MAX,
        &mut header_budget,
    );

    // Receipt/auth evidence gets its own quarter-header budget so a long
    // Received chain cannot crowd out the sender identity.
    let mut received_budget = limits.max_header_bytes / 4;
    cap_strings(
        &mut parts.received,
        limits.max_received,
        usize::MAX,
        &mut received_budget,
    );
    let mut auth_budget = limits.max_header_bytes / 4;
    cap_strings(
        &mut parts.auth_results,
        limits.max_auth_results,
        usize::MAX,
        &mut auth_budget,
    );

    // URLs and attachment descriptors are bounded independently because the
    // model needs their shape even when the body is truncated.
    let mut url_budget = (limits.max_state_bytes / 12).max(1024);
    cap_strings(
        &mut parts.urls,
        limits.max_urls,
        MAX_URL_BYTES,
        &mut url_budget,
    );
    let mut attachment_budget = (limits.max_state_bytes / 24).max(512);
    cap_attachments(
        &mut parts.attachments,
        limits.max_attachments,
        &mut attachment_budget,
    );

    parts.body_text = parts
        .body_text
        .take()
        .map(|value| truncate_chars(&value, limits.max_body_chars));
}

fn cap_option(value: &mut Option<String>, budget: &mut usize) {
    let Some(text) = value.as_mut() else {
        return;
    };
    if *budget == 0 {
        value.take();
        return;
    }
    let bounded = truncate_bytes(text, *budget);
    *budget -= bounded.len();
    *text = bounded;
}

fn cap_strings(
    items: &mut Vec<String>,
    max_items: usize,
    max_item_bytes: usize,
    budget: &mut usize,
) {
    items.truncate(max_items);
    let mut kept = Vec::with_capacity(items.len());
    for item in items.drain(..) {
        if *budget == 0 {
            continue;
        }
        let bounded = truncate_bytes(&item, max_item_bytes.min(*budget));
        *budget -= bounded.len();
        kept.push(bounded);
    }
    *items = kept;
}

fn cap_attachments(items: &mut Vec<AttachmentDescriptor>, max_items: usize, budget: &mut usize) {
    items.truncate(max_items);
    let mut kept = Vec::with_capacity(items.len());
    for mut attachment in items.drain(..) {
        if *budget == 0 {
            continue;
        }
        attachment.name = truncate_bytes(&attachment.name, MAX_ATTACHMENT_NAME_BYTES.min(*budget));
        *budget -= attachment.name.len();
        if *budget > 0 {
            attachment.media_type =
                truncate_bytes(&attachment.media_type, MAX_MEDIA_TYPE_BYTES.min(*budget));
            *budget -= attachment.media_type.len();
        } else {
            attachment.media_type.clear();
        }
        if let Some(sha256) = attachment.sha256.take()
            && *budget > 0
        {
            let bounded = truncate_bytes(&sha256, MAX_SHA256_BYTES.min(*budget));
            *budget -= bounded.len();
            attachment.sha256 = Some(bounded);
        }
        kept.push(attachment);
    }
    *items = kept;
}

/// Truncate to at most `max_bytes` bytes without splitting a UTF-8 character.
fn truncate_bytes(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    match value.get(..end) {
        Some(truncated) => truncated.to_owned(),
        None => String::new(),
    }
}

/// Truncate to at most `max_chars` characters.
fn truncate_chars(value: &str, max_chars: usize) -> String {
    match value.char_indices().nth(max_chars) {
        Some((end, _)) => match value.get(..end) {
            Some(truncated) => truncated.to_owned(),
            None => String::new(),
        },
        None => value.to_owned(),
    }
}

/// Body characters included in the compact classifier state. Tier 0 sees the
/// full bounded body; tier 1 only needs enough text for a content decision.
const CLASSIFIER_BODY_CHARS: usize = 2_000;
/// Hard cap for the compact classifier state.
const CLASSIFIER_STATE_BYTES: usize = 4_096;
/// Subject and From characters in the compact classifier state, so a padded
/// header cannot push the body out of the byte cap.
const CLASSIFIER_HEADER_CHARS: usize = 256;

fn classifier_text(parts: &SnapshotParts) -> String {
    let mut text = String::new();
    text.push_str("Subject: ");
    text.push_str(&truncate_chars(
        &single_line(&visible(parts.subject.as_deref().unwrap_or(""))),
        CLASSIFIER_HEADER_CHARS,
    ));
    text.push('\n');
    text.push_str("From: ");
    text.push_str(&truncate_chars(
        &single_line(&visible(&parts.from.join("; "))),
        CLASSIFIER_HEADER_CHARS,
    ));
    text.push('\n');
    if parts.auth_results_trusted && !parts.auth_results.is_empty() {
        text.push_str("Authentication-Results: ");
        text.push_str(&single_line(&parts.auth_results.join("; ")));
        text.push('\n');
    }
    text.push('\n');
    if let Some(body) = parts.body_text.as_deref() {
        let body = visible(body);
        let room = CLASSIFIER_STATE_BYTES.saturating_sub(text.len());
        if body.len() <= room && body.chars().count() <= CLASSIFIER_BODY_CHARS {
            text.push_str(&body);
        } else {
            // Head and tail in equal shares: filler at the top of a long
            // message cannot push everything else out of the window.
            let half = CLASSIFIER_BODY_CHARS / 2;
            let head = truncate_bytes(&truncate_chars(&body, half), room / 2);
            let mut tail = body
                .char_indices()
                .rev()
                .nth(half - 1)
                .map_or(0, |(index, _)| index)
                .max(body.len().saturating_sub((room / 2).saturating_sub(1)))
                .max(head.len());
            while !body.is_char_boundary(tail) {
                tail += 1;
            }
            text.push_str(&head);
            text.push('\n');
            text.push_str(&body[tail..]);
        }
    }
    if text.len() > CLASSIFIER_STATE_BYTES {
        truncate_bytes(&text, CLASSIFIER_STATE_BYTES)
    } else {
        text
    }
}

/// Drop invisible format characters (zero-width spaces and joiners, bidi
/// marks, soft hyphens, BOM) and collapse whitespace runs, so padding cannot
/// fill the classifier window with nothing a reader sees.
fn visible(value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(64 * 1024));
    let mut pending: Option<char> = None;
    for character in value.chars() {
        if matches!(
            character,
            '\u{00AD}' | '\u{034F}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}'
        ) {
            continue;
        }
        if character.is_whitespace() {
            if character == '\n' || pending.is_none() {
                pending = Some(if character == '\n' { '\n' } else { ' ' });
            }
            continue;
        }
        if let Some(space) = pending.take()
            && !out.is_empty()
        {
            out.push(space);
        }
        out.push(character);
    }
    out
}

/// Header-like fields are one line in the classifier state; body newlines stay.
fn single_line(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn canonical_state(parts: &SnapshotParts) -> Value {
    // `serde_json::Map` preserves sorted order both with and without the
    // `preserve_order` feature, so insertion follows the same sorted order.
    let mut state = Map::new();
    state.insert(
        "attachments".to_owned(),
        Value::Array(parts.attachments.iter().map(canonical_attachment).collect()),
    );
    state.insert(
        "auth_results".to_owned(),
        canonical_strings(&parts.auth_results),
    );
    state.insert(
        "auth_results_trusted".to_owned(),
        Value::Bool(parts.auth_results_trusted),
    );
    state.insert(
        "body_text".to_owned(),
        canonical_option(parts.body_text.as_deref()),
    );
    state.insert("date".to_owned(), canonical_option(parts.date.as_deref()));
    state.insert("from".to_owned(), canonical_strings(&parts.from));
    state.insert("helo".to_owned(), canonical_option(parts.helo.as_deref()));
    state.insert("html_only".to_owned(), Value::Bool(parts.html_only));
    state.insert(
        "mail_from".to_owned(),
        canonical_option(parts.mail_from.as_deref()),
    );
    state.insert(
        "message_id".to_owned(),
        canonical_option(parts.message_id.as_deref()),
    );
    state.insert(
        "peer_ip".to_owned(),
        match parts.peer_ip {
            Some(peer_ip) => Value::String(peer_ip.to_string()),
            None => Value::Null,
        },
    );
    state.insert("rcpt_count".to_owned(), Value::from(parts.rcpt_count));
    state.insert("received".to_owned(), canonical_strings(&parts.received));
    state.insert("reply_to".to_owned(), canonical_strings(&parts.reply_to));
    state.insert(
        "return_path".to_owned(),
        canonical_strings(&parts.return_path),
    );
    state.insert(
        "subject".to_owned(),
        canonical_option(parts.subject.as_deref()),
    );
    state.insert("urls".to_owned(), canonical_strings(&parts.urls));
    Value::Object(state)
}

fn canonical_attachment(attachment: &AttachmentDescriptor) -> Value {
    let mut object = Map::new();
    object.insert(
        "media_type".to_owned(),
        Value::String(attachment.media_type.clone()),
    );
    object.insert("name".to_owned(), Value::String(attachment.name.clone()));
    object.insert(
        "sha256".to_owned(),
        canonical_option(attachment.sha256.as_deref()),
    );
    object.insert("size".to_owned(), Value::from(attachment.size));
    Value::Object(object)
}

fn canonical_strings(items: &[String]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|item| Value::String(item.clone()))
            .collect(),
    )
}

fn canonical_option(value: Option<&str>) -> Value {
    match value {
        Some(value) => Value::String(value.to_owned()),
        None => Value::Null,
    }
}

fn snapshot_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DIGEST_DOMAIN);
    hasher.update(bytes);
    hasher.finalize().into()
}

fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn build(parts: SnapshotParts, limits: &Limits) -> MessageSnapshot {
        match MessageSnapshot::build(parts, limits) {
            Ok(snapshot) => snapshot,
            Err(error) => panic!("snapshot should build: {error}"),
        }
    }

    #[test]
    fn header_truncation_stops_on_char_boundary() {
        let limits = Limits {
            max_header_bytes: 5,
            ..Limits::default()
        };
        let parts = SnapshotParts {
            subject: Some("\u{00e9}\u{00e9}\u{00e9}".to_owned()),
            ..SnapshotParts::default()
        };
        let snapshot = build(parts, &limits);
        let subject = snapshot.subject().expect("subject");
        assert_eq!(subject, "\u{00e9}\u{00e9}");
        assert!(subject.len() <= limits.max_header_bytes);
        assert!(subject.is_char_boundary(subject.len()));

        let parts = SnapshotParts {
            subject: Some("ab\u{1f600}".to_owned()),
            ..SnapshotParts::default()
        };
        let snapshot = build(parts, &limits);
        assert_eq!(snapshot.subject(), Some("ab"));
    }

    #[test]
    fn body_truncation_counts_characters() {
        let limits = Limits {
            max_body_chars: 2,
            ..Limits::default()
        };
        let parts = SnapshotParts {
            body_text: Some("\u{65e5}\u{672c}\u{8a9e}".to_owned()),
            ..SnapshotParts::default()
        };
        let snapshot = build(parts, &limits);
        let body = snapshot.body_text().expect("body");
        assert_eq!(body, "\u{65e5}\u{672c}");
        assert_eq!(body.chars().count(), 2);
        assert!(body.len() > 2);
    }

    #[test]
    fn list_counts_and_item_sizes_are_capped() {
        let attachment = AttachmentDescriptor {
            name: "n".repeat(4_000),
            media_type: "m".repeat(1_000),
            size: 42,
            sha256: Some("s".repeat(200)),
        };
        let parts = SnapshotParts {
            from: vec!["from@example.test".to_owned(); 100],
            return_path: vec!["path@example.test".to_owned(); 100],
            reply_to: vec!["reply@example.test".to_owned(); 100],
            received: vec!["received".to_owned(); 100],
            auth_results: vec!["auth".to_owned(); 100],
            urls: vec!["u".repeat(4_000); 100],
            attachments: vec![attachment; 100],
            ..SnapshotParts::default()
        };
        let limits = Limits {
            max_state_bytes: 128 * 1024,
            ..Limits::default()
        };
        let snapshot = build(parts, &limits);

        assert!(snapshot.from_addresses().len() <= MAX_ADDRESSES);
        assert!(snapshot.return_paths().len() <= MAX_ADDRESSES);
        assert!(snapshot.reply_to().len() <= MAX_ADDRESSES);
        assert!(snapshot.received().len() <= limits.max_received);
        assert!(snapshot.auth_results().len() <= limits.max_auth_results);
        assert!(snapshot.urls().len() <= limits.max_urls);
        assert!(snapshot.urls().iter().all(|url| url.len() <= MAX_URL_BYTES));
        assert!(
            snapshot.urls().iter().map(String::len).sum::<usize>()
                <= (limits.max_state_bytes / 12).max(1088)
        );
        assert!(snapshot.attachments().len() <= limits.max_attachments);
        for attachment in snapshot.attachments() {
            assert!(attachment.name.len() <= MAX_ATTACHMENT_NAME_BYTES);
            assert!(attachment.media_type.len() <= MAX_MEDIA_TYPE_BYTES);
            assert!(
                attachment
                    .sha256
                    .as_deref()
                    .is_none_or(|value| value.len() <= MAX_SHA256_BYTES)
            );
            assert_eq!(attachment.size, 42);
        }
    }

    #[test]
    fn metadata_budget_is_cumulative() {
        let limits = Limits::default();
        let attachment = AttachmentDescriptor {
            name: "n".repeat(4_000),
            media_type: "m".repeat(1_000),
            size: 42,
            sha256: Some("s".repeat(200)),
        };
        let parts = SnapshotParts {
            subject: Some("s".repeat(100_000)),
            from: vec!["from@example.test".to_owned(); 1_000],
            return_path: vec!["path@example.test".to_owned(); 1_000],
            reply_to: vec!["reply@example.test".to_owned(); 1_000],
            received: vec!["received".to_owned(); 1_000],
            auth_results: vec!["auth".to_owned(); 1_000],
            urls: vec!["u".repeat(10_000); 1_000],
            attachments: vec![attachment; 1_000],
            body_text: Some("b".repeat(100_000)),
            ..SnapshotParts::default()
        };
        let snapshot = build(parts, &limits);

        let header_total = snapshot.subject().map(str::len).unwrap_or(0)
            + snapshot.message_id().map(str::len).unwrap_or(0)
            + snapshot.date().map(str::len).unwrap_or(0)
            + snapshot.helo().map(str::len).unwrap_or(0)
            + snapshot.mail_from().map(str::len).unwrap_or(0)
            + snapshot
                .from_addresses()
                .iter()
                .map(String::len)
                .sum::<usize>()
            + snapshot
                .return_paths()
                .iter()
                .map(String::len)
                .sum::<usize>()
            + snapshot.reply_to().iter().map(String::len).sum::<usize>();
        assert!(header_total <= limits.max_header_bytes);
        assert!(snapshot.state_bytes().len() <= limits.max_state_bytes);
    }

    #[test]
    fn addresses_are_capped_and_bounded_by_header_bytes() {
        let limits = Limits {
            max_header_bytes: 7,
            ..Limits::default()
        };
        let parts = SnapshotParts {
            from: vec!["user@example.test".to_owned(); 100],
            ..SnapshotParts::default()
        };
        let snapshot = build(parts, &limits);
        assert_eq!(snapshot.from_addresses().len(), 1);
        assert_eq!(
            snapshot.from_addresses().first().map(String::as_str),
            Some("user@ex")
        );
        assert!(
            snapshot
                .from_addresses()
                .iter()
                .all(|address| address.len() <= limits.max_header_bytes)
        );
    }

    #[test]
    fn body_is_shortened_to_fit_the_state_limit() {
        let parts = || SnapshotParts {
            subject: Some("x".repeat(500)),
            body_text: Some("y".repeat(500)),
            ..SnapshotParts::default()
        };
        let snapshot = build(parts(), &Limits::default());
        let exact = snapshot.state_bytes().len();

        let exact_limits = Limits {
            max_state_bytes: exact,
            ..Limits::default()
        };
        assert!(MessageSnapshot::build(parts(), &exact_limits).is_ok());

        let tight_limits = Limits {
            max_state_bytes: exact.checked_sub(1).expect("non-empty state"),
            ..Limits::default()
        };
        let shortened = MessageSnapshot::build(parts(), &tight_limits)
            .expect("body is shortened to fit the state budget");
        assert!(shortened.state_bytes().len() < exact);
        assert!(shortened.body_text().is_some_and(|body| body.len() < 500));
    }

    #[test]
    fn metadata_alone_over_the_limit_is_rejected() {
        let parts = SnapshotParts {
            subject: Some("x".repeat(500)),
            ..SnapshotParts::default()
        };
        let base = build(parts.clone(), &Limits::default());
        let exact = base.state_bytes().len();
        let tight_limits = Limits {
            max_state_bytes: exact.checked_sub(1).expect("non-empty state"),
            ..Limits::default()
        };
        assert!(matches!(
            MessageSnapshot::build(parts, &tight_limits),
            Err(SnapshotError::TooLarge)
        ));
    }

    #[test]
    fn zero_limits_are_rejected() {
        let cases = [
            Limits {
                max_state_bytes: 0,
                ..Limits::default()
            },
            Limits {
                max_header_bytes: 0,
                ..Limits::default()
            },
            Limits {
                max_body_chars: 0,
                ..Limits::default()
            },
            Limits {
                max_urls: 0,
                ..Limits::default()
            },
            Limits {
                max_attachments: 0,
                ..Limits::default()
            },
            Limits {
                max_received: 0,
                ..Limits::default()
            },
            Limits {
                max_auth_results: 0,
                ..Limits::default()
            },
        ];
        for limits in cases {
            assert!(matches!(
                MessageSnapshot::build(SnapshotParts::default(), &limits),
                Err(SnapshotError::InvalidLimit)
            ));
        }
    }

    #[test]
    fn digest_is_deterministic_and_content_sensitive() {
        let parts = || SnapshotParts {
            subject: Some("hello".to_owned()),
            from: vec!["sender@example.test".to_owned()],
            ..SnapshotParts::default()
        };
        let first = build(parts(), &Limits::default());
        let second = build(parts(), &Limits::default());
        assert_eq!(first.digest(), second.digest());
        assert_eq!(first.state_bytes(), second.state_bytes());
        assert_eq!(first.state_json(), second.state_json());

        let mut hasher = Sha256::new();
        hasher.update(b"rmail-antispam-snapshot-v1\0");
        hasher.update(first.state_bytes());
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(first.digest(), expected);

        let changed = build(
            SnapshotParts {
                subject: Some("hello!".to_owned()),
                ..parts()
            },
            &Limits::default(),
        );
        assert_ne!(first.digest(), changed.digest());
    }

    #[test]
    fn canonical_state_has_stable_sorted_keys() {
        let parts = SnapshotParts {
            helo: Some("mx.example.test".to_owned()),
            peer_ip: Some("192.0.2.10".parse::<IpAddr>().expect("peer ip")),
            mail_from: Some("bounce@example.test".to_owned()),
            rcpt_count: 2,
            from: vec!["alice@example.test".to_owned()],
            return_path: Vec::new(),
            reply_to: Vec::new(),
            subject: Some("hi".to_owned()),
            message_id: Some("<id@example.test>".to_owned()),
            date: Some("today".to_owned()),
            received: Vec::new(),
            auth_results: Vec::new(),
            auth_results_trusted: false,
            body_text: Some("hello".to_owned()),
            urls: vec!["http://example.test/".to_owned()],
            attachments: vec![AttachmentDescriptor {
                name: "a.bin".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                size: 3,
                sha256: None,
            }],
            html_only: true,
        };
        let snapshot = build(parts, &Limits::default());
        let state = snapshot.state_json().as_object().expect("object");
        let keys: Vec<&str> = state.keys().map(String::as_str).collect();
        assert_eq!(
            keys.as_slice(),
            [
                "attachments",
                "auth_results",
                "auth_results_trusted",
                "body_text",
                "date",
                "from",
                "helo",
                "html_only",
                "mail_from",
                "message_id",
                "peer_ip",
                "rcpt_count",
                "received",
                "reply_to",
                "return_path",
                "subject",
                "urls",
            ]
            .as_slice()
        );
        assert_eq!(state.get("peer_ip"), Some(&Value::from("192.0.2.10")));
        assert_eq!(state.get("rcpt_count"), Some(&Value::from(2u64)));
        assert_eq!(state.get("html_only"), Some(&Value::Bool(true)));

        let attachments = state
            .get("attachments")
            .and_then(Value::as_array)
            .expect("attachment array");
        let attachment = attachments
            .first()
            .and_then(Value::as_object)
            .expect("attachment object");
        let nested: Vec<&str> = attachment.keys().map(String::as_str).collect();
        assert_eq!(
            nested.as_slice(),
            ["media_type", "name", "sha256", "size"].as_slice()
        );
        assert_eq!(attachment.get("sha256"), Some(&Value::Null));

        let serialized = std::str::from_utf8(snapshot.state_bytes()).expect("utf-8 json");
        let parsed: Value = serde_json::from_slice(snapshot.state_bytes()).expect("json");
        assert_eq!(&parsed, snapshot.state_json());
        let mut position = 0;
        for key in &keys {
            let needle = format!("\"{key}\":");
            let found = serialized[position..]
                .find(needle.as_str())
                .expect("key in canonical order");
            position += found + needle.len();
        }
    }

    #[test]
    fn unparsable_values_are_kept_as_bounded_text() {
        let parts = SnapshotParts {
            urls: vec!["not a URL \u{1f600}".to_owned()],
            attachments: vec![AttachmentDescriptor {
                name: "unknown".to_owned(),
                media_type: "???".to_owned(),
                size: 0,
                sha256: None,
            }],
            ..SnapshotParts::default()
        };
        let snapshot = build(parts, &Limits::default());
        assert_eq!(
            snapshot.urls().first().map(String::as_str),
            Some("not a URL \u{1f600}")
        );
        assert_eq!(
            snapshot
                .attachments()
                .first()
                .map(|item| item.media_type.as_str()),
            Some("???")
        );
    }

    #[test]
    fn debug_output_carries_no_message_content() {
        let parts = SnapshotParts {
            subject: Some("top-secret-subject".to_owned()),
            body_text: Some("hidden-body-text".to_owned()),
            ..SnapshotParts::default()
        };
        let snapshot = build(parts, &Limits::default());
        let rendered = format!("{snapshot:?}");
        assert!(rendered.contains("MessageSnapshot"));
        assert!(rendered.contains("digest"));
        assert!(!rendered.contains("top-secret-subject"));
        assert!(!rendered.contains("hidden-body-text"));
        assert!(!SnapshotError::TooLarge.to_string().contains("body"));
    }

    #[test]
    fn classifier_state_is_compact_text_with_trusted_auth_only() {
        let parts = SnapshotParts {
            subject: Some("Ihre Rechnung\nBitte prüfen".to_owned()),
            from: vec!["Billing <billing@example.de>".to_owned()],
            auth_results: vec!["mx; spf=pass; dkim=pass; dmarc=pass".to_owned()],
            body_text: Some("Sehr geehrte Frau Beispiel,\n\nanbei die Rechnung.".to_owned()),
            urls: vec!["http://192.0.2.1/login".to_owned()],
            attachments: vec![AttachmentDescriptor {
                name: "Rechnung.pdf".to_owned(),
                media_type: "application/pdf".to_owned(),
                size: 42,
                sha256: None,
            }],
            ..SnapshotParts::default()
        };
        let snapshot = build(parts.clone(), &Limits::default());
        let state = snapshot.classifier_state();
        assert!(state.starts_with("Subject: "));
        assert!(
            state
                .lines()
                .next()
                .is_some_and(|line| line.contains("Ihre Rechnung Bitte prüfen"))
        );
        assert!(state.contains("From: Billing <billing@example.de>"));
        assert!(!state.contains("Authentication-Results"));
        assert!(!state.contains("192.0.2.1"));
        assert!(!state.contains("Rechnung.pdf"));
        assert!(!state.contains('{'));
        assert!(state.len() <= CLASSIFIER_STATE_BYTES);

        let mut trusted = parts;
        trusted.auth_results_trusted = true;
        let snapshot = build(trusted, &Limits::default());
        assert!(
            snapshot
                .classifier_state()
                .contains("Authentication-Results:")
        );
        assert!(snapshot.classifier_state().len() <= CLASSIFIER_STATE_BYTES);
    }

    #[test]
    fn classifier_state_keeps_the_end_of_a_long_body() {
        for filler in ["harmless ", "\u{65e5}\u{672c}\u{8a9e} "] {
            let parts = SnapshotParts {
                body_text: Some(format!("START {}verify your account", filler.repeat(4_000))),
                ..SnapshotParts::default()
            };
            let snapshot = build(parts, &Limits::default());
            let state = snapshot.classifier_state();
            assert!(state.contains("\n\nSTART "), "{filler}");
            assert!(state.ends_with("verify your account"), "{filler}");
            assert!(state.len() <= CLASSIFIER_STATE_BYTES);
        }
    }
}
