//! Integration test target for the bounded snapshot and tier-0 heuristic
//! evidence.
//!
//! Exercises the public `rmail::antispam` API only: the canonical JSON
//! state, byte and count budgets, UTF-8-boundary truncation, digest behavior,
//! content-free `Debug` output, and the deterministic heuristic score. Every
//! message fixture is synthetic; no network, filesystem, or clock access is
//! involved.

use rmail::antispam::Limits;
use rmail::antispam::heuristics::{AuthResult, analyze};
use rmail::antispam::snapshot::{
    AttachmentDescriptor, MessageSnapshot, SnapshotError, SnapshotParts,
};
use serde_json::Value;

/// Canonical top-level state keys, in sorted order.
const STATE_KEYS: [&str; 17] = [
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
];

/// Sorted keys of one canonical attachment object.
const ATTACHMENT_KEYS: [&str; 4] = ["media_type", "name", "sha256", "size"];

/// One plausible PDF attachment descriptor.
fn attachment(name: &str) -> AttachmentDescriptor {
    AttachmentDescriptor {
        name: name.to_owned(),
        media_type: "application/pdf".to_owned(),
        size: 48_211,
        sha256: Some("9f".repeat(32)),
    }
}

/// A realistic German business mail: two From addresses, a Return-Path and a
/// Reply-To, a Received chain, Authentication-Results, URLs, and attachments.
fn german_mail() -> SnapshotParts {
    SnapshotParts {
        helo: Some("mx.beispiel.de".to_owned()),
        peer_ip: Some("192.0.2.44".parse().expect("peer ip")),
        mail_from: Some("anna.mueller@beispiel.de".to_owned()),
        rcpt_count: 2,
        from: vec![
            "Anna Müller <anna.mueller@beispiel.de>".to_owned(),
            "team@beispiel.de".to_owned(),
        ],
        return_path: vec!["bounce@beispiel.de".to_owned()],
        reply_to: vec!["antwort@beispiel.de".to_owned()],
        subject: Some("Ihre Rechnung für Mai – Grüße aus München".to_owned()),
        message_id: Some("<20261108.1@beispiel.de>".to_owned()),
        date: Some("Sun, 08 Nov 2026 10:00:00 +0100".to_owned()),
        received: vec![
            "from mx.beispiel.de (mx.beispiel.de [192.0.2.44]) by inbox.beispiel.de with ESMTPS id 4f2a"
                .to_owned(),
            "from cms.beispiel.de by mx.beispiel.de with ESMTP id 91bd".to_owned(),
        ],
        auth_results: vec![
            "mx.beispiel.de; spf=pass smtp.mailfrom=beispiel.de; dkim=pass header.d=beispiel.de; dmarc=pass header.from=beispiel.de"
                .to_owned(),
            "inbox.beispiel.de; spf=pass; dkim=pass".to_owned(),
        ],
        auth_results_trusted: true,
        body_text: Some(
            "Sehr geehrte Frau Müller,\n\nanbei erhalten Sie die Rechnung für Mai. Der Betrag von 149,00 € wird zum 15. November fällig. Bei Fragen antworten Sie einfach auf diese E-Mail.\n\nMit freundlichen Grüßen\nIhr Beispiel-Team"
                .to_owned(),
        ),
        urls: vec![
            "https://beispiel.de/konto/rechnung/2026-05".to_owned(),
            "https://beispiel.de/hilfe/zahlung".to_owned(),
        ],
        attachments: vec![
            attachment("Rechnung_Mai_2026.pdf"),
            attachment("Leistungsuebersicht.pdf"),
        ],
        html_only: false,
    }
}

/// A phishing-shaped mail: failed DMARC, a From/Return-Path domain mismatch, a
/// punycode sender domain, an IP-literal link, and an executable attachment.
fn phishing_mail() -> SnapshotParts {
    SnapshotParts {
        helo: Some("mx.billig.example".to_owned()),
        peer_ip: Some("198.51.100.7".parse().expect("peer ip")),
        mail_from: Some("bounce@billig.example".to_owned()),
        rcpt_count: 1,
        from: vec!["Sicherheitsabteilung <konto@xn--bcher-kva.example>".to_owned()],
        return_path: vec!["bounce@wegwerf.example".to_owned()],
        reply_to: Vec::new(),
        subject: Some("Ihr Konto wurde gesperrt".to_owned()),
        message_id: None,
        date: None,
        received: Vec::new(),
        auth_results: vec![
            "mx.wegwerf.example; spf=fail smtp.mailfrom=wegwerf.example; dkim=fail header.d=wegwerf.example; dmarc=fail header.from=xn--bcher-kva.example"
                .to_owned(),
        ],
        auth_results_trusted: true,
        body_text: Some("Bitte bestätigen Sie Ihre Daten innerhalb von 24 Stunden.".to_owned()),
        urls: vec![
            "http://192.0.2.10/anmeldung".to_owned(),
            "https://bit.ly/3xyz".to_owned(),
        ],
        attachments: vec![AttachmentDescriptor {
            name: "Kontoauszug.pdf.exe".to_owned(),
            media_type: "application/x-msdownload".to_owned(),
            size: 1_048_576,
            sha256: Some("ab".repeat(32)),
        }],
        html_only: true,
    }
}

fn build(parts: SnapshotParts) -> MessageSnapshot {
    build_with(parts, &Limits::default())
}

fn build_with(parts: SnapshotParts, limits: &Limits) -> MessageSnapshot {
    MessageSnapshot::build(parts, limits).expect("bounded snapshot should build")
}

/// Assert that `kept` is a prefix of `original` that stops on a UTF-8
/// character boundary, so the trailing code point is complete.
fn assert_utf8_prefix(original: &str, kept: &str) {
    assert!(
        original.starts_with(kept),
        "kept text must be a prefix of the original"
    );
    assert!(
        original.is_char_boundary(kept.len()),
        "cut point must be a character boundary in the original"
    );
    assert!(
        kept.is_char_boundary(kept.len()),
        "kept text must end on a character boundary"
    );
    let decoded = std::str::from_utf8(kept.as_bytes()).expect("kept text must be valid UTF-8");
    assert_eq!(decoded, kept);
    let encoded: usize = kept.chars().map(char::len_utf8).sum();
    assert_eq!(
        encoded,
        kept.len(),
        "every code point must be complete, none cut mid-sequence"
    );
}

#[test]
fn canonical_state_is_sorted_stable_and_bounded() {
    let limits = Limits::default();
    let first = build_with(german_mail(), &limits);
    let second = build_with(german_mail(), &limits);

    // Identical input yields byte-identical canonical state.
    assert_eq!(first.state_bytes(), second.state_bytes());
    assert_eq!(first.state_json(), second.state_json());
    assert!(first.state_bytes().len() <= limits.max_state_bytes);

    // The bytes are exactly the canonical serialization of `state_json`.
    let serialized = serde_json::to_vec(first.state_json()).expect("canonical state serializes");
    assert_eq!(serialized, first.state_bytes());
    let parsed: Value = serde_json::from_slice(first.state_bytes()).expect("state bytes are JSON");
    assert_eq!(&parsed, first.state_json());

    // Top-level keys are the fixed, sorted set.
    let state = first.state_json().as_object().expect("state object");
    let keys: Vec<&str> = state.keys().map(String::as_str).collect();
    assert_eq!(keys.as_slice(), STATE_KEYS.as_slice());
    assert!(
        keys.windows(2).all(|pair| pair[0] < pair[1]),
        "top-level keys must be sorted"
    );

    // Nested attachment keys are sorted too.
    let attachments = state
        .get("attachments")
        .and_then(Value::as_array)
        .expect("attachment array");
    for attachment in attachments {
        let object = attachment.as_object().expect("attachment object");
        let nested: Vec<&str> = object.keys().map(String::as_str).collect();
        assert_eq!(nested.as_slice(), ATTACHMENT_KEYS.as_slice());
    }

    // The serialized order matches the sorted key order.
    let text = std::str::from_utf8(first.state_bytes()).expect("canonical state is UTF-8");
    let mut cursor = 0_usize;
    for key in &keys {
        let needle = format!("\"{key}\":");
        let found = text[cursor..]
            .find(needle.as_str())
            .unwrap_or_else(|| panic!("key {key} must serialize in canonical order"));
        cursor += found + needle.len();
    }

    // Content round-trips through the canonical state.
    assert_eq!(
        state.get("subject"),
        Some(&Value::from("Ihre Rechnung für Mai – Grüße aus München"))
    );
    assert_eq!(
        state
            .get("from")
            .and_then(Value::as_array)
            .map(|items| items.len()),
        Some(2)
    );
    assert_eq!(
        state.get("helo").and_then(Value::as_str),
        Some("mx.beispiel.de")
    );
    assert_eq!(state.get("html_only"), Some(&Value::Bool(false)));
}

#[test]
fn digest_is_deterministic_and_content_sensitive() {
    let first = build(german_mail());
    let second = build(german_mail());

    // Deterministic for equal input, and a fixed 32-byte SHA-256 width.
    assert_eq!(first.digest(), second.digest());
    assert_eq!(first.state_bytes(), second.state_bytes());
    assert_eq!(first.digest().len(), 32);

    // The body is part of the digested state.
    let mut body_changed_parts = german_mail();
    body_changed_parts.body_text = Some("Ein anderer Text mit Grüßen aus Hamburg.".to_owned());
    let body_changed = build(body_changed_parts.clone());
    assert_ne!(first.digest(), body_changed.digest());

    // A subject-only change is visible as well.
    let mut subject_changed_parts = german_mail();
    subject_changed_parts.subject = Some("Ihre Rechnung für Juni – Grüße aus München".to_owned());
    let subject_changed = build(subject_changed_parts);
    assert_ne!(first.digest(), subject_changed.digest());

    // Rebuilding the same changed body stays deterministic.
    assert_eq!(build(body_changed_parts).digest(), body_changed.digest());
}

#[test]
fn debug_output_carries_no_message_content() {
    let mut parts = german_mail();
    parts.subject = Some("GEHEIMES-BETREFF-MUSTER".to_owned());
    parts.body_text = Some("VERTRAULICHER-TEXTKOERPER-MUSTER".to_owned());
    parts.from = vec!["Absenderin Muster <diskret@geheim-beispiel.test>".to_owned()];
    let snapshot = build(parts);

    let rendered = format!("{snapshot:?}");
    assert!(rendered.contains("MessageSnapshot"));
    assert!(rendered.contains("digest"));
    assert!(rendered.contains("state_bytes"));
    for secret in [
        "GEHEIMES-BETREFF-MUSTER",
        "VERTRAULICHER-TEXTKOERPER-MUSTER",
        "diskret@geheim-beispiel.test",
        "geheim-beispiel.test",
        "Absenderin Muster",
        "anna.mueller@beispiel.de",
        "bounce@beispiel.de",
        "antwort@beispiel.de",
    ] {
        assert!(
            !rendered.contains(secret),
            "Debug output leaked {secret}: {rendered}"
        );
    }
}

#[test]
fn utf8_truncation_stops_on_character_boundaries() {
    // Seven bytes would split the two-byte `ß` at byte offset six.
    let header_limits = Limits {
        max_header_bytes: 7,
        ..Limits::default()
    };
    let subject = "äöüßÄÖÜ€😀grüße aus München";
    let snapshot = build_with(
        SnapshotParts {
            subject: Some(subject.to_owned()),
            ..SnapshotParts::default()
        },
        &header_limits,
    );
    let kept = snapshot.subject().expect("subject retained");
    assert_eq!(kept, "äöü");
    assert!(kept.len() <= header_limits.max_header_bytes);
    assert_utf8_prefix(subject, kept);

    // Four bytes fall inside the four-byte emoji, so only the leading ASCII
    // character survives.
    let emoji_limits = Limits {
        max_header_bytes: 4,
        ..Limits::default()
    };
    let emoji_subject = "a😀b";
    let snapshot = build_with(
        SnapshotParts {
            subject: Some(emoji_subject.to_owned()),
            ..SnapshotParts::default()
        },
        &emoji_limits,
    );
    let kept = snapshot.subject().expect("subject retained");
    assert_eq!(kept, "a");
    assert!(kept.len() <= emoji_limits.max_header_bytes);
    assert_utf8_prefix(emoji_subject, kept);

    // A one-byte budget cannot hold a four-byte code point: the result is the
    // empty string, still valid UTF-8.
    let tiny_limits = Limits {
        max_header_bytes: 1,
        ..Limits::default()
    };
    let snapshot = build_with(
        SnapshotParts {
            subject: Some("😀".to_owned()),
            ..SnapshotParts::default()
        },
        &tiny_limits,
    );
    let kept = snapshot.subject().expect("subject retained");
    assert_eq!(kept, "");
    assert_utf8_prefix("😀", kept);

    // Body truncation counts characters, never bytes.
    let body_limits = Limits {
        max_body_chars: 3,
        ..Limits::default()
    };
    let body = "日本語テキスト😀";
    let snapshot = build_with(
        SnapshotParts {
            body_text: Some(body.to_owned()),
            ..SnapshotParts::default()
        },
        &body_limits,
    );
    let kept = snapshot.body_text().expect("body retained");
    assert_eq!(kept, "日本語");
    assert_eq!(kept.chars().count(), 3);
    assert_utf8_prefix(body, kept);
}

#[test]
fn count_caps_bound_urls_attachments_received_and_auth_results() {
    let parts = || SnapshotParts {
        received: (0..40)
            .map(|index| format!("from mx{index}.beispiel.de by inbox.beispiel.de"))
            .collect(),
        auth_results: (0..40)
            .map(|index| format!("mx{index}.beispiel.de; spf=pass; dkim=pass"))
            .collect(),
        urls: (0..40)
            .map(|index| format!("https://beispiel.de/seite/{index}"))
            .collect(),
        attachments: (0..40)
            .map(|index| attachment(&format!("anhang-{index}.pdf")))
            .collect(),
        ..SnapshotParts::default()
    };

    let limits = Limits {
        max_urls: 3,
        max_attachments: 2,
        max_received: 4,
        max_auth_results: 5,
        ..Limits::default()
    };
    let snapshot = build_with(parts(), &limits);
    assert_eq!(snapshot.urls().len(), limits.max_urls);
    assert_eq!(snapshot.attachments().len(), limits.max_attachments);
    assert_eq!(snapshot.received().len(), limits.max_received);
    assert_eq!(snapshot.auth_results().len(), limits.max_auth_results);

    // Truncation keeps the leading entries.
    assert_eq!(
        snapshot.urls().first().map(String::as_str),
        Some("https://beispiel.de/seite/0")
    );
    assert_eq!(
        snapshot.urls().last().map(String::as_str),
        Some("https://beispiel.de/seite/2")
    );
    assert_eq!(
        snapshot.attachments().last().map(|item| item.name.as_str()),
        Some("anhang-1.pdf")
    );
    assert_eq!(
        snapshot.received().first().map(String::as_str),
        Some("from mx0.beispiel.de by inbox.beispiel.de")
    );

    // The canonical state carries the same caps.
    let state = snapshot.state_json();
    assert_eq!(
        state
            .get("urls")
            .and_then(Value::as_array)
            .map(|items| items.len()),
        Some(limits.max_urls)
    );
    assert_eq!(
        state
            .get("attachments")
            .and_then(Value::as_array)
            .map(|items| items.len()),
        Some(limits.max_attachments)
    );
    assert_eq!(
        state
            .get("received")
            .and_then(Value::as_array)
            .map(|items| items.len()),
        Some(limits.max_received)
    );
    assert_eq!(
        state
            .get("auth_results")
            .and_then(Value::as_array)
            .map(|items| items.len()),
        Some(limits.max_auth_results)
    );

    // The defaults are the documented 32 URLs and 16 attachments/headers.
    let snapshot = build_with(parts(), &Limits::default());
    assert_eq!(snapshot.urls().len(), 32);
    assert_eq!(snapshot.attachments().len(), 16);
    assert_eq!(snapshot.received().len(), 16);
    assert_eq!(snapshot.auth_results().len(), 16);
}

#[test]
fn oversized_body_is_shortened_not_rejected() {
    let limits = Limits {
        max_state_bytes: 4 * 1024,
        ..Limits::default()
    };
    let body = "Grüße aus München! Die Rechnung liegt bei. ".repeat(1_000);
    let snapshot = build_with(
        SnapshotParts {
            subject: Some("Ihre Rechnung für Mai".to_owned()),
            from: vec!["Anna Müller <anna.mueller@beispiel.de>".to_owned()],
            body_text: Some(body.clone()),
            ..SnapshotParts::default()
        },
        &limits,
    );

    assert!(snapshot.state_bytes().len() <= limits.max_state_bytes);
    let kept = snapshot.body_text().expect("body is retained");
    assert!(
        !kept.is_empty(),
        "a body under a fitting metadata budget is shortened, not dropped"
    );
    assert!(kept.len() < body.len());
    assert_utf8_prefix(&body, kept);
    assert_eq!(
        snapshot
            .state_json()
            .get("body_text")
            .and_then(Value::as_str),
        Some(kept)
    );
}

#[test]
fn metadata_over_the_state_budget_is_rejected_as_too_large() {
    let parts = SnapshotParts {
        subject: Some("x".repeat(600)),
        ..SnapshotParts::default()
    };
    let base = build(parts.clone());
    let exact = base.state_bytes().len();
    assert!(exact > 1);

    // Exactly at the budget the metadata-only state still builds.
    let fits = Limits {
        max_state_bytes: exact,
        ..Limits::default()
    };
    let snapshot = build_with(parts.clone(), &fits);
    assert_eq!(snapshot.state_bytes().len(), exact);

    // One byte less cannot be recovered from metadata without a body to drop.
    let too_small = Limits {
        max_state_bytes: exact.checked_sub(1).expect("non-empty metadata state"),
        ..Limits::default()
    };
    let error =
        MessageSnapshot::build(parts, &too_small).expect_err("metadata alone cannot be shortened");
    assert_eq!(error, SnapshotError::TooLarge);
}

#[test]
fn aligned_authenticated_mail_scores_negative() {
    let snapshot = build(german_mail());
    let report = analyze(&snapshot);
    let signals = &report.signals;

    assert_eq!(signals.spf, AuthResult::Pass);
    assert_eq!(signals.dkim, AuthResult::Pass);
    assert_eq!(signals.dmarc, AuthResult::Pass);
    assert_eq!(signals.auth_failure_count, 0);
    assert!(!signals.from_return_path_mismatch);
    assert!(!signals.from_reply_to_mismatch);
    assert!(!signals.display_name_address_mismatch);
    assert!(!signals.punycode_domain);
    assert!(!signals.ip_literal_url);
    assert!(!signals.executable_attachment);

    assert!(report.delta < 0.0, "aligned mail must score below zero");
    assert!(
        (report.delta + 0.30).abs() < 1e-6,
        "the aligned bonus is -0.30, got {}",
        report.delta
    );
    assert!(report.reasons.contains(&"auth_aligned"));
    assert_eq!(report.reasons, vec!["auth_aligned"]);
}

#[test]
fn phishing_mail_sets_every_high_risk_signal() {
    let snapshot = build(phishing_mail());
    let report = analyze(&snapshot);
    let signals = &report.signals;

    assert_eq!(signals.dmarc, AuthResult::Fail);
    assert_eq!(signals.spf, AuthResult::Fail);
    assert_eq!(signals.dkim, AuthResult::Fail);
    assert_eq!(signals.auth_failure_count, 3);
    assert!(signals.from_return_path_mismatch);
    assert!(signals.punycode_domain);
    assert!(signals.ip_literal_url);
    assert!(signals.shortener_url);
    assert!(signals.executable_attachment);
    assert!(signals.double_extension_attachment);
    assert!(signals.html_only);
    assert!(signals.missing_message_id);
    assert!(signals.missing_date);
    assert!(signals.received_empty);

    assert!(report.delta > 0.5, "phishing mail must score above 0.5");
    assert_eq!(report.delta, 1.0);

    for reason in [
        "dmarc_fail",
        "spf_fail",
        "dkim_fail",
        "from_return_path_mismatch",
        "punycode_domain",
        "ip_literal_url",
        "shortener_url",
        "executable_attachment",
        "double_extension_attachment",
        "multiple_auth_failures",
    ] {
        assert!(
            report.reasons.contains(&reason),
            "missing reason code {reason}"
        );
    }
    assert!(!report.reasons.contains(&"auth_aligned"));
}

#[test]
fn delta_is_finite_and_within_bounds() {
    let cases: [(&str, MessageSnapshot); 6] = [
        ("empty", build(SnapshotParts::default())),
        ("aligned german mail", build(german_mail())),
        ("phishing shaped mail", build(phishing_mail())),
        (
            "unknown auth tokens",
            build(SnapshotParts {
                auth_results: vec![
                    "mx.beispiel.de; spf=temperror; dkim=neutral; dmarc=missing".to_owned(),
                ],
                ..SnapshotParts::default()
            }),
        ),
        (
            "many urls",
            build(SnapshotParts {
                urls: (0..40)
                    .map(|index| format!("https://beispiel.de/seite/{index}"))
                    .collect(),
                ..SnapshotParts::default()
            }),
        ),
        (
            "shortened body",
            build_with(
                SnapshotParts {
                    body_text: Some("Grüße aus München. ".repeat(20_000)),
                    ..SnapshotParts::default()
                },
                &Limits {
                    max_state_bytes: 2048,
                    ..Limits::default()
                },
            ),
        ),
    ];

    for (label, snapshot) in cases {
        let report = analyze(&snapshot);
        assert!(report.delta.is_finite(), "{label}: delta is not finite");
        assert!(
            (-1.0..=1.0).contains(&report.delta),
            "{label}: delta {} is outside [-1.0, 1.0]",
            report.delta
        );
        for reason in &report.reasons {
            assert!(
                reason
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
                "{label}: unexpected reason code {reason}"
            );
        }
    }
}
