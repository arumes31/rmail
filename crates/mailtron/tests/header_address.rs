//! Independent synthetic Node 24/@haraka/email-address 3.1.6 observations.
//! Group structure, UTF-16 text and source quirks are retained. This does not
//! assert effective live SMTP policy, sender authorization or unbounded work.
use mailtron::header_address::{
    HeaderErrorKind, HeaderField, HeaderItem, HeaderLimits, HeaderMailbox, HeaderOptions,
    HeaderStart, HeaderText, parse_header,
};
use serde_json::Value;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/haraka316-header.json"))
        .expect("synthetic compact copied-header oracle")
}

fn text_units(value: &Value) -> Vec<u16> {
    assert_eq!(value.as_object().expect("text descriptor").len(), 1);
    if let Some(text) = value.get("utf8") {
        text.as_str()
            .expect("well-formed text")
            .encode_utf16()
            .collect()
    } else {
        let units: Vec<u16> = value["utf16"]
            .as_array()
            .expect("ill-formed UTF-16 descriptor")
            .iter()
            .map(|unit| {
                u16::try_from(unit.as_u64().expect("unsigned code unit")).expect("u16 unit")
            })
            .collect();
        assert!(String::from_utf16(&units).is_err());
        units
    }
}

fn compare_text(actual: &HeaderText, expected: &Value, context: &str) {
    assert_eq!(
        actual.as_utf16(),
        text_units(expected).as_slice(),
        "{context}"
    );
    if let Some(text) = expected.get("utf8") {
        assert_eq!(
            actual.to_utf8().expect("observed well-formed UTF-16"),
            text.as_str().expect("well-formed descriptor"),
            "{context}"
        );
    } else {
        assert!(
            actual.to_utf8().is_err(),
            "{context}: expected isolated surrogate"
        );
    }
}

fn utf8_field<'a>(node: &'a Value, key: &str) -> &'a str {
    node[key]["utf8"]
        .as_str()
        .expect("source field is valid UTF-8")
}

fn captured_value<'a>(node: &'a Value, key: &str) -> &'a Value {
    assert_eq!(node[key]["ok"], true, "unexpected source {key} error");
    &node[key]["value"]
}

fn compare_mailbox(
    actual: &HeaderMailbox,
    expected: &Value,
    parent: Option<&Value>,
    context: &str,
) {
    assert_eq!(expected["type"], "Address", "{context}");
    assert_eq!(
        actual.original(),
        utf8_field(expected, "original"),
        "{context}"
    );
    assert_eq!(actual.user(), utf8_field(expected, "user"), "{context}");
    assert_eq!(actual.host(), utf8_field(expected, "host"), "{context}");
    assert_eq!(
        actual.original_host(),
        utf8_field(expected, "original_host"),
        "{context}"
    );
    assert_eq!(
        actual.comment(),
        utf8_field(expected, "comment"),
        "{context}"
    );
    assert_eq!(
        actual.is_utf8(),
        expected["is_utf8"].as_bool().unwrap_or(false),
        "{context}"
    );
    // _kind is a source serialization discriminator. The typed Mailbox variant
    // represents it without exposing a mutable arbitrary discriminator string.
    assert_eq!(utf8_field(expected, "_kind"), "header");
    compare_text(actual.phrase(), &expected["phrase"], context);
    compare_text(
        &actual.format(false),
        captured_value(expected, "format_original"),
        context,
    );
    compare_text(
        &actual.format(true),
        captured_value(expected, "format_ascii"),
        context,
    );
    assert_eq!(
        actual.address(),
        captured_value(expected, "address")["utf8"]
            .as_str()
            .expect("source addr-spec"),
        "{context}"
    );
    match parent {
        Some(group) => {
            assert_eq!(
                expected["group"]["reference"], group["location"],
                "{context}"
            );
            compare_text(
                actual
                    .group_phrase()
                    .expect("member's containing group phrase"),
                &group["phrase"],
                context,
            );
        }
        None => {
            assert!(expected["group"].is_null(), "{context}");
            assert!(actual.group_phrase().is_none(), "{context}");
        }
    }
}

fn compare_item(actual: &HeaderItem, expected: &Value, context: &str) {
    match actual {
        HeaderItem::Mailbox(mailbox) => compare_mailbox(mailbox, expected, None, context),
        HeaderItem::Group(group) => {
            assert_eq!(expected["type"], "Group", "{context}");
            compare_text(group.phrase(), &expected["phrase"], context);
            compare_text(
                &group.format(false),
                captured_value(expected, "format_original"),
                context,
            );
            compare_text(
                &group.format(true),
                captured_value(expected, "format_ascii"),
                context,
            );
            assert!(captured_value(expected, "address").is_null());
            let members = expected["addresses"]
                .as_array()
                .expect("ordered source group members");
            assert_eq!(group.members().len(), members.len(), "{context}");
            for (index, (actual, expected_member)) in
                group.members().iter().zip(members).enumerate()
            {
                compare_mailbox(
                    actual,
                    expected_member,
                    Some(expected),
                    &format!("{context} member {index}"),
                );
            }
        }
    }
}

fn options(source: &Value) -> HeaderOptions {
    let start_at = match source["startAt"].as_str().unwrap_or("address-list") {
        "address-list" => HeaderStart::AddressList,
        "address" => HeaderStart::Address,
        "mailbox" => HeaderStart::Mailbox,
        "sender" => HeaderStart::Sender,
        "mailbox-list" => HeaderStart::MailboxList,
        "from" => HeaderStart::From,
        "reply-to" => HeaderStart::ReplyTo,
        "group" => HeaderStart::Group,
        "angle-addr" => HeaderStart::AngleAddr,
        _ => panic!("unknown JavaScript startAt must be explicitly excluded"),
    };
    HeaderOptions {
        postel: source["postel"].as_bool().unwrap_or(false),
        allow_at_in_display_name: source["allowAtInDisplayName"].as_bool().unwrap_or(true),
        allow_comma_in_display_name: source["allowCommaInDisplayName"].as_bool().unwrap_or(false),
        start_at,
    }
}

fn error_contract(error: &Value) -> (HeaderErrorKind, Option<usize>, Option<HeaderField>) {
    assert_eq!(error["name"], "Error");
    let message = error["message"].as_str().expect("source error message");
    let position = error["position_utf16"]
        .as_u64()
        .map(|n| usize::try_from(n).expect("bounded offset"));
    let (kind, field) = if message == "Nothing to parse" {
        (HeaderErrorKind::EmptyInput, None)
    } else if message == "No results" {
        (HeaderErrorKind::NoResults, None)
    } else if message == "invalid IDN domain" {
        (HeaderErrorKind::InvalidIdn, None)
    } else if message.ends_with("sub-domain label exceeds 63 octets") {
        (HeaderErrorKind::LabelTooLong, None)
    } else if message.contains("address literal") {
        (HeaderErrorKind::InvalidLiteral, None)
    } else if message.ends_with("control character in comment") {
        (
            HeaderErrorKind::ControlCharacter,
            Some(HeaderField::Comment),
        )
    } else if let Some(field) = message
        .strip_prefix("Address field \"")
        .and_then(|s| s.strip_suffix("\" must not contain control characters"))
    {
        let field = match field {
            "user" => HeaderField::User,
            "host" => HeaderField::Host,
            "original_host" => HeaderField::OriginalHost,
            "phrase" => HeaderField::Phrase,
            "comment" => HeaderField::Comment,
            _ => panic!("unexpected source control field"),
        };
        (HeaderErrorKind::ControlCharacter, Some(field))
    } else if position.is_some() {
        (HeaderErrorKind::InvalidSyntax, None)
    } else {
        panic!("unclassified synthetic source error: {message}");
    };
    (kind, position, field)
}

#[test]
fn all_string_inputs_and_supported_profiles_match_the_copied_header_oracle() {
    let corpus = fixture();
    assert_eq!(corpus["protocol"], "haraka-header-reference-v2");
    assert_eq!(corpus["fixture_protocol"], "haraka-header-compact-v1");
    assert_eq!(corpus["runtime"]["node"], "v24.22.1");
    assert_eq!(corpus["runtime"]["unicode"], "17.0");
    assert_eq!(corpus["runtime"]["icu"], "78.3");
    assert_eq!(corpus["source"]["package"], "@haraka/email-address");
    assert_eq!(corpus["source"]["version"], "3.1.6");
    assert_eq!(corpus["source"]["parse_is_parse_header"], true);
    let cases = corpus["header"].as_array().expect("ordered source cases");
    let profiles = corpus["profiles"]
        .as_array()
        .expect("explicit source options");
    assert_eq!(profiles.len(), 13);
    let mut outcome_count = 0;
    let mut success_count = 0;
    for case in cases {
        assert_eq!(case["input_kind"], "string");
        let input = case["input"].as_str().expect("Rust-string source input");
        for (profile, observed) in case["observations"].as_object().expect("observations") {
            outcome_count += 1;
            let source = profiles
                .iter()
                .find(|p| p["name"].as_str() == Some(profile.as_str()))
                .expect("captured known profile");
            let context = format!("{} {profile}", case["name"].as_str().expect("case name"));
            let selected_options = if profile == "default" {
                HeaderOptions::default()
            } else {
                options(&source["options"])
            };
            let actual = parse_header(input, selected_options, HeaderLimits::default());
            if observed["ok"] == true {
                success_count += 1;
                let actual = actual.unwrap_or_else(|error| {
                    panic!(
                        "{context}: rejected with {:?} at {:?}",
                        error.kind(),
                        error.position()
                    )
                });
                let value = &observed["value"];
                let expected = value["parsed"].as_array().expect("ordered source nodes");
                assert_eq!(actual.len(), expected.len(), "{context}");
                assert_eq!(
                    value["element_count"].as_u64(),
                    Some(u64::try_from(actual.len()).expect("bounded count"))
                );
                let first_type = match actual.first().expect("nonempty successful source result") {
                    HeaderItem::Mailbox(_) => "Address",
                    HeaderItem::Group(_) => "Group",
                };
                assert_eq!(value["first_type"], first_type, "{context}");
                for (index, (actual, expected)) in actual.iter().zip(expected).enumerate() {
                    compare_item(actual, expected, &format!("{context} item {index}"));
                }
            } else {
                let expected = error_contract(&observed["error"]);
                let error = match actual {
                    Ok(_) => panic!("{context}: accepted source rejection"),
                    Err(error) => error,
                };
                assert_eq!(
                    (error.kind(), error.position(), error.field()),
                    expected,
                    "{context}"
                );
            }
        }
    }
    // Frozen copied-runtime coverage, including default-only large domains.
    assert_eq!(cases.len(), 2008);
    assert_eq!(outcome_count, 8143);
    assert_eq!(success_count, 5473);
    let provenance = &corpus["provenance"];
    let excluded_cases = provenance["excluded_non_string_cases"]
        .as_array()
        .expect("explicit coercion exclusions");
    assert_eq!(excluded_cases.len(), 5);
    assert!(
        excluded_cases
            .iter()
            .all(|case| case["input_kind"] != "string")
    );
    let excluded_coercions: u64 = excluded_cases
        .iter()
        .map(|case| {
            case["observations"]
                .as_u64()
                .expect("source coercion count")
        })
        .sum();
    let excluded_options = provenance["excluded_unknown_start_profile_cases"]
        .as_array()
        .expect("typed option exclusions")
        .len();
    assert_eq!(excluded_coercions, 30);
    assert_eq!(excluded_options, 14);
    assert_eq!(provenance["source_cases"], 2013);
    assert_eq!(provenance["source_observations"], 8187);
    assert_eq!(
        outcome_count
            + excluded_options
            + usize::try_from(excluded_coercions).expect("bounded coercion count"),
        8187
    );
}

fn assert_limit_rejection(input: &str, limits: HeaderLimits) {
    match parse_header(input, HeaderOptions::default(), limits) {
        Ok(_) => panic!("accepted an explicit header resource-limit violation"),
        Err(error) => assert_eq!(error.kind(), HeaderErrorKind::LimitExceeded),
    }
}

#[test]
fn resource_limits_reject_oversized_work_and_invalid_configuration() {
    let defaults = HeaderLimits::default();
    assert_eq!(defaults.max_input_bytes, 65_536);
    assert_eq!(defaults.max_items, 4096);
    assert_eq!(defaults.max_comment_depth, 1024);
    assert_eq!(defaults.max_work, 8_000_000);
    assert_limit_rejection(
        "u@example.invalid",
        HeaderLimits {
            max_input_bytes: 16,
            ..HeaderLimits::default()
        },
    );
    assert_limit_rejection(
        "é@example.invalid",
        HeaderLimits {
            max_input_bytes: 17,
            ..HeaderLimits::default()
        },
    );
    assert_limit_rejection(
        "u@example.invalid,v@example.invalid",
        HeaderLimits {
            max_items: 1,
            ..HeaderLimits::default()
        },
    );
    assert_limit_rejection(
        "u@example.invalid (outer(inner))",
        HeaderLimits {
            max_comment_depth: 1,
            ..HeaderLimits::default()
        },
    );
    assert_limit_rejection(
        "u@example.invalid",
        HeaderLimits {
            max_work: 1,
            ..HeaderLimits::default()
        },
    );
    for limits in [
        HeaderLimits {
            max_input_bytes: 0,
            ..HeaderLimits::default()
        },
        HeaderLimits {
            max_items: 0,
            ..HeaderLimits::default()
        },
        HeaderLimits {
            max_comment_depth: 0,
            ..HeaderLimits::default()
        },
        HeaderLimits {
            max_work: 0,
            ..HeaderLimits::default()
        },
        HeaderLimits {
            max_input_bytes: 1_048_577,
            ..HeaderLimits::default()
        },
        HeaderLimits {
            max_items: 65_537,
            ..HeaderLimits::default()
        },
        HeaderLimits {
            max_comment_depth: 65_537,
            ..HeaderLimits::default()
        },
        HeaderLimits {
            max_work: 64_000_001,
            ..HeaderLimits::default()
        },
    ] {
        assert_limit_rejection("u@example.invalid", limits);
    }
}

#[test]
fn exact_input_item_and_comment_limits_and_configured_ceilings_remain_usable() {
    let cases = [
        (
            "u@example.invalid",
            HeaderLimits {
                max_input_bytes: 17,
                ..HeaderLimits::default()
            },
        ),
        (
            "é@example.invalid",
            HeaderLimits {
                max_input_bytes: 18,
                ..HeaderLimits::default()
            },
        ),
        (
            "u@example.invalid,v@example.invalid",
            HeaderLimits {
                max_items: 2,
                ..HeaderLimits::default()
            },
        ),
        (
            "u@example.invalid (comment)",
            HeaderLimits {
                max_comment_depth: 1,
                ..HeaderLimits::default()
            },
        ),
        (
            "u@example.invalid",
            HeaderLimits {
                max_input_bytes: 1_048_576,
                max_items: 65_536,
                max_comment_depth: 65_536,
                max_work: 64_000_000,
            },
        ),
    ];
    for (input, limits) in cases {
        let actual =
            parse_header(input, HeaderOptions::default(), limits).unwrap_or_else(|error| {
                panic!("valid configured boundary rejected with {:?}", error.kind())
            });
        assert!(!actual.is_empty());
    }
}
