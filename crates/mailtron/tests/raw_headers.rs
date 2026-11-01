//! Raw states captured after every actual Header.parse call.
//! This does not certify eager decoder completion, DATA framing or authorization.
use mailtron::raw_headers::{RawField, RawHeaderError, RawHeaderLimits, RawHeaders};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt::Write;

fn reference() -> Value {
    serde_json::from_str(include_str!("fixtures/haraka144-raw-headers.json"))
        .expect("unchanged copied-module synthetic oracle")
}

fn raw_text(value: &Value) -> String {
    let text = value["utf8"]
        .as_str()
        .expect("observed raw value is well-formed UTF-16");
    let units: Vec<u16> = value["utf16"]
        .as_array()
        .expect("independent UTF-16 units")
        .iter()
        .map(|unit| u16::try_from(unit.as_u64().expect("unsigned unit")).expect("u16 unit"))
        .collect();
    assert_eq!(text.encode_utf16().collect::<Vec<_>>(), units);
    text.to_owned()
}

fn raw_texts(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("ordered raw strings")
        .iter()
        .map(raw_text)
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    header_list: Vec<String>,
    fields: Vec<(String, Vec<String>)>,
    invalid_headers: Option<Vec<String>>,
    orphan: Option<String>,
    from_values: Option<Vec<String>>,
    from_joined: String,
}

fn field_snapshot(field: &RawField) -> (String, Vec<String>) {
    (field.name().to_owned(), field.values().to_vec())
}

fn snapshot(headers: &RawHeaders) -> Snapshot {
    let fields = headers.fields();
    let field_count = fields.len();
    let fields: Vec<_> = fields.map(field_snapshot).collect();
    assert_eq!(field_count, fields.len());
    assert_eq!(
        fields
            .iter()
            .map(|(name, _)| name)
            .collect::<HashSet<_>>()
            .len(),
        field_count,
        "one field object per normalized name"
    );
    Snapshot {
        header_list: headers.header_list().to_vec(),
        fields,
        invalid_headers: headers.invalid_headers().map(|values| values.to_vec()),
        orphan: headers.orphan_continuation().map(str::to_owned),
        from_values: headers.from_values().map(|values| values.to_vec()),
        from_joined: headers.from_joined().to_owned(),
    }
}

fn expected_snapshot(observation: &Value) -> Snapshot {
    let fields: Vec<_> = observation["headers"]
        .as_array()
        .expect("Object.keys-ordered source fields")
        .iter()
        .map(|field| (raw_text(&field["key"]), raw_texts(&field["values"])))
        .collect();
    let from_values = fields
        .iter()
        .find(|(name, _)| name == "from")
        .map(|(_, values)| values.clone());
    assert_eq!(
        from_values.as_deref().unwrap_or_default(),
        raw_texts(&observation["from"]["get_all"])
    );
    assert_eq!(observation["from"]["get_all_frozen"], true);
    Snapshot {
        header_list: raw_texts(&observation["header_list"]),
        fields,
        invalid_headers: observation["invalid_headers"]["present"]
            .as_bool()
            .expect("own-property presence")
            .then(|| raw_texts(&observation["invalid_headers"]["values"])),
        orphan: observation["orphan"]["present"]
            .as_bool()
            .expect("own negative-index property presence")
            .then(|| raw_text(&observation["orphan"]["value"])),
        from_values,
        from_joined: raw_text(&observation["from"]["get"]),
    }
}

fn sha256(bytes: &[u8]) -> String {
    let mut rendered = String::new();
    for byte in Sha256::digest(bytes) {
        write!(&mut rendered, "{byte:02x}").expect("digest output");
    }
    rendered
}

#[test]
fn every_copied_module_call_matches_the_cumulative_raw_state() {
    let fixture = reference();
    assert_eq!(fixture["protocol"], "raw-header-reference-v1");
    assert_eq!(fixture["runtime"]["node"], "v24.22.1");
    assert_eq!(fixture["runtime"]["unicode"], "17.0");
    assert_eq!(fixture["runtime"]["icu"], "78.3");
    assert_eq!(fixture["runtime"]["modules"], "137");
    assert_eq!(fixture["runtime"]["napi"], "10");
    assert_eq!(
        fixture["runtime"]["node_sha256"],
        "e32e2d16081cf644f88392934288086e7662529d0d43277c34f7aad2207cfafb"
    );
    assert_eq!(fixture["source"]["native_profile"], "native-present");
    assert_eq!(fixture["source"]["native_iconv_loaded"], true);
    assert_eq!(
        fixture["source"]["selected_binding_sha256"],
        "3b3f7719e0544f85123b0864a48118e1a7434b285c525815ec034d45c0d46019"
    );
    assert_eq!(
        fixture["source"]["generator_sha256"],
        "3fac55cb4be4e3430e5e0bfd89e7e0d945d3b763fd09a4569a9b78f38e5ad98f"
    );
    let header_source = fixture["source"]["resolutions"]
        .as_array()
        .expect("source resolutions")
        .iter()
        .find(|entry| entry["name"] == "header")
        .expect("actual Header module");
    assert_eq!(
        header_source["sha256"],
        "982e04c4e67b8c0b9aeb34e2b704361cdd74c8cd85db6385baff8517f29e4479"
    );
    let package = fixture["source"]["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .find(|entry| entry["name"] == "haraka-email-message")
        .expect("Header package");
    assert_eq!(package["version"], "1.4.4");
    assert_eq!(fixture["native_witness"]["lite_supported"], false);
    assert_eq!(raw_text(&fixture["native_witness"]["native_output"]), "あ");
    assert_eq!(
        raw_text(&fixture["native_witness"]["source_try_convert"]),
        "あ"
    );
    assert_ne!(
        raw_text(&fixture["native_witness"]["utf8_fallback_projection"]),
        "あ"
    );
    let bytes = include_bytes!("fixtures/haraka144-raw-headers.json");
    assert_eq!(bytes.len(), 1_584_157);
    assert_eq!(
        sha256(bytes),
        "0c18db7ad12f4371fea3ca534f5e9aebd3cd03e22379cf8b71b769ca11c08f0e"
    );
    let cases = fixture["cases"]
        .as_array()
        .expect("complete call sequences");
    assert_eq!(cases.len(), 288);
    let mut names = HashSet::new();
    let mut calls_seen = 0usize;
    for case in cases {
        let name = case["name"].as_str().expect("synthetic case name");
        assert!(names.insert(name), "duplicate sequence name");
        let calls = case["calls"].as_array().expect("call sequence");
        let observations = case["observations"]
            .as_array()
            .expect("every call captured");
        assert_eq!(calls.len(), observations.len(), "{name}");
        let mut actual = RawHeaders::new();
        for (index, (call, observation)) in calls.iter().zip(observations).enumerate() {
            let lines: Vec<&str> = call
                .as_array()
                .expect("input lines")
                .iter()
                .map(|line| line.as_str().expect("explicit valid UTF-8 input"))
                .collect();
            // Source completion status is retained in the fixture, but is not
            // inferred from raw storage or converted into a successful decoder.
            assert_eq!(
                observation["ok"], true,
                "{name} {index}: frozen source completion"
            );
            assert!(observation["error"].is_null(), "{name} {index}");
            assert!(observation["headers_decoded"].is_array());
            actual
                .parse_raw(&lines, RawHeaderLimits::default())
                .unwrap_or_else(|error| {
                    panic!("{name} call {index}: raw parse rejected: {error:?}")
                });
            assert_eq!(
                snapshot(&actual),
                expected_snapshot(observation),
                "{name} call {index}"
            );
            calls_seen += 1;
        }
    }
    assert_eq!(calls_seen, 545);
}

fn parse(lines: &[&str], limits: RawHeaderLimits) -> RawHeaders {
    let mut headers = RawHeaders::new();
    headers
        .parse_raw(lines, limits)
        .expect("bounded synthetic raw parse");
    headers
}

fn rejected_unchanged(
    headers: &mut RawHeaders,
    lines: &[&str],
    limits: RawHeaderLimits,
    expected: RawHeaderError,
) {
    let before = snapshot(headers);
    assert_eq!(headers.parse_raw(lines, limits), Err(expected));
    assert_eq!(snapshot(headers), before, "resource failure is atomic");
}

#[test]
fn defaults_hard_ceilings_and_invalid_settings_are_explicit_and_atomic() {
    let defaults = RawHeaderLimits::default();
    assert_eq!(defaults.max_input_bytes, 65_536);
    assert_eq!(defaults.max_input_lines, 4_096);
    assert_eq!(defaults.max_entries, 4_096);
    assert_eq!(defaults.max_values, 8_192);
    assert_eq!(defaults.max_output_bytes, 262_144);
    assert_eq!(defaults.work_units, 8_000_000);
    let mut headers = parse(&["From:a\n", "constructor:x\n"], defaults);
    for limits in [
        RawHeaderLimits {
            max_input_bytes: 0,
            ..defaults
        },
        RawHeaderLimits {
            max_input_lines: 0,
            ..defaults
        },
        RawHeaderLimits {
            max_entries: 0,
            ..defaults
        },
        RawHeaderLimits {
            max_values: 0,
            ..defaults
        },
        RawHeaderLimits {
            max_output_bytes: 0,
            ..defaults
        },
        RawHeaderLimits {
            work_units: 0,
            ..defaults
        },
        RawHeaderLimits {
            max_input_bytes: 1_048_577,
            ..defaults
        },
        RawHeaderLimits {
            max_input_lines: 65_537,
            ..defaults
        },
        RawHeaderLimits {
            max_entries: 65_537,
            ..defaults
        },
        RawHeaderLimits {
            max_values: 131_073,
            ..defaults
        },
        RawHeaderLimits {
            max_output_bytes: 8_388_609,
            ..defaults
        },
        RawHeaderLimits {
            work_units: 64_000_001,
            ..defaults
        },
    ] {
        rejected_unchanged(
            &mut headers,
            &["From:new\n"],
            limits,
            RawHeaderError::InvalidLimits,
        );
    }
    let ceilings = RawHeaderLimits {
        max_input_bytes: 1_048_576,
        max_input_lines: 65_536,
        max_entries: 65_536,
        max_values: 131_072,
        max_output_bytes: 8_388_608,
        work_units: 64_000_000,
    };
    assert!(RawHeaders::new().parse_raw(&[], ceilings).is_ok());
    let empty = snapshot(&RawHeaders::new());
    assert_eq!(empty.header_list, Vec::<String>::new());
    assert!(empty.fields.is_empty());
    assert_eq!(empty.invalid_headers, None);
    assert_eq!(empty.orphan, None);
    assert_eq!(empty.from_values, None);
    assert_eq!(empty.from_joined, "");
}

#[test]
fn input_budget_counts_new_utf8_bytes_and_supplied_lines_before_expansion() {
    let defaults = RawHeaderLimits::default();
    let exact = RawHeaderLimits {
        max_input_bytes: 4,
        ..defaults
    };
    assert_eq!(
        parse(&["X:é"], exact).fields().next().unwrap().values(),
        &["é"]
    );
    let mut empty = RawHeaders::new();
    rejected_unchanged(
        &mut empty,
        &["X:é"],
        RawHeaderLimits {
            max_input_bytes: 3,
            ..defaults
        },
        RawHeaderError::LimitExceeded,
    );
    let one_line = RawHeaderLimits {
        max_input_lines: 1,
        ..defaults
    };
    assert_eq!(parse(&["X:a\nY:b\n"], one_line).header_list().len(), 2);
    rejected_unchanged(
        &mut empty,
        &["X:a", "Y:b"],
        one_line,
        RawHeaderError::LimitExceeded,
    );
    rejected_unchanged(
        &mut empty,
        &["", ""],
        one_line,
        RawHeaderError::LimitExceeded,
    );
    let expanded = parse(
        &["\r"],
        RawHeaderLimits {
            max_input_bytes: 1,
            max_output_bytes: 3,
            ..defaults
        },
    );
    assert_eq!(expanded.header_list(), &["\r\n "]);
    rejected_unchanged(
        &mut empty,
        &["\r"],
        RawHeaderLimits {
            max_input_bytes: 1,
            max_output_bytes: 2,
            ..defaults
        },
        RawHeaderError::LimitExceeded,
    );
}

#[test]
fn entry_budget_includes_retained_unsafe_and_negative_index_states() {
    let defaults = RawHeaderLimits::default();
    let input = [" orphan\n", "X:a\n", "constructor:b\n"];
    let headers = parse(
        &input,
        RawHeaderLimits {
            max_entries: 3,
            ..defaults
        },
    );
    assert_eq!(headers.header_list(), &["X:a\n"]);
    assert_eq!(headers.invalid_headers().unwrap(), &["constructor:b\n"]);
    assert_eq!(headers.orphan_continuation(), Some("undefined orphan\n"));
    rejected_unchanged(
        &mut RawHeaders::new(),
        &input,
        RawHeaderLimits {
            max_entries: 2,
            ..defaults
        },
        RawHeaderError::LimitExceeded,
    );
    let folded = parse(
        &["X:a", " continuation"],
        RawHeaderLimits {
            max_entries: 1,
            ..defaults
        },
    );
    assert_eq!(folded.header_list(), &["X:a continuation"]);
}

#[test]
fn values_budget_is_cumulative_and_empty_reparse_can_fail_atomically() {
    let defaults = RawHeaderLimits::default();
    let mut headers = parse(&["X:a\n"], defaults);
    let two = RawHeaderLimits {
        max_values: 2,
        ..defaults
    };
    headers
        .parse_raw(&[], two)
        .expect("second copy reaches exact value limit");
    assert_eq!(headers.fields().next().unwrap().values(), &["a\n", "a\n"]);
    rejected_unchanged(&mut headers, &[], two, RawHeaderError::LimitExceeded);
    rejected_unchanged(&mut headers, &["Y:b\n"], two, RawHeaderError::LimitExceeded);
}

#[test]
fn stored_text_budget_includes_field_names_raw_values_and_cached_from_join() {
    let defaults = RawHeaderLimits::default();
    // Header list 8 + key 4 + raw value 2 + cached join 2 = 16 bytes.
    let mut headers = parse(
        &["From: a\n"],
        RawHeaderLimits {
            max_output_bytes: 16,
            ..defaults
        },
    );
    assert_eq!(headers.from_values().unwrap(), &["a\n"]);
    assert_eq!(headers.from_joined(), "a\n");
    rejected_unchanged(
        &mut RawHeaders::new(),
        &["From: a\n"],
        RawHeaderLimits {
            max_output_bytes: 15,
            ..defaults
        },
        RawHeaderError::LimitExceeded,
    );
    // Replay retains the 8-byte list, key 4, two 2-byte values and a 5-byte join.
    rejected_unchanged(
        &mut headers,
        &[],
        RawHeaderLimits {
            max_output_bytes: 20,
            ..defaults
        },
        RawHeaderError::LimitExceeded,
    );
    headers
        .parse_raw(
            &[],
            RawHeaderLimits {
                max_output_bytes: 21,
                ..defaults
            },
        )
        .expect("exact cumulative stored-text boundary");
    assert_eq!(headers.from_joined(), "a\n\na\n");
}

#[test]
fn work_preflight_and_unique_key_sort_charge_have_exact_atomic_boundaries() {
    let defaults = RawHeaderLimits::default();
    let mut empty = RawHeaders::new();
    rejected_unchanged(
        &mut empty,
        &[],
        RawHeaderLimits {
            work_units: 63,
            ..defaults
        },
        RawHeaderError::LimitExceeded,
    );
    empty
        .parse_raw(
            &[],
            RawHeaderLimits {
                work_units: 64,
                ..defaults
            },
        )
        .expect("empty parse preflight costs exactly 64");

    // Fresh 8-byte input and one supplied line: 32*8 + 64*(1+1) = 384.
    // One unique field adds 16*1*bit_length(1) = 16 before sorting.
    rejected_unchanged(
        &mut empty,
        &["From: a\n"],
        RawHeaderLimits {
            work_units: 399,
            ..defaults
        },
        RawHeaderError::LimitExceeded,
    );
    empty
        .parse_raw(
            &["From: a\n"],
            RawHeaderLimits {
                work_units: 400,
                ..defaults
            },
        )
        .expect("exact preflight plus sorting allowance");

    // Existing stored bytes16, entries1, values1, fields1, no new input:
    // 32*16 + 64*(1+1+1+1) + 16*1*1 = 784.
    rejected_unchanged(
        &mut empty,
        &[],
        RawHeaderLimits {
            work_units: 783,
            ..defaults
        },
        RawHeaderError::LimitExceeded,
    );
    empty
        .parse_raw(
            &[],
            RawHeaderLimits {
                work_units: 784,
                ..defaults
            },
        )
        .expect("exact reparse work including old stored state");
    assert_eq!(empty.from_values().unwrap(), &["a\n", "a\n"]);
}

#[test]
fn resource_errors_format_metadata_only() {
    let defaults = RawHeaderLimits::default();
    let secret = "From: synthetic-private-marker@example.invalid\n";
    let mut headers = RawHeaders::new();
    let error = headers
        .parse_raw(
            &[secret],
            RawHeaderLimits {
                max_input_bytes: 1,
                ..defaults
            },
        )
        .expect_err("input byte bound");
    assert_eq!(error, RawHeaderError::LimitExceeded);
    let rendered = format!("{error:?} {error}");
    assert!(rendered.len() < 128);
    assert!(!rendered.contains(secret));
    assert!(!rendered.contains("synthetic-private-marker"));
    assert!(snapshot(&headers).fields.is_empty());
}
