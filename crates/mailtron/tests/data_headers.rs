//! Actual copied source-method/native-Header observations, not whole SMTP.
//! Recording sinks and explicit finish assumptions do not certify Rust decoder,
//! MIME, stream durability, caller gates, authorization or message acceptance.
use mailtron::data_headers::{
    DataCollectionProfile, DataCollectorLimits, DataCounterCoverage, DataError,
    DataHeaderCollector, DataPhase, LineDisposition,
};
use mailtron::raw_headers::RawHeaders;
use mailtron::smtp_input::BufferEncoding;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt::Write;
use std::num::NonZeroU64;

const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

fn reference() -> Value {
    serde_json::from_str(include_str!("fixtures/haraka144-data-headers.json"))
        .expect("unchanged native-present method oracle")
}

fn text(value: &Value) -> String {
    let result = value["utf8"].as_str().expect("well-formed raw UTF-16");
    let units: Vec<u16> = value["utf16"]
        .as_array()
        .expect("UTF-16 descriptor")
        .iter()
        .map(|n| u16::try_from(n.as_u64().expect("unsigned unit")).expect("u16 unit"))
        .collect();
    assert_eq!(result.encode_utf16().collect::<Vec<_>>(), units);
    result.to_owned()
}

fn texts(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("ordered text descriptors")
        .iter()
        .map(text)
        .collect()
}

fn unhex(value: &str) -> Vec<u8> {
    assert!(value.is_ascii());
    assert_eq!(value.len() % 2, 0);
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

fn profile(value: &Value) -> DataCollectionProfile {
    DataCollectionProfile {
        transaction_encoding: match value["transaction_encoding"].as_str().unwrap() {
            "utf8" => BufferEncoding::Utf8,
            "binary" => BufferEncoding::Latin1,
            _ => panic!("unexpected encoding"),
        },
        source_max_header_lines: value["max_header_lines"].as_u64(),
        max_message_bytes: NonZeroU64::new(value["max_bytes"].as_u64().unwrap()),
        max_mime_parts: value["max_mime_parts"].as_u64().unwrap(),
    }
}

fn normal_profile() -> DataCollectionProfile {
    DataCollectionProfile {
        transaction_encoding: BufferEncoding::Utf8,
        source_max_header_lines: Some(1_000),
        max_message_bytes: None,
        max_mime_parts: 1_000,
    }
}

fn new_collector(
    profile: DataCollectionProfile,
    limits: DataCollectorLimits,
) -> DataHeaderCollector {
    DataHeaderCollector::new(profile, limits)
        .unwrap_or_else(|error| panic!("collector settings: {error:?}"))
}

fn receiving(profile: DataCollectionProfile, limits: DataCollectorLimits) -> DataHeaderCollector {
    let mut collector = new_collector(profile, limits);
    collector
        .reset_counter_after_354()
        .expect("explicit successful 354 boundary");
    collector
}

#[derive(Debug, PartialEq, Eq)]
struct RawSnapshot {
    list: Vec<String>,
    fields: Vec<(String, Vec<String>)>,
    invalid: Option<Vec<String>>,
    orphan: Option<String>,
    from: Option<Vec<String>>,
    joined: String,
}

fn raw_snapshot(raw: &RawHeaders) -> RawSnapshot {
    let fields = raw.fields();
    let count = fields.len();
    let fields: Vec<_> = fields
        .map(|field| (field.name().to_owned(), field.values().to_vec()))
        .collect();
    assert_eq!(fields.len(), count);
    RawSnapshot {
        list: raw.header_list().to_vec(),
        fields,
        invalid: raw.invalid_headers().map(|values| values.to_vec()),
        orphan: raw.orphan_continuation().map(str::to_owned),
        from: raw.from_values().map(|values| values.to_vec()),
        joined: raw.from_joined().to_owned(),
    }
}

fn expected_raw(value: &Value) -> RawSnapshot {
    let fields: Vec<_> = value["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| (text(&field["key"]), texts(&field["values"])))
        .collect();
    let from = fields
        .iter()
        .find(|(key, _)| key == "from")
        .map(|(_, values)| values.clone());
    assert_eq!(
        from.as_deref().unwrap_or_default(),
        texts(&value["from"]["get_all"])
    );
    assert_eq!(value["from"]["get_all_frozen"], true);
    RawSnapshot {
        list: texts(&value["header_list"]),
        fields,
        invalid: value["invalid_headers"]["present"]
            .as_bool()
            .unwrap()
            .then(|| texts(&value["invalid_headers"]["values"])),
        orphan: value["orphan"]["present"]
            .as_bool()
            .unwrap()
            .then(|| text(&value["orphan"]["value"])),
        from,
        joined: text(&value["from"]["get"]),
    }
}

fn source_effect<'a>(observation: &'a Value, kind: &str) -> Option<&'a Value> {
    observation["connection_effects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|effect| effect["kind"] == kind)
}

fn condition(effect: &Value, name: &str) -> bool {
    effect["condition_samples"]
        .as_array()
        .unwrap()
        .iter()
        .find(|sample| sample["name"] == name)
        .expect("captured exact data_done expression")["truthy"]
        .as_bool()
        .unwrap()
}

#[derive(Default)]
struct ObservedCounters {
    lines: u64,
    input_bytes: u64,
    header_drops: u64,
    size_drops: u64,
    seed_header_drops: u64,
    seed_size_drops: u64,
    raw_parses: u64,
    recovered: bool,
    body: Vec<String>,
    oversize: Option<bool>,
    warning: Option<bool>,
    received: Option<usize>,
}

impl ObservedCounters {
    fn disposition(&mut self, disposition: LineDisposition, seed: bool) {
        match disposition {
            LineDisposition::HeaderDropped => {
                self.header_drops += 1;
                self.seed_header_drops += u64::from(seed);
            }
            LineDisposition::SizeDropped => {
                self.size_drops += 1;
                self.seed_size_drops += u64::from(seed);
            }
            LineDisposition::Separator => self.raw_parses += 1,
            _ => {}
        }
    }
}

fn compare(
    collector: &DataHeaderCollector,
    observation: &Value,
    counters: &ObservedCounters,
    capacity: usize,
    context: &str,
) {
    let tx = &observation["transaction"];
    assert_eq!(tx["parse_body"], false, "{context}");
    assert_eq!(tx["discard_data"], false, "{context}");
    assert_eq!(
        collector.data_bytes(),
        tx["data_bytes"].as_u64().unwrap(),
        "{context}"
    );
    assert_eq!(
        collector.header_position(),
        tx["header_pos"].as_u64().unwrap() as usize,
        "{context}"
    );
    assert_eq!(
        collector.separator_found(),
        tx["found_hb_sep"].as_bool().unwrap(),
        "{context}"
    );
    assert_eq!(
        collector.header_lines(),
        texts(&tx["header_lines"]),
        "{context}"
    );
    assert_eq!(
        raw_snapshot(collector.raw_headers()),
        expected_raw(&tx["header"]),
        "{context}"
    );
    assert_eq!(collector.observed_lines(), counters.lines, "{context}");
    assert_eq!(collector.input_bytes(), counters.input_bytes, "{context}");
    assert_eq!(collector.header_drops(), counters.header_drops, "{context}");
    assert_eq!(collector.size_drops(), counters.size_drops, "{context}");
    assert_eq!(
        collector.seed_header_drops(),
        counters.seed_header_drops,
        "{context}"
    );
    assert_eq!(
        collector.seed_size_drops(),
        counters.seed_size_drops,
        "{context}"
    );
    assert_eq!(
        collector.raw_parse_count(),
        counters.raw_parses,
        "{context}"
    );
    assert_eq!(
        collector.recovery_applied(),
        counters.recovered,
        "{context}"
    );
    assert_eq!(
        collector.reclassified_body_lines(),
        counters.body,
        "{context}"
    );
    assert_eq!(
        collector.capture_capacity_reached(),
        collector.header_lines().len() >= capacity,
        "{context}"
    );
    assert_eq!(collector.end_oversize(), counters.oversize, "{context}");
    assert_eq!(
        collector.end_header_warning_condition(),
        counters.warning,
        "{context}"
    );
    assert_eq!(
        collector.end_received_count(),
        counters.received,
        "{context}"
    );
    assert_eq!(
        collector.failure(),
        None,
        "{context}: source protocol outcomes are dispositions"
    );
}

#[test]
fn all_native_source_method_sequences_match_raw_projection_and_source_conditions() {
    let fixture = reference();
    assert_eq!(fixture["protocol"], "data-header-method-reference-v1");
    assert_eq!(fixture["runtime"]["node"], "v24.22.1");
    assert_eq!(fixture["runtime"]["unicode"], "17.0");
    assert_eq!(fixture["runtime"]["icu"], "78.3");
    assert_eq!(fixture["runtime"]["modules"], "137");
    assert_eq!(fixture["source"]["native_profile"], "native-present");
    assert_eq!(fixture["source"]["native_iconv_loaded"], true);
    assert_eq!(
        fixture["source"]["generator_sha256"],
        "ce675e640dd1a3e945c931c682a21042cb9b675b7b2b844eb2ea3971bee734af"
    );
    assert_eq!(
        fixture["source"]["connection_sha256"],
        "e49ac35c4c8d2a99ed9c5c165185d3f4c1b1c4db0f8c250f500395c05fcf06c2"
    );
    assert_eq!(
        fixture["source"]["transaction_sha256"],
        "e17ef0bac2d84934bec67c13c8cc2e5230e01e37ed0d5870269c0c4049172e45"
    );
    assert_eq!(
        fixture["source"]["selected_binding_sha256"],
        "3b3f7719e0544f85123b0864a48118e1a7434b285c525815ec034d45c0d46019"
    );
    assert_eq!(fixture["native_witness"]["lite_supported"], false);
    assert_eq!(text(&fixture["native_witness"]["source_try_convert"]), "あ");
    let bytes = include_bytes!("fixtures/haraka144-data-headers.json");
    assert_eq!(bytes.len(), 2_986_762);
    let mut digest = String::new();
    for byte in Sha256::digest(bytes) {
        write!(&mut digest, "{byte:02x}").unwrap();
    }
    assert_eq!(
        digest,
        "d7625b1cf9a7975bdbb67431b0afd0e8e24a6c6fbe35da0cd8769a5692d0a736"
    );
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 289);
    let mut names = HashSet::new();
    let mut event_count = 0;
    let mut wire_count = 0;
    for case in cases {
        let name = case["name"].as_str().unwrap();
        assert!(names.insert(name));
        let config = &case["config"];
        let selected = profile(config);
        let capacity = config["max_header_lines"]
            .as_u64()
            .filter(|&v| v != 0)
            .unwrap_or(1_000) as usize;
        let mime = config["mime_part_count"].as_u64().unwrap();
        let mut collector = new_collector(selected, DataCollectorLimits::default());
        let mut counters = ObservedCounters::default();
        let events = case["events"].as_array().unwrap();
        let observations = case["observations"].as_array().unwrap();
        assert_eq!(events.len(), observations.len(), "{name}");
        let mut previous: Option<&Value> = None;
        for (index, (event, observation)) in events.iter().zip(observations).enumerate() {
            assert_eq!(observation["ok"], true, "{name} {index}");
            let before_capture = previous
                .map(|value| texts(&value["transaction"]["header_lines"]))
                .unwrap_or_default();
            let before_pos = previous
                .map(|value| value["transaction"]["header_pos"].as_u64().unwrap())
                .unwrap_or(0);
            let before_sep = previous
                .map(|value| value["transaction"]["found_hb_sep"].as_bool().unwrap())
                .unwrap_or(false);
            let after_capture = texts(&observation["transaction"]["header_lines"]);
            let kind = event["kind"].as_str().unwrap();
            let expected_phase = match kind {
                "reset_data_bytes" => {
                    collector.reset_counter_after_354().unwrap();
                    DataPhase::Receiving
                }
                "finish_raw_headers" => {
                    if !before_sep && !before_capture.is_empty() {
                        counters.recovered = true;
                        counters.raw_parses += 1;
                        counters.body = before_capture[after_capture.len()..].to_vec();
                    }
                    collector.finish_reference_headers().unwrap();
                    DataPhase::RawFinished
                }
                "line_batch" => {
                    if collector.phase() == DataPhase::Before354 {
                        collector.reset_counter_after_354().unwrap();
                    }
                    assert_eq!(before_pos, 0);
                    let lines = event["lines_hex"].as_array().unwrap();
                    let added = after_capture.len() - before_capture.len();
                    assert_eq!(
                        observation["method_calls"].as_array().unwrap().len(),
                        lines.len()
                    );
                    assert!(
                        observation["connection_effects"]
                            .as_array()
                            .unwrap()
                            .is_empty()
                    );
                    for (offset, line) in lines.iter().enumerate() {
                        let raw = unhex(line.as_str().unwrap());
                        assert_eq!(raw, b"X:v\r\n");
                        let expected = if offset < added {
                            LineDisposition::CapturedHeader
                        } else {
                            LineDisposition::HeaderDropped
                        };
                        assert_eq!(
                            collector.observe_framed_line(&raw, mime).unwrap(),
                            expected,
                            "{name} batch {offset}"
                        );
                        counters.lines += 1;
                        counters.input_bytes += raw.len() as u64;
                        counters.disposition(expected, false);
                        wire_count += 1;
                    }
                    DataPhase::Receiving
                }
                "line" | "seed_received" => {
                    let seed = kind == "seed_received";
                    if !seed && collector.phase() == DataPhase::Before354 {
                        collector.reset_counter_after_354().unwrap();
                    }
                    let raw = if seed {
                        Vec::new()
                    } else {
                        unhex(event["bytes_hex"].as_str().unwrap())
                    };
                    let expected = if source_effect(observation, "dot_observed").is_some() {
                        LineDisposition::EndSeen
                    } else if let Some(reply) = source_effect(observation, "respond") {
                        match reply["code"].as_u64().unwrap() {
                            451 => LineDisposition::BareLfRejected,
                            554 => LineDisposition::MimeLimitRejected,
                            _ => panic!("unclassified source protocol effect"),
                        }
                    } else if observation["stream_effects"].as_array().unwrap().is_empty() {
                        LineDisposition::SizeDropped
                    } else if before_pos > 0 {
                        LineDisposition::Body
                    } else if after_capture.len() > before_capture.len() {
                        LineDisposition::CapturedHeader
                    } else if (!seed && raw.starts_with(b"\r\n"))
                        || (!before_sep && observation["transaction"]["found_hb_sep"] == true)
                    {
                        LineDisposition::Separator
                    } else {
                        LineDisposition::HeaderDropped
                    };
                    let actual = if seed {
                        let input = event["text"].as_str().unwrap();
                        counters.input_bytes += input.len() as u64;
                        collector.seed_received_string(input, mime)
                    } else {
                        counters.input_bytes += raw.len() as u64;
                        wire_count += 1;
                        collector.observe_framed_line(&raw, mime)
                    }
                    .unwrap_or_else(|error| panic!("{name} {index}: {error:?}"));
                    assert_eq!(actual, expected, "{name} {index}");
                    counters.lines += 1;
                    counters.disposition(expected, seed);
                    if let Some(dot) = source_effect(observation, "dot_observed") {
                        counters.oversize = Some(condition(dot, "oversize"));
                        counters.warning = Some(condition(dot, "header_limit_warning"));
                        counters.received =
                            Some(dot["raw_received_count"].as_u64().unwrap() as usize);
                    }
                    match expected {
                        LineDisposition::EndSeen => DataPhase::EndSeen,
                        LineDisposition::BareLfRejected => DataPhase::BareLfRejected,
                        LineDisposition::MimeLimitRejected => DataPhase::MimeLimitRejected,
                        _ if seed => DataPhase::Before354,
                        _ => DataPhase::Receiving,
                    }
                }
                _ => panic!("unknown frozen harness event {kind}"),
            };
            assert_eq!(collector.phase(), expected_phase, "{name} {index}");
            compare(
                &collector,
                observation,
                &counters,
                capacity,
                &format!("{name} {index}"),
            );
            previous = Some(observation);
            event_count += 1;
        }
    }
    assert_eq!(event_count, 1_173);
    assert_eq!(wire_count, 2_867);
}

#[test]
fn local_settings_and_known_server_profiles_are_validated_separately() {
    let defaults = DataCollectorLimits::default();
    assert_eq!(defaults.max_line_bytes, 65_536);
    assert_eq!(defaults.max_observed_lines, 1_048_576);
    assert_eq!(defaults.max_input_bytes, 1_073_741_824);
    assert_eq!(defaults.max_capture_lines, 4_096);
    assert_eq!(defaults.max_capture_bytes, 262_144);
    assert_eq!(defaults.work_units, 268_435_456);
    for limits in [
        DataCollectorLimits {
            max_line_bytes: 0,
            ..defaults
        },
        DataCollectorLimits {
            max_observed_lines: 0,
            ..defaults
        },
        DataCollectorLimits {
            max_input_bytes: 0,
            ..defaults
        },
        DataCollectorLimits {
            max_capture_lines: 0,
            ..defaults
        },
        DataCollectorLimits {
            max_capture_bytes: 0,
            ..defaults
        },
        DataCollectorLimits {
            work_units: 0,
            ..defaults
        },
        DataCollectorLimits {
            max_line_bytes: 1_048_577,
            ..defaults
        },
        DataCollectorLimits {
            max_observed_lines: 16_777_217,
            ..defaults
        },
        DataCollectorLimits {
            max_input_bytes: MAX_SAFE_INTEGER + 1,
            ..defaults
        },
        DataCollectorLimits {
            max_capture_lines: 65_537,
            ..defaults
        },
        DataCollectorLimits {
            max_capture_bytes: 8_388_609,
            ..defaults
        },
        DataCollectorLimits {
            work_units: 68_719_476_737,
            ..defaults
        },
    ] {
        assert_eq!(
            DataHeaderCollector::new(normal_profile(), limits).err(),
            Some(DataError::InvalidLimits)
        );
    }
    for profile in [
        DataCollectionProfile {
            source_max_header_lines: Some(MAX_SAFE_INTEGER + 1),
            ..normal_profile()
        },
        DataCollectionProfile {
            max_message_bytes: NonZeroU64::new(MAX_SAFE_INTEGER + 1),
            ..normal_profile()
        },
        DataCollectionProfile {
            max_mime_parts: MAX_SAFE_INTEGER + 1,
            ..normal_profile()
        },
    ] {
        assert_eq!(
            DataHeaderCollector::new(profile, defaults).err(),
            Some(DataError::InvalidProfile)
        );
    }
    let valid = DataCollectionProfile {
        source_max_header_lines: Some(MAX_SAFE_INTEGER),
        max_message_bytes: NonZeroU64::new(MAX_SAFE_INTEGER),
        max_mime_parts: MAX_SAFE_INTEGER,
        ..normal_profile()
    };
    assert!(DataHeaderCollector::new(valid, defaults).is_ok());
    let ceilings = DataCollectorLimits {
        max_line_bytes: 1_048_576,
        max_observed_lines: 16_777_216,
        max_input_bytes: MAX_SAFE_INTEGER,
        max_capture_lines: 65_536,
        max_capture_bytes: 8_388_608,
        work_units: 68_719_476_736,
        raw_headers: defaults.raw_headers,
    };
    assert!(DataHeaderCollector::new(normal_profile(), ceilings).is_ok());
    assert!(
        DataHeaderCollector::new(
            DataCollectionProfile {
                source_max_header_lines: Some(0),
                max_mime_parts: 0,
                ..normal_profile()
            },
            defaults
        )
        .is_ok()
    );
    let bad_raw = DataCollectorLimits {
        raw_headers: mailtron::raw_headers::RawHeaderLimits {
            max_values: 0,
            ..defaults.raw_headers
        },
        ..defaults
    };
    assert_eq!(
        DataHeaderCollector::new(normal_profile(), bad_raw).err(),
        Some(DataError::InvalidLimits)
    );
}

#[test]
fn wrong_phase_never_resets_counters_or_heals_terminal_states() {
    let mut collector = new_collector(normal_profile(), DataCollectorLimits::default());
    assert_eq!(collector.phase(), DataPhase::Before354);
    assert_eq!(
        collector.observe_framed_line(b"X:a\r\n", 0),
        Err(DataError::InvalidState)
    );
    assert_eq!(
        collector.finish_reference_headers(),
        Err(DataError::InvalidState)
    );
    assert_eq!(collector.observed_lines(), 0);
    collector.reset_counter_after_354().unwrap();
    collector.observe_framed_line(b"X:a\r\n", 0).unwrap();
    let counters = (
        collector.data_bytes(),
        collector.input_bytes(),
        collector.observed_lines(),
        collector.remaining_work(),
    );
    assert_eq!(
        collector.reset_counter_after_354(),
        Err(DataError::InvalidState)
    );
    assert_eq!(
        collector.seed_received_string("Received:x\r\n", 0),
        Err(DataError::InvalidState)
    );
    assert_eq!(
        collector.finish_reference_headers(),
        Err(DataError::InvalidState)
    );
    assert_eq!(
        (
            collector.data_bytes(),
            collector.input_bytes(),
            collector.observed_lines(),
            collector.remaining_work()
        ),
        counters
    );
    collector.observe_framed_line(b".\r\n", 0).unwrap();
    assert_eq!(collector.phase(), DataPhase::EndSeen);
    assert_eq!(
        collector.observe_framed_line(b"X:new\r\n", 0),
        Err(DataError::InvalidState)
    );
    collector.finish_reference_headers().unwrap();
    assert_eq!(collector.phase(), DataPhase::RawFinished);
    assert_eq!(
        collector.finish_reference_headers(),
        Err(DataError::InvalidState)
    );
    collector.abort();
    assert_eq!(collector.phase(), DataPhase::RawFinished);
}

#[test]
fn invalid_frame_and_server_input_poison_without_becoming_smtp_replies() {
    for raw in [b"".as_slice(), b"X:a", b"X:a\nY:b\r\n", b"X:a\r"] {
        let mut collector = receiving(normal_profile(), DataCollectorLimits::default());
        assert_eq!(
            collector.observe_framed_line(raw, 0),
            Err(DataError::InvalidFrame)
        );
        assert_eq!(collector.phase(), DataPhase::Incomplete);
        assert_eq!(collector.failure(), Some(DataError::InvalidFrame));
        assert_eq!(
            collector.observe_framed_line(b".\r\n", 0),
            Err(DataError::InvalidState)
        );
        assert_eq!(
            collector.finish_reference_headers(),
            Err(DataError::InvalidState)
        );
    }
    let mut collector = receiving(normal_profile(), DataCollectorLimits::default());
    assert_eq!(
        collector.observe_framed_line(b"X:a\r\n", MAX_SAFE_INTEGER + 1),
        Err(DataError::InvalidInput)
    );
    assert_eq!(collector.phase(), DataPhase::Incomplete);
    assert_eq!(collector.failure(), Some(DataError::InvalidInput));
}

#[test]
fn counted_resource_failure_and_shared_work_budget_are_permanently_incomplete() {
    let defaults = DataCollectorLimits::default();
    for limits in [
        DataCollectorLimits {
            max_line_bytes: 1,
            ..defaults
        },
        DataCollectorLimits {
            max_input_bytes: 1,
            ..defaults
        },
        DataCollectorLimits {
            work_units: 1,
            ..defaults
        },
    ] {
        let mut collector = receiving(normal_profile(), limits);
        assert_eq!(
            collector.observe_framed_line(b"X:a\r\n", 0),
            Err(DataError::LimitExceeded)
        );
        assert_eq!(collector.data_bytes(), 5);
        assert_eq!(collector.input_bytes(), 5);
        assert_eq!(collector.observed_lines(), 1);
        assert_eq!(collector.phase(), DataPhase::Incomplete);
        assert_eq!(collector.failure(), Some(DataError::LimitExceeded));
        assert_eq!(collector.remaining_work(), 0);
        assert!(collector.header_lines().is_empty());
        assert!(collector.raw_headers().header_list().is_empty());
        collector.abort();
        assert_eq!(collector.failure(), Some(DataError::LimitExceeded));
    }
    let mut collector = receiving(
        normal_profile(),
        DataCollectorLimits {
            max_observed_lines: 1,
            ..defaults
        },
    );
    collector.observe_framed_line(b"X:a\r\n", 0).unwrap();
    assert_eq!(
        collector.observe_framed_line(b"\r\n", 0),
        Err(DataError::LimitExceeded)
    );
    assert_eq!(collector.observed_lines(), 2);
    assert_eq!(collector.data_bytes(), 7);
    assert_eq!(collector.header_lines(), &["X:a\n"]);
    assert_eq!(collector.raw_parse_count(), 0);

    let mut collector = receiving(
        normal_profile(),
        DataCollectorLimits {
            work_units: 1_000,
            ..defaults
        },
    );
    let mut previous = collector.remaining_work();
    let mut succeeded = 0;
    loop {
        match collector.observe_framed_line(b"X:a\r\n", 0) {
            Ok(_) => {
                succeeded += 1;
                assert!(collector.remaining_work() < previous);
                previous = collector.remaining_work();
            }
            Err(error) => {
                assert_eq!(error, DataError::LimitExceeded);
                break;
            }
        }
        assert!(succeeded < 10, "work is not reset per frame");
    }
    assert!(
        succeeded > 0,
        "budget permits progress before cumulative exhaustion"
    );
    assert_eq!(collector.phase(), DataPhase::Incomplete);
    assert_eq!(collector.remaining_work(), 0);
}

#[test]
fn local_capture_limits_fail_instead_of_silently_truncating_and_raw_errors_stay_atomic() {
    let defaults = DataCollectorLimits::default();
    let mut exact = receiving(
        normal_profile(),
        DataCollectorLimits {
            max_line_bytes: 5,
            max_input_bytes: 5,
            max_capture_bytes: 4,
            ..defaults
        },
    );
    assert_eq!(
        exact.observe_framed_line(b"X:a\r\n", 0).unwrap(),
        LineDisposition::CapturedHeader
    );
    assert_eq!(exact.header_lines(), &["X:a\n"]);
    assert_eq!(
        exact.observe_framed_line(b".\r\n", 0),
        Err(DataError::LimitExceeded)
    );
    assert_eq!(exact.input_bytes(), 8);
    assert_eq!(exact.data_bytes(), 8);
    assert_eq!(exact.phase(), DataPhase::Incomplete);
    assert_eq!(
        exact.end_oversize(),
        None,
        "local failure precedes a source Dot observation"
    );
    let mut collector = receiving(
        normal_profile(),
        DataCollectorLimits {
            max_capture_lines: 1,
            ..defaults
        },
    );
    collector.observe_framed_line(b"X:a\r\n", 0).unwrap();
    assert_eq!(
        collector.observe_framed_line(b"Y:b\r\n", 0),
        Err(DataError::LimitExceeded)
    );
    assert_eq!(collector.header_lines(), &["X:a\n"]);
    assert_eq!(
        collector.header_drops(),
        0,
        "local capacity failure is not source-configured drop"
    );
    assert_eq!(collector.phase(), DataPhase::Incomplete);
    let mut collector = receiving(
        normal_profile(),
        DataCollectorLimits {
            max_capture_bytes: 3,
            ..defaults
        },
    );
    assert_eq!(
        collector.observe_framed_line(b"X:a\r\n", 0),
        Err(DataError::LimitExceeded)
    );
    assert!(collector.header_lines().is_empty());
    let raw_limits = mailtron::raw_headers::RawHeaderLimits {
        max_values: 1,
        ..defaults.raw_headers
    };
    let mut collector = receiving(
        normal_profile(),
        DataCollectorLimits {
            raw_headers: raw_limits,
            ..defaults
        },
    );
    collector.observe_framed_line(b"X:a\r\n", 0).unwrap();
    collector.observe_framed_line(b"Y:b\r\n", 0).unwrap();
    let before = raw_snapshot(collector.raw_headers());
    assert_eq!(
        collector.observe_framed_line(b"\r\n", 0),
        Err(DataError::LimitExceeded)
    );
    assert_eq!(collector.phase(), DataPhase::Incomplete);
    assert_eq!(raw_snapshot(collector.raw_headers()), before);
    assert_eq!(collector.raw_parse_count(), 0);
}

#[test]
fn oversize_dot_snapshots_do_not_finalize_and_abort_keeps_loss_metadata() {
    let profile = DataCollectionProfile {
        max_message_bytes: NonZeroU64::new(1),
        ..normal_profile()
    };
    let mut collector = new_collector(profile, DataCollectorLimits::default());
    assert_eq!(
        collector
            .seed_received_string("Received: oversized\r\n", 0)
            .unwrap(),
        LineDisposition::SizeDropped
    );
    assert_eq!(collector.seed_size_drops(), 1);
    collector.reset_counter_after_354().unwrap();
    assert_eq!(collector.data_bytes(), 0);
    assert_eq!(collector.size_drops(), 1);
    assert_eq!(
        collector.observe_framed_line(b".\r\n", 0).unwrap(),
        LineDisposition::EndSeen
    );
    assert_eq!(collector.end_oversize(), Some(true));
    assert_eq!(collector.end_received_count(), Some(0));
    assert_eq!(
        collector.finish_reference_headers(),
        Err(DataError::InvalidState)
    );
    assert_eq!(collector.phase(), DataPhase::EndSeen);
    assert!(!collector.recovery_applied());
    collector.abort();
    assert_eq!(collector.phase(), DataPhase::Incomplete);
    assert_eq!(collector.failure(), Some(DataError::Aborted));
    assert_eq!(collector.seed_size_drops(), 1);
}

#[test]
fn zero_mime_limit_and_header_warning_are_source_conditions_not_local_defaults() {
    let profile = DataCollectionProfile {
        source_max_header_lines: Some(0),
        max_mime_parts: 0,
        ..normal_profile()
    };
    let mut dot = receiving(profile, DataCollectorLimits::default());
    assert_eq!(
        dot.observe_framed_line(b".\r\n", 0).unwrap(),
        LineDisposition::EndSeen
    );
    assert_eq!(dot.end_header_warning_condition(), Some(true));
    dot.finish_reference_headers().unwrap();
    let mut rejected = receiving(profile, DataCollectorLimits::default());
    assert_eq!(
        rejected.observe_framed_line(b"\r\n", 0).unwrap(),
        LineDisposition::MimeLimitRejected
    );
    assert_eq!(rejected.data_bytes(), 2);
    assert_eq!(rejected.phase(), DataPhase::MimeLimitRejected);
    rejected.abort();
    assert_eq!(rejected.phase(), DataPhase::MimeLimitRejected);
    let mut undefined = receiving(
        DataCollectionProfile {
            source_max_header_lines: None,
            ..normal_profile()
        },
        DataCollectorLimits::default(),
    );
    undefined.observe_framed_line(b".\r\n", 0).unwrap();
    assert_eq!(undefined.end_header_warning_condition(), Some(false));
}

#[test]
fn data_errors_do_not_retain_or_format_supplied_header_values() {
    let marker = b"From: synthetic-private-marker@example.invalid\r\n";
    let mut collector = receiving(
        normal_profile(),
        DataCollectorLimits {
            max_line_bytes: 1,
            ..DataCollectorLimits::default()
        },
    );
    let error = collector
        .observe_framed_line(marker, 0)
        .expect_err("local line limit");
    let message = format!("{error:?} {error}");
    assert!(message.len() < 128);
    assert!(!message.contains("synthetic-private-marker"));
    assert_eq!(collector.failure(), Some(DataError::LimitExceeded));
}

#[test]
fn seed_scan_rejection_retains_only_the_known_source_counter_prefix() {
    let mut budget = new_collector(
        normal_profile(),
        DataCollectorLimits {
            work_units: 1,
            ..DataCollectorLimits::default()
        },
    );
    assert_eq!(
        budget.seed_received_string("é😀", 0),
        Err(DataError::LimitExceeded)
    );
    assert_eq!(budget.input_bytes(), 6);
    assert_eq!(budget.observed_lines(), 1);
    assert_eq!(budget.data_bytes(), 0, "no UTF16 scan before reserved work");
    assert_eq!(
        budget.data_counter_coverage(),
        DataCounterCoverage::PrefixOnly
    );
    assert_eq!(budget.phase(), DataPhase::Incomplete);

    let large = "😀".repeat(262_145);
    let mut ceiling = new_collector(normal_profile(), DataCollectorLimits::default());
    assert_eq!(
        ceiling.seed_received_string(&large, 0),
        Err(DataError::LimitExceeded)
    );
    assert_eq!(ceiling.input_bytes(), large.len() as u64);
    assert_eq!(ceiling.observed_lines(), 1);
    assert_eq!(
        ceiling.data_bytes(),
        0,
        "hard gate precedes UTF16 traversal"
    );
    assert_eq!(
        ceiling.data_counter_coverage(),
        DataCounterCoverage::PrefixOnly
    );

    let mut soft = new_collector(
        normal_profile(),
        DataCollectorLimits {
            max_line_bytes: 4,
            ..DataCollectorLimits::default()
        },
    );
    assert_eq!(
        soft.seed_received_string("é😀", 0),
        Err(DataError::LimitExceeded)
    );
    assert_eq!(soft.data_bytes(), 3);
    assert_eq!(soft.input_bytes(), 6);
    assert_eq!(soft.data_counter_coverage(), DataCounterCoverage::Exact);
}

#[test]
fn dot_metadata_lookup_must_reserve_shared_work_before_scanning_fields() {
    let setup = |collector: &mut DataHeaderCollector| {
        collector.observe_framed_line(b"X:a\r\n", 0).unwrap();
        collector.observe_framed_line(b"\r\n", 0).unwrap();
    };
    let defaults = DataCollectorLimits::default();
    let mut baseline = receiving(normal_profile(), defaults);
    setup(&mut baseline);
    let spent = defaults.work_units - baseline.remaining_work();
    let mut bounded = receiving(
        normal_profile(),
        DataCollectorLimits {
            work_units: spent + 35, // Enough for Dot admission, no metadata traversal.
            ..defaults
        },
    );
    setup(&mut bounded);
    assert_eq!(bounded.remaining_work(), 35);
    assert_eq!(
        bounded.observe_framed_line(b".\r\n", 0),
        Err(DataError::LimitExceeded)
    );
    assert_eq!(bounded.data_bytes(), 10);
    assert_eq!(bounded.observed_lines(), 3);
    assert_eq!(bounded.phase(), DataPhase::Incomplete);
    assert_eq!(bounded.end_oversize(), None);
}
