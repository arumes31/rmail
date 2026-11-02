//! Actual unchanged Connection method oracle, not full SMTP/queue execution.
//! Existing raw collector supplies real SIZE/MIME/BareLF gates; the source
//! transaction sink itself neither parses Header nor runs MIME/MessageStream.
use mailtron::data_headers::{
    DataCollectionProfile, DataCollectorLimits, DataHeaderCollector, DataPhase, LineDisposition,
};
use mailtron::smtp_data::{
    DataFramer, DataFramingError, DataFramingLimits, DataFramingPhase, DataFramingProfile,
};
use mailtron::smtp_input::BufferEncoding;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::num::NonZeroU64;

const FIXTURE: &[u8] = include_bytes!("fixtures/haraka335-data-framing.json");
fn fixture() -> Value {
    serde_json::from_slice(FIXTURE).unwrap()
}
fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn array(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}
fn number(value: &Value) -> u64 {
    value.as_u64().unwrap()
}
fn index(value: &Value) -> usize {
    usize::try_from(number(value)).unwrap()
}
fn snapshot<'a>(root: &'a Value, reference: &Value) -> &'a Value {
    &root["snapshot_table"][index(&reference["snapshot_ref"])]
}
fn bytes(root: &Value, reference: &Value) -> Vec<u8> {
    let entry = &root["byte_table"][index(&reference["byte_ref"])];
    assert_ne!(entry.get("hex").is_some(), entry.get("runs").is_some());
    let result = if let Some(hex) = entry["hex"].as_str() {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>()
    } else {
        let mut result = Vec::new();
        for run in array(&entry["runs"]) {
            assert_eq!(array(run).len(), 2);
            let byte = u8::try_from(number(&run[0])).unwrap();
            let count = index(&run[1]);
            assert!(count > 0 && result.len() + count <= index(&entry["length"]));
            result.resize(result.len() + count, byte);
        }
        result
    };
    assert_eq!(result.len(), index(&entry["length"]));
    assert_eq!(hash(&result), entry["sha256"]);
    result
}
fn validate_references(root: &Value, value: &Value) -> usize {
    match value {
        Value::Object(object) => {
            let mut count = 0;
            for (key, table) in [
                ("byte_ref", "byte_table"),
                ("text_ref", "text_table"),
                ("snapshot_ref", "snapshot_table"),
            ] {
                if let Some(reference) = object.get(key) {
                    assert_eq!(object.len(), 1);
                    assert!(index(reference) < array(&root[table]).len());
                    count += 1;
                }
            }
            count
                + object
                    .values()
                    .map(|child| validate_references(root, child))
                    .sum::<usize>()
        }
        Value::Array(values) => values
            .iter()
            .map(|child| validate_references(root, child))
            .sum(),
        _ => 0,
    }
}

#[test]
fn all_48_source_cases_and_lossless_interned_values_have_exact_provenance() {
    let root = fixture();
    assert_eq!(
        hash(FIXTURE),
        "fa17e41620b033160992bc0b92ed6149aa3364b0c3f35686cc457f26cd2310aa"
    );
    assert_eq!(
        root["protocol"],
        "haraka335-data-framing-method-reference-v1"
    );
    assert_eq!(root["declared_case_count"], 48);
    assert_eq!(root["runtime"]["node"], "v24.22.1");
    assert_eq!(
        root["runtime"]["node_sha256"],
        "e32e2d16081cf644f88392934288086e7662529d0d43277c34f7aad2207cfafb"
    );
    assert_eq!(
        root["runtime"]["process_executable_sha256"],
        "02bcda52c1a5dfc236f94d9e5255b4a0e26347d8a372a5223b650e31f291ce3c"
    );
    assert_eq!(root["runtime"]["modules"], "137");
    assert_eq!(root["runtime"]["napi"], "10");
    assert_eq!(
        root["source"]["generator_sha256"],
        "c2cea3151c3bc98381f0d0e9a9545230f54c707b1a35e51c5f9246f1e6b56423"
    );
    assert_eq!(root["source"]["source_bodies_unmodified"], true);
    assert_eq!(root["source"]["max_post_data_bytes"], 8192);
    assert_eq!(
        root["source"]["files"][0]["sha256"],
        "e49ac35c4c8d2a99ed9c5c165185d3f4c1b1c4db0f8c250f500395c05fcf06c2"
    );
    assert_eq!(
        root["source"]["files"][1]["sha256"],
        "49aab0999d60e25f56bb986e30e8fcb60dd4cec282396e4d4bbf9a96becf6149"
    );
    assert_eq!(array(&root["source"]["methods"]).len(), 7);
    let method_hashes: Vec<_> = array(&root["source"]["methods"])
        .iter()
        .map(|method| method["sha256"].as_str().unwrap())
        .collect();
    assert_eq!(
        method_hashes,
        [
            "47181f991b20e1ec3d75b4bccd54540ddda2c21168052e8e37877a0204c32fc9",
            "ed653b20c7924e6c2850c7228d43b24ca91509c39b07aa232c0e96cfef4042cf",
            "54bf74c267cd9c46fe551d42142995d269a1521fca0c97f51fc2412687f92ab1",
            "9f7090d13ddb61144879cdc244735a794ccc6ed426f84fe242e3ba2fa8928216",
            "08540ce3faa8414888c7268b4f7c1d5252be7e8839823aee03014614d935a43c",
            "f49dd0cbd106edaacaeefbcbd5c31a79b0e9eb238d58c19fa649ebd6d0fbce38",
            "ecf9ce7267799b18b0a9fffa7563b6601c597c0d688b73edefe643fbb4b16bac",
        ]
    );
    assert_eq!(array(&root["source"]["compiled_methods"]).len(), 5);
    assert_eq!(array(&root["source"]["loaded_modules"]).len(), 1);
    assert_eq!(
        root["source"]["loaded_modules"][0]["relative_path"],
        "haraka/node_modules/haraka-constants/index.js"
    );
    assert_eq!(
        root["source"]["loaded_modules"][0]["sha256"],
        "59f177e629a7987c137edac0b398e96e0dd1472616c657c054347fda0bf9df50"
    );
    assert_eq!(
        root["input_cases_sha256"],
        "00c31a20f0a1d141bb6dfe36df1cd2a0aad503bf7c2fc76d0c0653f58fe36189"
    );
    assert_eq!(array(&root["byte_table"]).len(), 80);
    assert_eq!(array(&root["text_table"]).len(), 25);
    assert_eq!(array(&root["snapshot_table"]).len(), 77);
    for i in 0..array(&root["byte_table"]).len() {
        bytes(&root, &serde_json::json!({"byte_ref":i}));
    }
    for text in array(&root["text_table"]) {
        let units: Vec<u16> = array(&text["utf16"])
            .iter()
            .map(|unit| u16::try_from(number(unit)).unwrap())
            .collect();
        assert_eq!(
            String::from_utf16(&units).ok().as_deref(),
            text["utf8"].as_str()
        );
    }
    assert_eq!(validate_references(&root, &root), 1095);
    let cases = array(&root["cases"]);
    assert_eq!(cases.len(), 48);
    assert_eq!(
        cases
            .iter()
            .map(|case| array(&case["steps"]).len())
            .sum::<usize>(),
        114
    );
    assert_eq!(
        cases
            .iter()
            .filter(|c| c["input"]["scope"] == "data-framing")
            .count(),
        36
    );
    assert_eq!(
        cases
            .iter()
            .filter(|c| c["input"]["scope"] == "post-data-response-window")
            .count(),
        12
    );
    for case in cases {
        assert_eq!(case["name"], case["input"]["name"]);
        assert_eq!(case["scope"], case["input"]["scope"]);
        assert_eq!(
            array(&case["steps"]).len(),
            array(&case["input"]["events"]).len()
        );
        for (i, step) in array(&case["steps"]).iter().enumerate() {
            assert_eq!(step["index"], i);
            assert_eq!(step["input"], case["input"]["events"][i]);
            assert_eq!(step["outcome"]["ok"], true);
            assert!(number(&step["event_range"][0]) <= number(&step["event_range"][1]));
            assert!(index(&step["event_range"][1]) <= array(&case["source_events"]).len());
        }
        for reply in array(&case["replies"]) {
            let actual = bytes(&root, &reply["bytes"]);
            assert_eq!(
                actual.iter().filter(|&&b| b == b'\n').count(),
                index(&reply["lf_count"])
            );
        }
        assert!(array(&case["command_dispatch_sentinels"]).is_empty());
    }
}

#[test]
fn actual_source_frames_and_raw_collector_gates_match_all_48_input_profiles() {
    let root = fixture();
    let mut cases_compared = 0;
    for case in array(&root["cases"]) {
        let name = case["name"].as_str().unwrap();
        let config = &case["input"]["config"];
        let mut framer = DataFramer::new(
            DataFramingProfile {
                line_length: index(&config["data_line_length"]),
            },
            DataFramingLimits::default(),
        )
        .unwrap();
        let mut collector = DataHeaderCollector::new(
            DataCollectionProfile {
                transaction_encoding: BufferEncoding::Utf8,
                source_max_header_lines: None,
                max_message_bytes: NonZeroU64::new(number(&config["max_bytes"])),
                max_mime_parts: number(&config["max_mime_parts"]),
            },
            DataCollectorLimits::default(),
        )
        .unwrap();
        collector.reset_counter_after_354().unwrap();
        let mut emitted = Vec::new();
        let mut sink = Vec::new();
        let mut input_bytes = 0u64;
        for step in array(&case["steps"]) {
            let event = &step["input"];
            let before = snapshot(&root, &step["before"]);
            match event["kind"].as_str().unwrap() {
                "feed" => {
                    let wire = bytes(&root, &event["bytes"]);
                    input_bytes += wire.len() as u64;
                    let mut consumed = 0;
                    loop {
                        if matches!(
                            collector.phase(),
                            DataPhase::BareLfRejected | DataPhase::MimeLimitRejected
                        ) {
                            break;
                        }
                        let outcome = match framer.feed(&wire[consumed..]) {
                            Ok(outcome) => outcome,
                            Err(DataFramingError::PostDataFlood) => break,
                            Err(error) => panic!("{name}: unexpected local error {error:?}"),
                        };
                        consumed += outcome.consumed();
                        match outcome.into_frame() {
                            Some(frame) => {
                                let disposition = collector
                                    .observe_framed_line(
                                        frame.bytes(),
                                        number(&config["mime_part_count"]),
                                    )
                                    .unwrap();
                                if !matches!(
                                    disposition,
                                    LineDisposition::EndSeen
                                        | LineDisposition::SizeDropped
                                        | LineDisposition::BareLfRejected
                                        | LineDisposition::MimeLimitRejected
                                ) {
                                    sink.push(frame.bytes().to_vec());
                                }
                                emitted.push(frame.bytes().to_vec());
                            }
                            None if consumed == wire.len() => break,
                            None => panic!("{name}: no progress"),
                        }
                    }
                }
                "respond" => {
                    // Explicit response event, not a synthesized SMTP writer.
                    let pending = if before["current_data"].is_null() {
                        Vec::new()
                    } else {
                        bytes(&root, &before["current_data"])
                    };
                    let boundary = framer.reply_boundary().unwrap();
                    assert_eq!(boundary.buffered_bytes, pending.len(), "{name}");
                    assert_eq!(
                        boundary.refused_commands,
                        index(&before["current_data_lf_count"]),
                        "{name}"
                    );
                }
                "eof_observation" | "flush_declared_immediates" => {}
                other => panic!("unexpected input action {other}"),
            }
            let after = snapshot(&root, &step["after"]);
            assert_eq!(
                collector.data_bytes(),
                number(&after["data_bytes"]),
                "{name}"
            );
            assert_eq!(
                framer.emitted_bytes(),
                number(&after["data_bytes"]),
                "{name}"
            );
            assert_eq!(framer.frames(), number(&after["frame_count"]), "{name}");
            assert_eq!(
                framer.line_length_exceeded(),
                after["notes"]["data_line_length_exceeded"]
                    .as_bool()
                    .unwrap_or(false),
                "{name}"
            );
            if matches!(
                framer.phase(),
                DataFramingPhase::Receiving | DataFramingPhase::AwaitingReply
            ) && collector.phase() != DataPhase::MimeLimitRejected
            {
                // Null-vs-empty Source buffer pointers are outside this API.
                let pending = if after["current_data"].is_null() {
                    Vec::new()
                } else {
                    bytes(&root, &after["current_data"])
                };
                assert_eq!(framer.pending_bytes(), pending, "{name}");
                assert_eq!(
                    framer.wire_bytes(),
                    input_bytes
                        - if framer.phase() == DataFramingPhase::AwaitingReply {
                            pending.len() as u64
                        } else {
                            0
                        },
                    "{name}"
                );
            }
        }
        let expected: Vec<_> = array(&case["emitted_frames"])
            .iter()
            .map(|reference| bytes(&root, reference))
            .collect();
        assert_eq!(emitted, expected, "{name}");
        let expected_sink: Vec<_> = array(&case["transaction_sink_frames"])
            .iter()
            .map(|reference| bytes(&root, reference))
            .collect();
        assert_eq!(sink, expected_sink, "{name}");
        cases_compared += 1;
    }
    assert_eq!(cases_compared, 48);
}
