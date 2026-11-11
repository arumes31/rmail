//! Contracts of captured original JS modules, not Rust product-stream parity.
//! Body configuration is a declared three-value role; Connection, dispatcher,
//! SMTP acceptance, scanners and queue execution are outside both fixtures.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const STREAM: &[u8] = include_bytes!("fixtures/haraka208-message-stream.json");
const BODY: &[u8] = include_bytes!("fixtures/haraka144-message-body.json");
fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn array(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}
fn integer(value: &Value) -> usize {
    usize::try_from(value.as_u64().unwrap()).unwrap()
}

struct Reference {
    root: Value,
    bytes: Vec<Vec<u8>>,
    text: Vec<Option<String>>,
}
impl Reference {
    fn new(input: &[u8], byte_key: &str, text_key: &str) -> Self {
        let root: Value = serde_json::from_slice(input).unwrap();
        let bytes = array(&root[byte_key])
            .iter()
            .map(|entry| {
                assert_ne!(entry.get("hex").is_some(), entry.get("runs").is_some());
                let length = integer(&entry["length"]);
                let bytes = if let Some(hex) = entry["hex"].as_str() {
                    assert_eq!(hex.len(), length * 2);
                    (0..hex.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                        .collect::<Vec<_>>()
                } else {
                    let mut bytes = Vec::new();
                    for run in array(&entry["runs"]) {
                        assert_eq!(array(run).len(), 2);
                        let byte = u8::try_from(run[0].as_u64().unwrap()).unwrap();
                        let count = integer(&run[1]);
                        assert!(count > 0 && bytes.len() + count <= length);
                        bytes.resize(bytes.len() + count, byte);
                    }
                    bytes
                };
                assert_eq!(bytes.len(), length);
                if let Some(expected) = entry.get("sha256") {
                    assert_eq!(hash(&bytes), expected.as_str().unwrap());
                }
                bytes
            })
            .collect();
        let text = array(&root[text_key])
            .iter()
            .map(|entry| {
                let units: Vec<u16> = array(&entry["utf16"])
                    .iter()
                    .map(|unit| u16::try_from(unit.as_u64().unwrap()).unwrap())
                    .collect();
                let projection = String::from_utf16(&units).ok();
                assert_eq!(projection.as_deref(), entry["utf8"].as_str());
                if let Some(value) = &projection {
                    assert_eq!(value.encode_utf16().collect::<Vec<_>>(), units);
                }
                projection
            })
            .collect();
        Self { root, bytes, text }
    }
    fn stream() -> Self {
        Self::new(STREAM, "byte_table", "text_table")
    }
    fn body() -> Self {
        Self::new(BODY, "bytes", "texts")
    }
    fn bytes(&self, reference: &Value) -> &[u8] {
        &self.bytes[integer(&reference["byte_ref"])]
    }
    fn text(&self, reference: &Value) -> &str {
        self.text[integer(&reference["text_ref"])]
            .as_deref()
            .unwrap()
    }
    fn cases(&self) -> &[Value] {
        array(&self.root["cases"])
    }
    fn case(&self, name: &str) -> &Value {
        self.cases()
            .iter()
            .find(|case| {
                case["name"].as_str() == Some(name)
                    || (case.get("id").is_some() && self.text(&case["id"]) == name)
            })
            .unwrap()
    }
    fn joined(&self, references: &Value) -> Vec<u8> {
        array(references)
            .iter()
            .flat_map(|r| self.bytes(r).iter().copied())
            .collect()
    }
    fn validate_refs(&self, value: &Value) -> usize {
        match value {
            Value::Array(values) => values.iter().map(|v| self.validate_refs(v)).sum(),
            Value::Object(object) => {
                let mut count = 0;
                for (key, limit) in [
                    ("byte_ref", self.bytes.len()),
                    ("text_ref", self.text.len()),
                ] {
                    if let Some(value) = object.get(key) {
                        assert_eq!(object.len(), 1);
                        assert!(integer(value) < limit);
                        count += 1;
                    }
                }
                count
                    + object
                        .values()
                        .map(|v| self.validate_refs(v))
                        .sum::<usize>()
            }
            _ => 0,
        }
    }
}

#[test]
fn all_71_case_inputs_and_all_lossless_reference_graphs_are_preserved() {
    assert_eq!(
        hash(STREAM),
        "6af563d83cd516af5f3067b26c0a5bd59d0db4bb93c35c9503f388064aeab1f6"
    );
    assert_eq!(
        hash(BODY),
        "36ca0b8bc43dd2e888b9b5c30d249a1225d8cfd88756cd3c80e8c6673d5b2e2f"
    );
    let stream = Reference::stream();
    let body = Reference::body();
    assert_eq!((stream.cases().len(), body.cases().len()), (47, 24));
    assert_eq!((stream.bytes.len(), stream.text.len()), (108, 94));
    assert_eq!((body.bytes.len(), body.text.len()), (129, 77));
    assert_eq!(stream.validate_refs(&stream.root), 1594);
    assert_eq!(body.validate_refs(&body.root), 2804);
    assert_eq!(
        stream.root["input_cases_sha256"],
        "3779da8182e5ead2cf87fcd02171f17137d40b84d8e5ef74d65ccf2d54196faf"
    );
    assert_eq!(stream.root["input_byte_entries"], 56);
    assert_eq!(stream.root["input_text_entries"], 57);
    let mut stream_names = BTreeSet::new();
    for case in stream.cases() {
        assert!(stream_names.insert(case["name"].as_str().unwrap()));
        assert_eq!(stream.text(&case["input"]["name"]), case["name"]);
        assert_eq!(stream.text(&case["input"]["kind"]), case["scope"]);
        fn check_input_prefix(value: &Value) {
            if let Some(object) = value.as_object() {
                if let Some(reference) = object.get("byte_ref") {
                    assert!(integer(reference) < 56);
                }
                if let Some(reference) = object.get("text_ref") {
                    assert!(integer(reference) < 57);
                }
                for child in object.values() {
                    check_input_prefix(child);
                }
            } else if let Some(values) = value.as_array() {
                for child in values {
                    check_input_prefix(child);
                }
            }
        }
        check_input_prefix(&case["input"]);
    }
    let mut body_names = BTreeSet::new();
    for (case, declared) in body.cases().iter().zip(array(&body.root["declared_cases"])) {
        assert!(body_names.insert(body.text(&case["id"])));
        assert_eq!(body.text(&case["id"]), declared.as_str().unwrap());
        assert_eq!(case["id"], case["input"]["id"]);
        assert_eq!(
            array(&case["steps"]).len(),
            array(&case["input"]["lines"]).len()
        );
        for (step, input) in array(&case["steps"])
            .iter()
            .zip(array(&case["input"]["lines"]))
        {
            assert_eq!(step["wire"], *input);
        }
    }
    assert_eq!(
        stream
            .cases()
            .iter()
            .map(|c| array(&c["steps"]).len())
            .sum::<usize>(),
        139
    );
    assert_eq!(
        body.cases()
            .iter()
            .map(|c| array(&c["steps"]).len())
            .sum::<usize>(),
        157
    );
}

#[test]
fn actual_module_hashes_and_declared_roles_do_not_claim_connection_or_queue_execution() {
    let stream = Reference::stream();
    assert_eq!(
        stream.root["protocol"],
        "haraka208-message-stream-reference-v1"
    );
    assert_eq!(stream.root["runtime"]["node"], "v24.22.1");
    assert_eq!(
        stream.root["runtime"]["node_sha256"],
        "e32e2d16081cf644f88392934288086e7662529d0d43277c34f7aad2207cfafb"
    );
    assert_eq!(
        stream.root["runtime"]["process_executable_sha256"],
        "02bcda52c1a5dfc236f94d9e5255b4a0e26347d8a372a5223b650e31f291ce3c"
    );
    assert_eq!(stream.root["runtime"]["modules"], "137");
    assert_eq!(stream.root["runtime"]["napi"], "10");
    assert_eq!(
        stream.root["source"]["generator_sha256"],
        "b373bdd6b0c6357b57d83c53d9aaa11a06e19b5364760034900142ce37ad3571"
    );
    assert_eq!(stream.root["source"]["source_files_unmodified"], true);
    assert_eq!(array(&stream.root["source"]["files"]).len(), 6);
    assert_eq!(array(&stream.root["source"]["loaded_modules"]).len(), 4);
    for loaded in array(&stream.root["source"]["loaded_modules"]) {
        let pinned = array(&stream.root["source"]["files"])
            .iter()
            .find(|file| file["relative_path"] == loaded["relative_path"])
            .unwrap();
        assert_eq!(loaded["sha256"], pinned["sha256"]);
    }
    assert!(
        stream.root["scope"]
            .as_str()
            .unwrap()
            .contains("No Body/Header/Transaction/Connection/MIME/hooks/SMTP acceptance/queue")
    );
    assert!(
        stream.root["roles"]["headers"]
            .as_str()
            .unwrap()
            .contains("not a Header parser")
    );
    assert!(
        stream.root["roles"]["consumer"]
            .as_str()
            .unwrap()
            .contains("Actual Node Writable")
    );
    assert_eq!(stream.root["cleanup"]["files_remaining"], 0);
    assert_eq!(stream.root["cleanup"]["open_scratch_fds"], 0);
    assert_eq!(stream.root["cleanup"]["harness_removed_scratch"], true);

    let body = Reference::body();
    // Recorded fixture schema ID, kept from before the rmail rename.
    assert_eq!(body.root["schema"], "mailtron-message-body-reference-v1");
    assert_eq!(body.root["node"], "v24.22.1");
    assert_eq!(
        body.root["stage_manifest_sha256"],
        "cf0344ab4e5875d2cb35a6fee8999e3f981a17550ac83c72dbaf9d956289c284"
    );
    let manifest = array(&body.root["source_manifest"]);
    assert_eq!(manifest.len(), 113);
    assert_eq!(array(&body.root["executed_native_modules"]).len(), 63);
    assert_eq!(array(&body.root["executed_vm_modules"]).len(), 4);
    for category in ["executed_native_modules", "executed_vm_modules"] {
        for loaded in array(&body.root[category]) {
            let file = loaded["file"].as_str().unwrap();
            assert!(file.starts_with("haraka/") && !file.contains(".."));
            let pinned = manifest.iter().find(|entry| entry["file"] == file).unwrap();
            assert_eq!(loaded["sha256"], pinned["sha256"]);
            assert!(
                !file.contains("haraka-config/"),
                "configuration remains a declared role"
            );
        }
    }
    let addon = array(&body.root["executed_native_modules"])
        .iter()
        .find(|v| v["file"] == "haraka/node_modules/iconv/build/Release/iconv.node")
        .unwrap();
    assert_eq!(
        addon["sha256"],
        "3b3f7719e0544f85123b0864a48118e1a7434b285c525815ec034d45c0d46019"
    );
    assert_eq!(body.root["config_profile"]["mailparser.bufsize"], 65536);
    assert_eq!(
        body.root["config_profile"]["mailparser.max_mime_depth"],
        100
    );
    assert_eq!(
        body.root["config_profile"]["mailparser.attachment_max_buffered"],
        67108864
    );
    assert_eq!(
        body.root["config_requests"],
        serde_json::json!([
            "mailparser.attachment_max_buffered",
            "mailparser.bufsize",
            "mailparser.max_mime_depth"
        ])
    );
    assert_eq!(body.root["roles"]["queue"], "not executed");
    assert!(
        body.root["roles"]["connection"]
            .as_str()
            .unwrap()
            .starts_with("not executed")
    );
    assert!(
        body.root["roles"]["config"]
            .as_str()
            .unwrap()
            .contains("actual config module NOT executed")
    );
}

#[test]
fn all_stream_end_prefixes_spool_bytes_and_real_filesystem_failures_are_retained() {
    let reference = Reference::stream();
    let mut count = 0;
    for case in reference
        .cases()
        .iter()
        .filter(|c| c["scope"] == "message-stream")
    {
        count += 1;
        assert_eq!(case["header_reference_identity"], true);
        let wire = reference.joined(&case["input"]["lines"]);
        let mut position = 0;
        let inputs = array(&case["input"]["lines"]);
        let calls: Vec<_> = array(&case["steps"])
            .iter()
            .filter(|s| s["action"] == "add_line")
            .collect();
        assert_eq!(calls.len(), inputs.len());
        for (step, input) in calls.iter().zip(inputs) {
            assert_eq!(step["input"], *input);
            assert_eq!(integer(&step["before"]["bytes_read"]), position);
            position += reference.bytes(input).len();
            assert_eq!(integer(&step["after"]["bytes_read"]), position);
        }
        assert_eq!(integer(&case["after_end"]["bytes_read"]), wire.len());
        assert!(array(&case["cleanup"]["open_scratch_fds"]).is_empty());
        // Classify by predeclared input, never by the success of a source call.
        if case["input"].get("spool_failure").is_some() {
            assert_eq!(case["end"]["outcome"], "source-error");
            assert_eq!(case["end_callback_count"], 0);
            assert_eq!(
                reference.text(&case["end"]["error"]["code"]),
                reference.text(&case["input"]["spool_failure"])
            );
            assert!(array(&case["replays"]).is_empty());
        } else {
            assert_eq!(case["end"]["outcome"], "callback");
            assert_eq!(case["end_callback_count"], 1);
            assert!(array(&case["cleanup"]["source_destroy_remaining_files"]).is_empty());
            let events = array(&case["events"]);
            let callback = events
                .iter()
                .position(|e| e["event"] == "add_line_end.callback")
                .unwrap();
            let returned = events
                .iter()
                .position(|e| e["event"] == "add_line_end.return")
                .unwrap();
            let disk_input = (case["input"]["spool_after"] == 0 && !wire.is_empty())
                || ["threshold12-final-emission-13", "chunk64k-spool-threshold"]
                    .contains(&case["name"].as_str().unwrap());
            assert_eq!(case["spool_after_end"]["present"], disk_input);
            assert_eq!(callback > returned, disk_input);
            if disk_input {
                assert_eq!(reference.bytes(&case["spool_after_end"]["bytes"]), wire);
            }
            for replay in array(&case["replays"]) {
                assert_eq!(
                    reference.joined(&replay["chunks"]),
                    reference.bytes(&replay["bytes"])
                );
            }
        }
    }
    assert_eq!(count, 23);
    let collision = reference.case("failed-spool-EEXIST");
    assert_eq!(
        reference.bytes(&collision["spool_after_end"]["bytes"]),
        b"owned-collision-sentinel"
    );
    assert_eq!(
        array(&collision["cleanup"]["source_destroy_remaining_files"]).len(),
        1
    );
    assert_eq!(
        reference.case("failed-spool-ENOENT")["spool_after_end"]["present"],
        false
    );
}

#[test]
fn ram_and_disk_replay_options_live_headers_and_sequential_pipes_agree_bytewise() {
    let reference = Reference::stream();
    for suffix in [
        "all-pipe-options",
        "live-header-array",
        "unterminated-body",
        "pipe-before-end",
        "concurrent-pipe-error",
        "headers-only-skip",
        "synchronous-get-data-repipe",
    ] {
        let ram = reference.case(&format!("ram-{suffix}"));
        let disk = reference.case(&format!("disk-{suffix}"));
        assert_eq!(ram["input"]["pipes"], disk["input"]["pipes"]);
        assert_eq!(array(&ram["replays"]).len(), array(&disk["replays"]).len());
        for (a, b) in array(&ram["replays"]).iter().zip(array(&disk["replays"])) {
            assert_eq!(a["options"], b["options"]);
            assert_eq!(reference.bytes(&a["bytes"]), reference.bytes(&b["bytes"]));
        }
        if suffix == "concurrent-pipe-error" {
            for case in [ram, disk] {
                let call = array(&case["steps"])
                    .iter()
                    .find(|s| s["action"] == "concurrent-pipe")
                    .unwrap();
                assert_eq!(call["outcome"], "throw");
                assert_eq!(
                    reference.text(&call["error"]["message"]),
                    "Cannot pipe while currently piping"
                );
            }
        }
        if suffix == "synchronous-get-data-repipe" {
            let outputs = |case: &Value| {
                array(&case["events"])
                    .iter()
                    .filter(|e| {
                        e["event"]
                            .as_str()
                            .unwrap()
                            .starts_with("get_data.callback")
                    })
                    .map(|e| reference.bytes(&e["bytes"]).to_vec())
                    .collect::<Vec<_>>()
            };
            assert_eq!(outputs(ram).len(), 2);
            assert_eq!(outputs(ram), outputs(disk));
            assert_eq!(outputs(ram)[0], outputs(ram)[1]);
        }
    }
    let live = reference.case("ram-live-header-array");
    assert_eq!(
        reference.bytes(&live["replays"][0]["bytes"]),
        "X-Live: before\r\n.Dot: ä\r\n\r\n.dot\r\nlast\r\n".as_bytes()
    );
    assert_eq!(
        reference.bytes(&live["replays"][2]["bytes"]),
        b"X-Live: after\r\n\r\n.dot\r\nlast\r\n"
    );
    let options = &reference.case("ram-all-pipe-options")["replays"];
    assert_eq!(
        reference.bytes(&options[1]["bytes"]),
        reference.bytes(&options[2]["bytes"])
    );
    assert_eq!(
        reference.bytes(&options[0]["bytes"]),
        reference.bytes(&options[3]["bytes"])
    );
    assert!(reference.bytes(&options[4]["bytes"]).ends_with(b".\r\n"));
}

#[test]
fn actual_chunk_emitter_skipper_and_transformer_boundaries_retain_every_byte() {
    let reference = Reference::stream();
    for scope in ["chunk-emitter", "header-skipper", "line-transformer"] {
        let cases: Vec<_> = reference
            .cases()
            .iter()
            .filter(|c| c["scope"] == scope)
            .collect();
        assert_eq!(cases.len(), 8);
        for case in cases {
            assert_eq!(
                array(&case["steps"]).len(),
                array(&case["input"]["chunks"]).len()
            );
            if scope == "chunk-emitter" {
                let emitted: Vec<u8> = array(&case["events"])
                    .iter()
                    .filter(|e| e["event"] == "data")
                    .flat_map(|e| reference.bytes(&e["bytes"]).iter().copied())
                    .collect();
                assert_eq!(emitted, reference.joined(&case["input"]["chunks"]));
                assert_eq!(case["second_end_returned"], false);
                assert_eq!(case["final"]["pos"], 0);
                assert_eq!(case["final"]["bufs_size"], 0);
            } else {
                assert_eq!(
                    reference.joined(&case["chunks"]),
                    reference.bytes(&case["output"])
                );
            }
        }
    }
    for name in ["whole-crlf", "bytewise-crlf"] {
        assert_eq!(
            reference.bytes(&reference.case(name)["output"]),
            b"body\r\n"
        );
    }
    for name in [
        "headers-only",
        "unterminated-header",
        "header-size-1048575",
        "header-size-1048576",
    ] {
        assert_eq!(reference.case(name)["end"]["outcome"], "end");
        assert!(reference.bytes(&reference.case(name)["output"]).is_empty());
    }
    let above = reference.case("header-size-1048577");
    assert_eq!(above["end"]["outcome"], "source-error");
    assert_eq!(
        reference.text(&above["end"]["error"]["message"]),
        "Header size limit exceeded"
    );
    assert_eq!(
        reference.bytes(&reference.case("default-whole")["output"]),
        reference.bytes(&reference.case("default-bytewise")["output"])
    );
    assert_eq!(
        reference.bytes(&reference.case("default-whole")["output"]),
        b".dot\r\n.\r\n.unterminated"
    );
    assert_eq!(
        reference.bytes(&reference.case("ending-dot")["output"]),
        b"..dot\r\n.\r\n..unterminated.\r\n"
    );
    assert_eq!(
        reference.bytes(&reference.case("empty-clamd")["output"]),
        [0, 0, 0, 0]
    );
}

#[test]
fn all_actual_transaction_steps_preserve_header_identity_counter_prefix_and_end() {
    let reference = Reference::body();
    for case in reference.cases() {
        let mut prior = None;
        let mut step_events = Vec::new();
        for step in array(&case["steps"]) {
            if let Some(previous) = prior {
                assert_eq!(&step["before"], previous);
            }
            assert_eq!(step["before"]["shared_header_array"], true);
            assert_eq!(step["after"]["shared_header_array"], true);
            assert!(
                integer(&step["after"]["mime_count"]) >= integer(&step["before"]["mime_count"])
            );
            assert!(
                integer(&step["after"]["stream_bytes"]) >= integer(&step["before"]["stream_bytes"])
            );
            assert!(step["error"].is_null());
            step_events.extend_from_slice(array(&step["events"]));
            prior = Some(&step["after"]);
        }
        assert!(array(&case["events"]).starts_with(&step_events));
        assert_eq!(case["end"]["callbackCount"], 1);
        assert_eq!(
            case["end"]["callbackWasSynchronous"], true,
            "this Body capture uses explicit RAM profile"
        );
        assert!(case["end"]["error"].is_null());
        assert_eq!(case["end"]["atEnd"]["shared_header_array"], true);
        assert_eq!(case["end"]["afterMutations"]["shared_header_array"], true);
        if reference.text(&case["id"]) == "discard-data" {
            assert!(array(&case["replays"]).is_empty());
            assert_eq!(case["end"]["atEnd"]["stream_bytes"], 0);
        } else {
            assert_eq!(array(&case["replays"]).len(), 3);
        }
    }
}

#[test]
fn actual_body_mime_timing_disabled_parser_depth_zero_and_attachments_are_distinct() {
    let reference = Reference::body();
    for (name, expected) in [
        ("parse-off-multipart", 0),
        ("parse-on-multipart", 2),
        ("nested-multipart", 2),
        ("depth-zero-event-before-stop", 1),
        ("depth-one", 2),
        ("discard-data", 2),
    ] {
        assert_eq!(reference.case(name)["end"]["atEnd"]["mime_count"], expected);
    }
    let changes = |name| {
        array(&reference.case(name)["steps"])
            .iter()
            .enumerate()
            .filter(|(_, s)| s["before"]["mime_count"] != s["after"]["mime_count"])
            .map(|(i, s)| {
                (
                    i,
                    integer(&s["before"]["mime_count"]),
                    integer(&s["after"]["mime_count"]),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(changes("parse-on-multipart"), [(5, 0, 1), (9, 1, 2)]);
    assert_eq!(changes("parse-off-multipart"), []);
    assert_eq!(changes("depth-zero-event-before-stop"), [(2, 0, 1)]);
    let multipart = reference.case("parse-on-multipart");
    assert_eq!(
        reference.bytes(&multipart["steps"][4]["wire"]),
        b"--abcXYZ\r\n"
    );
    assert_eq!(multipart["steps"][4]["after"]["mime_count"], 0);
    assert_eq!(
        reference.bytes(&multipart["steps"][5]["wire"]),
        b"--abc\r\n"
    );
    for name in ["binary-attachment", "attachment-base64-split"] {
        let case = reference.case(name);
        let kinds: Vec<_> = array(&case["events"])
            .iter()
            .map(|e| reference.text(&e["kind"]))
            .collect();
        assert_eq!(
            kinds,
            ["attachment_start", "attachment_data", "attachment_end"]
        );
        let expected: &[u8] = if name == "binary-attachment" {
            &[0, 255, 128, 10]
        } else {
            // Preserve the actual split-base64 source result, including its
            // surprising chunk-sensitive value; do not substitute whole-input
            // base64 decoding for the installed AttachmentStream behavior.
            &[0, 16, 47, 240]
        };
        assert_eq!(reference.bytes(&case["events"][1]["data"]), expected);
    }
}

#[test]
fn recovery_alias_mutation_buffered_body_and_live_header_replay_are_source_evidence() {
    let reference = Reference::body();
    let raw = reference.case("parse-off-plain");
    assert!(
        array(&raw["steps"])
            .iter()
            .all(|s| s["wire"] == s["input_after_call"])
    );
    let parsed = reference.case("parse-on-plain");
    assert_eq!(reference.bytes(&parsed["steps"][3]["wire"]), b"..dot\r\n");
    assert_eq!(
        reference.bytes(&parsed["steps"][3]["input_after_call"]),
        b"..dot\n\n"
    );
    assert_eq!(
        reference.bytes(&parsed["replays"][0]["data"]),
        b"From: sender@example.test\r\nSubject: test\r\n\r\n.dot\r\nsingle\r\nbody\r\n"
    );
    let recovery = reference.case("recovery-first-invalid");
    assert_eq!(
        reference.text(&recovery["end"]["atEnd"]["header_lines"][0]),
        "not-header\n"
    );
    assert_eq!(
        reference.bytes(&recovery["replays"][0]["data"]),
        b"not-header\r\n\r\nsecond-body\r\n.dot\r\n"
    );
    for name in ["banner-text-buffer-until-end", "filter-buffer-until-end"] {
        let case = reference.case(name);
        let last = array(&case["steps"]).last().unwrap();
        assert_eq!(
            last["before"]["stream_bytes"],
            last["after"]["stream_bytes"]
        );
        assert!(
            integer(&case["end"]["atEnd"]["stream_bytes"])
                > integer(&last["after"]["stream_bytes"])
        );
    }
    let mutated = reference.case("headers-mutated-after-end");
    assert_ne!(
        mutated["end"]["atEnd"]["header_list"],
        mutated["end"]["afterMutations"]["header_list"]
    );
    assert_eq!(
        reference.bytes(&mutated["replays"][0]["data"]),
        b"From: sender@example.test\r\nX-After-End: later\r\n\r\n.dot\r\nsingle\r\nbody\r\n"
    );
}
