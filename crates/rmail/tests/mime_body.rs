//! Original full Transaction/Body cases, not a complete SMTP/queue proof.
use rmail::mime_body::{BodyError, BodyFactory, BodyLimits, BodyProfile};
use serde_json::Value;
use sha2::{Digest, Sha256};

const SOURCE: &[u8] = include_bytes!("fixtures/haraka144-message-body.json");
fn reference() -> Value {
    assert_eq!(
        Sha256::digest(SOURCE)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        "36ca0b8bc43dd2e888b9b5c30d249a1225d8cfd88756cd3c80e8c6673d5b2e2f"
    );
    serde_json::from_slice(SOURCE).unwrap()
}

#[test]
fn body_factory_profile_limits_and_errors_are_explicit_types() {
    let _: Option<BodyFactory> = None;
    let _: Option<BodyProfile> = None;
    let _: Option<BodyLimits> = None;
    let _: Option<BodyError> = None;
    let root = reference();
    // Recorded fixture schema ID, kept from before the rmail rename.
    assert_eq!(root["schema"], "mailtron-message-body-reference-v1");
    assert_eq!(root["case_count"], 24);
    assert_eq!(root["cases"].as_array().unwrap().len(), 24);
    assert_eq!(root["roles"]["queue"], "not executed");
    assert!(
        root["roles"]["connection"]
            .as_str()
            .unwrap()
            .starts_with("not executed")
    );
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use rmail::{
        data_headers::{
            DataCollectionProfile, DataCollectorLimits, DataCounterCoverage, DataPhase,
        },
        header_address::HeaderLimits,
        header_decode::{HeaderDecodeFactory, HeaderDecodeLimits, HeaderPlacement},
        message_stream::{
            LineEndings, MessageStreamProfile, ReplayOptions, SpoolService, StreamLimits,
        },
        mime_body::{
            BodyEvent, BodyFilter, BodyFilterInput, BodyState, BodyTree, FilterDecision,
            FilterOutput,
        },
        smtp_input::BufferEncoding,
        submission::{SenderInputSettings, SenderMessageInput, SenderStreamSettings},
    };
    use rmail_config::{SmtpAddressProfile, SmtpInputProfile};
    use std::sync::Arc;

    fn array(value: &Value) -> &[Value] {
        value.as_array().unwrap()
    }
    fn index(value: &Value) -> usize {
        usize::try_from(value.as_u64().unwrap()).unwrap()
    }
    fn units(root: &Value, reference: &Value) -> Vec<u16> {
        let text = &root["texts"][index(&reference["text_ref"])];
        let units: Vec<u16> = array(&text["utf16"])
            .iter()
            .map(|v| u16::try_from(v.as_u64().unwrap()).unwrap())
            .collect();
        assert_eq!(
            String::from_utf16(&units).ok().as_deref(),
            text["utf8"].as_str()
        );
        units
    }
    fn text(root: &Value, reference: &Value) -> String {
        String::from_utf16(&units(root, reference)).unwrap()
    }
    fn bytes(root: &Value, reference: &Value) -> Vec<u8> {
        let descriptor = &root["bytes"][index(&reference["byte_ref"])];
        let hex = descriptor["hex"].as_str().unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(bytes.len(), index(&descriptor["length"]));
        bytes
    }

    fn body_state(state: BodyState) -> &'static str {
        match state {
            BodyState::Start => "start",
            BodyState::Headers => "headers",
            BodyState::Body => "body",
            BodyState::MultipartPreamble => "multipart_preamble",
            BodyState::Child => "child",
            BodyState::Attachment => "attachment",
            BodyState::End => "end",
        }
    }
    fn assert_part(root: &Value, tree: &BodyTree, id: usize, expected: &Value) {
        let actual = tree
            .part(id)
            .expect("every captured child has a real bounded part");
        assert_eq!(body_state(actual.state), text(root, &expected["state"]));
        assert_eq!(actual.body_text, units(root, &expected["bodytext"]));
        let encoding =
            (!expected["body_encoding"].is_null()).then(|| units(root, &expected["body_encoding"]));
        let content_type = (!expected["ct"].is_null()).then(|| units(root, &expected["ct"]));
        assert_eq!(actual.body_encoding, encoding.as_deref());
        assert_eq!(actual.content_type, content_type.as_deref());
        assert_eq!(actual.children.len(), array(&expected["children"]).len());
        for (&child, expected) in actual.children.iter().zip(array(&expected["children"])) {
            assert_part(root, tree, child, expected);
        }
    }
    fn assert_snapshot(root: &Value, input: &SenderMessageInput, expected: &Value) {
        let headers = input.headers();
        assert_eq!(
            input.body_metadata().map_or(0, BodyTree::mime_count),
            expected["mime_count"].as_u64().unwrap()
        );
        assert_eq!(headers.header_position(), index(&expected["header_pos"]));
        assert_eq!(
            headers.separator_found(),
            expected["found_hb_sep"].as_bool().unwrap()
        );
        assert_eq!(
            input.body_enabled(),
            expected["parse_body"].as_bool().unwrap()
        );
        let captured: Vec<_> = array(&expected["header_lines"])
            .iter()
            .map(|v| text(root, v))
            .collect();
        let raw: Vec<_> = array(&expected["header_list"])
            .iter()
            .map(|v| text(root, v))
            .collect();
        assert_eq!(headers.header_lines(), captured);
        assert_eq!(headers.raw_headers().header_list(), raw);
        let stream = input
            .stream_metadata()
            .expect("same owner retains its concrete stream");
        assert_eq!(
            stream.bytes_read(),
            expected["stream_bytes"].as_u64().unwrap()
        );
        let state = if stream.index().iter().any(|entry| entry.key == "body") {
            2
        } else {
            1
        };
        assert_eq!(expected["stream_state"], state);
        // Source's shared JS-array identity has a different Rust representation:
        // one private collector supplies current raw headers to every replay.
        assert_eq!(expected["shared_header_array"], true);
        match input.body_metadata() {
            Some(tree) => {
                assert!(!expected["body"].is_null());
                assert_part(root, tree, tree.root(), &expected["body"]);
            }
            None => assert!(expected["body"].is_null()),
        }
    }
    fn assert_events(
        root: &Value,
        tree: Option<&BodyTree>,
        actual: Vec<BodyEvent>,
        expected: &[Value],
        active: &mut Option<usize>,
    ) {
        assert_eq!(actual.len(), expected.len());
        for (actual, expected) in actual.into_iter().zip(expected) {
            let part = match &actual {
                BodyEvent::AttachmentStart { part, .. }
                | BodyEvent::AttachmentData { part, .. }
                | BodyEvent::AttachmentEnd { part }
                | BodyEvent::AttachmentError { part } => *part,
            };
            assert!(
                tree.expect("an attachment event has a real body tree")
                    .part(part)
                    .is_some()
            );
            let kind = text(root, &expected["kind"]);
            match actual {
                BodyEvent::AttachmentStart {
                    part,
                    content_type,
                    filename,
                    state,
                } => {
                    assert_eq!(kind, "attachment_start");
                    assert_eq!(content_type, units(root, &expected["ct"]));
                    assert_eq!(filename, units(root, &expected["filename"]));
                    assert_eq!(body_state(state), text(root, &expected["state"]));
                    assert_eq!(
                        state,
                        BodyState::Start,
                        "Start is emitted before assigning Attachment state"
                    );
                    *active = Some(part);
                }
                BodyEvent::AttachmentData { part, data } => {
                    assert_eq!(kind, "attachment_data");
                    assert_eq!(*active, Some(part));
                    assert_eq!(data, bytes(root, &expected["data"]));
                }
                BodyEvent::AttachmentEnd { part } => {
                    assert_eq!(kind, "attachment_end");
                    assert_eq!(*active, Some(part));
                }
                BodyEvent::AttachmentError { .. } => {
                    panic!("these frozen source cases have no attachment error event")
                }
            }
        }
    }
    struct SourceAppendFilter;
    impl BodyFilter for SourceAppendFilter {
        fn apply(
            &self,
            input: BodyFilterInput<'_>,
            output: &mut FilterOutput,
        ) -> Result<FilterDecision, BodyError> {
            // Captured CT values are well-formed strings; this is the concrete
            // trusted text/plain fixture callback, not a generic JS callback VM.
            let content_type =
                String::from_utf16(input.content_type).expect("captured content type");
            if !content_type.to_lowercase().trim().starts_with("text/plain") {
                return Ok(FilterDecision::Keep);
            }
            output.write(input.body)?;
            output.write(b"FILTER\n")?;
            Ok(FilterDecision::Replace)
        }
    }
    fn settings(case: &Value) -> SenderInputSettings {
        SenderInputSettings {
            mail: SmtpInputProfile {
                rfc1869_strict: true,
                address_profile: SmtpAddressProfile::Strict,
                max_message_bytes: 0,
                max_command_bytes: 65536,
            },
            data: DataCollectionProfile {
                transaction_encoding: BufferEncoding::Utf8,
                source_max_header_lines: Some(case["input"]["maxHeaders"].as_u64().unwrap_or(1000)),
                max_message_bytes: None,
                max_mime_parts: 1000,
            },
            collection: DataCollectorLimits::default(),
            decoding: HeaderDecodeLimits::default(),
        }
    }
    fn replay_options(root: &Value, options: &Value) -> ReplayOptions {
        ReplayOptions {
            line_endings: if let Some(value) = options.get("line_endings") {
                assert_eq!(text(root, value), "\n");
                LineEndings::Lf
            } else {
                LineEndings::CrLf
            },
            dot_stuffed: options["dot_stuffed"].as_bool(),
            dot_stuffing: options["dot_stuffing"].as_bool(),
            ending_dot: options["ending_dot"].as_bool().unwrap_or(false),
            clamd_style: options["clamd_style"].as_bool().unwrap_or(false),
            skip_headers: options["skip_headers"].as_bool().unwrap_or(false),
        }
    }

    #[tokio::test]
    async fn all_24_original_transaction_inputs_match_full_body_state_events_and_replays() {
        let root = reference();
        let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
        let body = BodyFactory::new(
            Arc::clone(&headers),
            BodyProfile {
                buffer_bytes: 65536,
                max_mime_depth: 100,
                attachment_max_buffered: 67108864,
            },
            BodyLimits::default(),
        )
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
        let mut count = 0;
        let mut on = 0;
        let mut off = 0;
        for case in array(&root["cases"]) {
            count += 1;
            let name = text(&root, &case["id"]);
            eprintln!("Source Transaction case: {name}");
            let mut input = SenderMessageInput::from_mail_command_with_body(
                &body,
                "FROM:<a@example.invalid>",
                true,
                settings(case),
                SenderStreamSettings {
                    service: &service,
                    uuid: &name,
                    profile: MessageStreamProfile { spool_after: None },
                    limits: StreamLimits::default(),
                },
            )
            .await
            .unwrap();
            match case["input"]
                .get("mode")
                .map(|value| text(&root, value))
                .as_deref()
            {
                Some("attachments") => {
                    on += 1;
                    input.enable_attachment_events().unwrap();
                }
                Some("banner") => {
                    on += 1;
                    input
                        .set_body_banner(
                            &"BANNER".encode_utf16().collect::<Vec<_>>(),
                            Some(&"<b>BANNER</b>".encode_utf16().collect::<Vec<_>>()),
                        )
                        .unwrap();
                }
                Some("filter") => {
                    on += 1;
                    input.add_body_filter(Arc::new(SourceAppendFilter)).unwrap();
                }
                None => off += 1,
                Some(other) => panic!("undeclared source activation {other}"),
            }
            if let Some(depth) = case["input"].get("maxDepth") {
                input
                    .set_body_depth_override(Some(u32::try_from(depth.as_u64().unwrap()).unwrap()))
                    .unwrap();
                input.ensure_body().unwrap();
            }
            input
                .set_discard_data(case["input"]["discard"].as_bool().unwrap_or(false))
                .unwrap();
            let mut event_cursor = 0;
            let mut active_attachment = None;
            for (step_index, step) in array(&case["steps"]).iter().enumerate() {
                eprintln!("Source Transaction step: {step_index}");
                assert_snapshot(&root, &input, &step["before"]);
                assert!(step["error"].is_null());
                // This reference entry deliberately accepts the Source's direct
                // LF transaction case. No TCP acceptance or fake Dot/354 occurs.
                let mut original = bytes(&root, &step["wire"]);
                input
                    .observe_declared_transaction_line(&mut original)
                    .await
                    .unwrap();
                assert_eq!(
                    original,
                    bytes(&root, &step["input_after_call"]),
                    "actual direct Buffer alias mutation in {name}"
                );
                assert_eq!(input.headers().phase(), DataPhase::ReferenceReceiving);
                assert_eq!(
                    input.headers().data_counter_coverage(),
                    DataCounterCoverage::PrefixOnly
                );
                assert!(input.headers().header_completion().is_none());
                assert_snapshot(&root, &input, &step["after"]);
                let expected = array(&step["events"]);
                let actual_events = input.drain_body_events();
                assert_events(
                    &root,
                    input.body_metadata(),
                    actual_events,
                    expected,
                    &mut active_attachment,
                );
                assert_eq!(
                    &array(&case["events"])[event_cursor..event_cursor + expected.len()],
                    expected
                );
                event_cursor += expected.len();
            }
            input.finish_declared_transaction().await.unwrap();
            assert_eq!(input.headers().phase(), DataPhase::ReferenceFinished);
            assert_eq!(
                input.headers().data_counter_coverage(),
                DataCounterCoverage::PrefixOnly
            );
            assert!(input.headers().header_completion().is_none());
            assert!(
                input.sender_candidate(HeaderLimits::default()).is_err(),
                "reference transport never supplies a canonical header proof"
            );
            assert_snapshot(&root, &input, &case["end"]["atEnd"]);
            let actual_events = input.drain_body_events();
            assert_events(
                &root,
                input.body_metadata(),
                actual_events,
                &array(&case["events"])[event_cursor..],
                &mut active_attachment,
            );
            // Callback synchronicity belongs to captured JS observations, not
            // a forged Rust protocol callback or complete SMTP transaction.
            assert_eq!(case["end"]["callbackCount"], 1);
            assert_eq!(case["end"]["callbackWasSynchronous"], true);
            assert!(case["end"]["error"].is_null());
            if case["input"]["mutate"].as_bool() == Some(true) {
                input.remove_header("Subject").unwrap();
                input
                    .add_header("X-After-End", "later", HeaderPlacement::Append)
                    .await
                    .unwrap();
            }
            assert_snapshot(&root, &input, &case["end"]["afterMutations"]);
            for replay in array(&case["replays"]) {
                let mut output = Vec::new();
                let summary = input
                    .replay_stream_to(replay_options(&root, &replay["options"]), &mut output)
                    .await
                    .unwrap();
                assert_eq!(summary.bytes_written, output.len() as u64);
                assert_eq!(
                    output,
                    bytes(&root, &replay["data"]),
                    "full body replay case {name}"
                );
            }
            if case["input"]["discard"].as_bool() == Some(true) {
                assert!(array(&case["replays"]).is_empty());
                assert!(
                    input
                        .replay_stream_to(ReplayOptions::default(), &mut Vec::new())
                        .await
                        .is_err()
                );
            }
            input.close_stream().await.unwrap();
            input.close().await.unwrap();
            assert_eq!(service.active_files(), 0);
        }
        assert_eq!((count, on, off), (24, 20, 4));
        service.shutdown().await.unwrap();
        drop(body);
        headers.close().await.unwrap();
        assert!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .next()
                .is_none()
        );
    }
}
