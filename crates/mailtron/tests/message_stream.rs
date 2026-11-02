//! Bounded Rust primitives and actual spool files against the original oracle.
//! No Header/Body/Connection or SMTP/queue acceptance is implied. Source's
//! pre-end/concurrent pipe cases are compared for their resulting replay bytes;
//! its callback scheduling/concurrent-pipe exception is separate source evidence.
use mailtron::message_stream::{
    ChunkEmitter, HeaderSkipper, LineEndings, LineTransformer, MessageStream, MessageStreamProfile,
    ReplayOptions, SpoolService, StreamError, StreamLimits, TransformLimits, TransformOptions,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{future::Future, task::Poll, time::Duration};

const ORACLE: &[u8] = include_bytes!("fixtures/haraka208-message-stream.json");
fn oracle() -> Value {
    assert_eq!(
        Sha256::digest(ORACLE)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        "6af563d83cd516af5f3067b26c0a5bd59d0db4bb93c35c9503f388064aeab1f6"
    );
    serde_json::from_slice(ORACLE).unwrap()
}
fn array(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}
fn integer(value: &Value) -> usize {
    usize::try_from(value.as_u64().unwrap()).unwrap()
}
fn text<'a>(root: &'a Value, reference: &Value) -> &'a str {
    root["text_table"][integer(&reference["text_ref"])]["utf8"]
        .as_str()
        .unwrap()
}
fn bytes(root: &Value, reference: &Value) -> Vec<u8> {
    let descriptor = &root["byte_table"][integer(&reference["byte_ref"])];
    let mut bytes = Vec::new();
    if let Some(hex) = descriptor["hex"].as_str() {
        for i in (0..hex.len()).step_by(2) {
            bytes.push(u8::from_str_radix(&hex[i..i + 2], 16).unwrap());
        }
    } else {
        for run in array(&descriptor["runs"]) {
            bytes.resize(
                bytes.len() + integer(&run[1]),
                u8::try_from(integer(&run[0])).unwrap(),
            );
        }
    }
    assert_eq!(bytes.len(), integer(&descriptor["length"]));
    bytes
}
fn expected_events(root: &Value, case: &Value) -> Vec<Vec<u8>> {
    array(&case["events"])
        .iter()
        .filter(|e| e["event"] == "data")
        .map(|event| bytes(root, &event["bytes"]))
        .collect()
}
fn endings(root: &Value, value: Option<&Value>) -> LineEndings {
    match value.map(|v| text(root, v)) {
        None | Some("\r\n") => LineEndings::CrLf,
        Some("\n") => LineEndings::Lf,
        Some(other) => panic!("undeclared reference line endings {other:?}"),
    }
}
fn transform_options(root: &Value, options: &Value) -> TransformOptions {
    TransformOptions {
        line_endings: endings(root, options.get("lineEndings")),
        dot_stuffed: options["dotStuffed"].as_bool().unwrap_or(true),
        ending_dot: options["endingDot"].as_bool().unwrap_or(false),
        clamd_style: options["clamdStyle"].as_bool().unwrap_or(false),
    }
}
fn replay_options(root: &Value, options: &Value) -> ReplayOptions {
    ReplayOptions {
        line_endings: endings(root, options.get("line_endings")),
        dot_stuffed: options["dot_stuffed"].as_bool(),
        dot_stuffing: options["dot_stuffing"].as_bool(),
        ending_dot: options["ending_dot"].as_bool().unwrap_or(false),
        clamd_style: options["clamd_style"].as_bool().unwrap_or(false),
        skip_headers: options["skip_headers"].as_bool().unwrap_or(false),
    }
}

#[test]
fn message_primitives_have_explicit_bounded_typed_constructors() {
    let _: fn(usize, TransformLimits) -> Result<ChunkEmitter, StreamError> = ChunkEmitter::new;
    let _: fn(TransformLimits) -> Result<HeaderSkipper, StreamError> = HeaderSkipper::new;
    let _: fn(TransformOptions, TransformLimits) -> Result<LineTransformer, StreamError> =
        LineTransformer::new;
    let _: Option<LineEndings> = None;
    let _ = TransformLimits::default();
}

#[test]
fn all_eight_actual_chunk_emitter_cases_match_exact_emission_boundaries() {
    let root = oracle();
    let cases: Vec<_> = array(&root["cases"])
        .iter()
        .filter(|c| text(&root, &c["input"]["kind"]) == "chunk-emitter")
        .collect();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let mut emitter = ChunkEmitter::new(
            integer(&case["input"]["buffer_size"]),
            TransformLimits::default(),
        )
        .unwrap();
        let mut actual = Vec::new();
        for input in array(&case["input"]["chunks"]) {
            actual.extend(emitter.feed(&bytes(&root, input)).unwrap());
        }
        actual.extend(emitter.finish().unwrap());
        assert_eq!(actual, expected_events(&root, case), "{}", case["name"]);
        assert!(emitter.finish().unwrap().is_empty());
        // Source end() resets storage; it is not a terminal Transform finish.
        emitter.feed(b"ab").unwrap();
        assert_eq!(emitter.finish().unwrap(), [b"ab".to_vec()]);
    }
}

#[test]
fn all_eight_actual_header_skipper_cases_preserve_body_or_original_size_error() {
    let root = oracle();
    let cases: Vec<_> = array(&root["cases"])
        .iter()
        .filter(|c| text(&root, &c["input"]["kind"]) == "header-skipper")
        .collect();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let mut skipper = HeaderSkipper::new(TransformLimits::default()).unwrap();
        let mut output = Vec::new();
        let mut failure = None;
        for input in array(&case["input"]["chunks"]) {
            match skipper.feed(&bytes(&root, input)) {
                Ok(chunk) => output.extend(chunk),
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
        }
        if let Some(error) = failure {
            assert!(matches!(error, StreamError::HeaderSize));
            assert_eq!(case["end"]["outcome"], "source-error");
        } else {
            output.extend(skipper.finish().unwrap());
            assert_eq!(case["end"]["outcome"], "end");
        }
        assert_eq!(output, bytes(&root, &case["output"]), "{}", case["name"]);
    }
}

#[test]
fn all_eight_actual_line_transformer_cases_match_bytes_and_emitted_segments() {
    let root = oracle();
    let cases: Vec<_> = array(&root["cases"])
        .iter()
        .filter(|c| text(&root, &c["input"]["kind"]) == "line-transformer")
        .collect();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let mut transformer = LineTransformer::new(
            transform_options(&root, &case["input"]["options"]),
            TransformLimits::default(),
        )
        .unwrap();
        let mut chunks = Vec::new();
        for input in array(&case["input"]["chunks"]) {
            chunks.extend(transformer.feed(&bytes(&root, input)).unwrap());
        }
        chunks.extend(transformer.finish().unwrap());
        let expected: Vec<_> = array(&case["chunks"])
            .iter()
            .map(|r| bytes(&root, r))
            .collect();
        assert_eq!(chunks, expected, "{}", case["name"]);
        assert_eq!(chunks.concat(), bytes(&root, &case["output"]));
        assert!(transformer.feed(b"x\n").is_err());
        assert!(transformer.finish().is_err());
    }
}

#[test]
fn primitives_enforce_lifetime_budgets_and_terminal_transform_states() {
    let tiny = TransformLimits {
        work_units: 1,
        ..TransformLimits::default()
    };
    let mut chunk = ChunkEmitter::new(4, tiny).unwrap();
    assert!(matches!(
        chunk.feed(b"sixteen-bytes!!!"),
        Err(StreamError::Resource)
    ));
    assert!(chunk.finish().is_err());
    let mut header = HeaderSkipper::new(tiny).unwrap();
    assert!(matches!(
        header.feed(b"X: sixteen bytes\n"),
        Err(StreamError::Resource)
    ));
    assert!(header.finish().is_err());
    let mut line = LineTransformer::new(TransformOptions::default(), tiny).unwrap();
    assert!(matches!(
        line.feed(b"sixteen-bytes!!!\n"),
        Err(StreamError::Resource)
    ));
    assert!(line.finish().is_err());

    let mut chunk = ChunkEmitter::new(
        4,
        TransformLimits {
            max_input_bytes: 3,
            ..TransformLimits::default()
        },
    )
    .unwrap();
    chunk.feed(b"ab").unwrap();
    assert_eq!(chunk.finish().unwrap(), [b"ab".to_vec()]);
    assert!(
        matches!(chunk.feed(b"cd"), Err(StreamError::Resource)),
        "finish must not reset the lifetime input budget"
    );
    let mut header = HeaderSkipper::new(TransformLimits::default()).unwrap();
    assert_eq!(header.feed(b"X: v\r\n\r\nbody").unwrap(), b"body");
    assert!(header.finish().unwrap().is_empty());
    assert!(header.feed(b"more").is_err());
    assert!(header.finish().is_err());
}

async fn replay(stream: &mut MessageStream, headers: &[String], options: ReplayOptions) -> Vec<u8> {
    let mut output = Vec::new();
    let summary = stream
        .replay_to(headers, options, &mut output)
        .await
        .unwrap();
    assert_eq!(summary.bytes_written, output.len() as u64);
    output
}

#[tokio::test]
async fn all_21_compatible_source_stream_profiles_replay_through_actual_spool_service() {
    let root = oracle();
    let directory = tempfile::tempdir().unwrap();
    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    let mut compared = 0;
    let mut named_fs_evidence = Vec::new();
    for case in array(&root["cases"])
        .iter()
        .filter(|c| text(&root, &c["input"]["kind"]) == "message-stream")
    {
        let input = &case["input"];
        // Anonymously-created Rust files have no Source `${uuid}.eml` collision
        // semantics. Keep both original named-path failures as explicit evidence
        // instead of claiming an equivalent EEXIST fault was exercised here.
        if let Some(failure) = input.get("spool_failure") {
            named_fs_evidence.push(text(&root, failure).to_owned());
            assert_eq!(case["end"]["outcome"], "source-error");
            assert_eq!(case["end_callback_count"], 0);
            continue;
        }
        compared += 1;
        let profile = MessageStreamProfile {
            spool_after: if input["spool_after"] == -1 {
                None
            } else {
                Some(input["spool_after"].as_u64().unwrap())
            },
        };
        let mut stream = MessageStream::new(
            &service,
            case["name"].as_str().unwrap(),
            profile,
            StreamLimits::default(),
        )
        .unwrap();
        let mut wire = Vec::new();
        for reference in array(&input["lines"]) {
            let line = bytes(&root, reference);
            stream.add_line(&line).await.unwrap();
            wire.extend(line);
            assert_eq!(stream.bytes_read(), wire.len() as u64);
        }
        stream.finish().await.unwrap();
        assert!(stream.is_finished());
        assert_eq!(
            stream.spooling(),
            case["after_end"]["spooling"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
        assert_eq!(stream.index().len(), array(&case["after_end"]["idx"]).len());
        for (actual, expected) in stream.index().iter().zip(array(&case["after_end"]["idx"])) {
            assert_eq!(actual.key, text(&root, &expected["key"]));
            assert_eq!(actual.start, expected.get("start").and_then(Value::as_u64));
            assert_eq!(actual.end, expected.get("end").and_then(Value::as_u64));
        }
        assert_eq!(service.active_files(), usize::from(stream.spooling()));
        let mut headers: Vec<String> = array(&input["headers"])
            .iter()
            .map(|value| text(&root, value).to_owned())
            .collect();
        for (i, expected) in array(&case["replays"]).iter().enumerate() {
            if let Some(mutation) = input["header_mutations"].get(i.to_string()) {
                headers = array(mutation)
                    .iter()
                    .map(|value| text(&root, value).to_owned())
                    .collect();
            }
            let output = replay(
                &mut stream,
                &headers,
                replay_options(&root, &expected["options"]),
            )
            .await;
            assert_eq!(
                output,
                bytes(&root, &expected["bytes"]),
                "{} replay{i}",
                case["name"]
            );
        }
        if input["get_data_repipe"].as_bool() == Some(true) {
            for event in array(&case["events"]).iter().filter(|e| {
                e["event"]
                    .as_str()
                    .unwrap()
                    .starts_with("get_data.callback")
            }) {
                assert_eq!(
                    replay(&mut stream, &headers, ReplayOptions::default()).await,
                    bytes(&root, &event["bytes"])
                );
            }
        }
        // Actual raw storage is observable through a no-header/no-unstuff replay;
        // compare it to the Source spool file only for predeclared disk inputs.
        let disk_profile = (input["spool_after"] == 0 && !wire.is_empty())
            || ["threshold12-final-emission-13", "chunk64k-spool-threshold"]
                .contains(&case["name"].as_str().unwrap());
        if disk_profile {
            assert_eq!(case["spool_after_end"]["present"], true);
            let output = replay(
                &mut stream,
                &[],
                ReplayOptions {
                    dot_stuffed: Some(false),
                    ..ReplayOptions::default()
                },
            )
            .await;
            assert_eq!(output, wire);
            assert_eq!(output, bytes(&root, &case["spool_after_end"]["bytes"]));
        }
        stream.close().await.unwrap();
        assert_eq!(service.active_files(), 0);
    }
    assert_eq!(compared, 21);
    assert_eq!(named_fs_evidence, ["EEXIST", "ENOENT"]);
    service.shutdown().await.unwrap();
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
}

#[tokio::test]
async fn one_real_file_permit_is_released_after_cancellation_and_service_shutdown() {
    let directory = tempfile::tempdir().unwrap();
    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    let profile = MessageStreamProfile {
        spool_after: Some(0),
    };
    let mut first =
        MessageStream::new(&service, "first", profile, StreamLimits::default()).unwrap();
    first.add_line(b"first\r\n").await.unwrap();
    first.finish().await.unwrap();
    assert_eq!(service.active_files(), 1);

    let mut second = MessageStream::new(
        &service,
        "waiting",
        MessageStreamProfile {
            spool_after: Some(0),
        },
        StreamLimits::default(),
    )
    .unwrap();
    second.add_line(b"second\r\n").await.unwrap();
    {
        let mut pending = Box::pin(second.finish());
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        tokio::task::yield_now().await;
        assert_eq!(service.active_files(), 1);
        // The permit is occupied. Cancellation must close the request channel,
        // irrespective of which internal await the worker has reached.
    }
    assert!(
        second
            .replay_to(&[], ReplayOptions::default(), &mut Vec::new())
            .await
            .is_err()
    );
    tokio::time::timeout(Duration::from_secs(3), second.close())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(service.active_files(), 1);
    first.close().await.unwrap();
    assert_eq!(service.active_files(), 0);

    let mut last = MessageStream::new(
        &service,
        "shutdown-open",
        MessageStreamProfile {
            spool_after: Some(0),
        },
        StreamLimits::default(),
    )
    .unwrap();
    last.add_line(b"last\r\n").await.unwrap();
    last.finish().await.unwrap();
    assert_eq!(service.active_files(), 1);
    service.shutdown().await.unwrap();
    assert_eq!(service.active_files(), 0);
    assert!(
        last.replay_to(&[], ReplayOptions::default(), &mut Vec::new())
            .await
            .is_err()
    );
    last.close().await.unwrap();
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
}

#[tokio::test]
async fn actual_bad_spool_directory_and_stream_limits_fail_without_file_handoff() {
    let directory = tempfile::tempdir().unwrap();
    let not_directory = directory.path().join("ordinary-file");
    std::fs::write(&not_directory, b"owned-not-directory").unwrap();
    match SpoolService::new(not_directory, 1) {
        Err(error) => assert!(matches!(error, StreamError::Io)),
        Ok(mut service) => {
            let mut stream = MessageStream::new(
                &service,
                "io-error",
                MessageStreamProfile {
                    spool_after: Some(0),
                },
                StreamLimits::default(),
            )
            .unwrap();
            stream.add_line(b"payload\r\n").await.unwrap();
            assert!(matches!(stream.finish().await, Err(StreamError::Io)));
            assert!(
                stream
                    .replay_to(&[], ReplayOptions::default(), &mut Vec::new())
                    .await
                    .is_err()
            );
            stream.close().await.unwrap();
            service.shutdown().await.unwrap();
        }
    }

    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    let mut stream = MessageStream::new(
        &service,
        "over-limit",
        MessageStreamProfile { spool_after: None },
        StreamLimits {
            max_bytes: 3,
            ..StreamLimits::default()
        },
    )
    .unwrap();
    assert!(matches!(
        stream.add_line(b"four").await,
        Err(StreamError::Resource)
    ));
    assert!(
        stream
            .replay_to(&[], ReplayOptions::default(), &mut Vec::new())
            .await
            .is_err()
    );
    stream.close().await.unwrap();
    service.shutdown().await.unwrap();
    assert_eq!(service.active_files(), 0);
}
