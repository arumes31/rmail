//! Full Header.parse decoding reference, with concrete verified native codecs.
//! These tests do not grant sender authority or certify SMTP/queue completion.
use mailtron::header_decode::{HeaderDecodeError, HeaderDecodeLimits, HeaderDecodeSession};
use std::time::Duration;

#[test]
fn explicit_default_decoder_limits_are_not_legacy_syntax_limits() {
    let limits = HeaderDecodeLimits::default();
    assert_eq!(limits.max_value_units, 262_144);
    assert_eq!(limits.max_decoded_values, 8_192);
    assert_eq!(limits.max_decoded_units, 1_048_576);
    assert_eq!(limits.work_units, 268_435_456);
    assert_eq!(limits.max_codec_calls, 16_384);
    assert_eq!(limits.codec_timeout, Duration::from_secs(3));
    assert_eq!(limits.parse_timeout, Duration::from_secs(30));
    assert_eq!(limits.raw_headers.max_input_bytes, 65_536);
}

#[tokio::test]
async fn invalid_limits_fail_before_any_platform_or_worker_lookup() {
    let defaults = HeaderDecodeLimits::default();
    let mut cases = Vec::new();
    macro_rules! invalid {
        ($field:ident, $value:expr) => {{
            let mut limits = defaults;
            limits.$field = $value;
            cases.push(limits);
        }};
    }
    invalid!(max_value_units, 0);
    invalid!(max_value_units, 1_048_577);
    invalid!(max_decoded_values, 0);
    invalid!(max_decoded_values, 131_073);
    invalid!(max_decoded_units, 0);
    invalid!(max_decoded_units, 16_777_217);
    invalid!(work_units, 0);
    invalid!(work_units, 68_719_476_737);
    invalid!(max_codec_calls, 0);
    invalid!(max_codec_calls, 1_048_577);
    invalid!(codec_timeout, Duration::ZERO);
    invalid!(
        codec_timeout,
        Duration::from_secs(30) + Duration::from_nanos(1)
    );
    invalid!(parse_timeout, Duration::ZERO);
    invalid!(
        parse_timeout,
        Duration::from_secs(300) + Duration::from_nanos(1)
    );
    for field in 0..6 {
        let mut limits = defaults;
        match field {
            0 => limits.raw_headers.max_input_bytes = 0,
            1 => limits.raw_headers.max_input_lines = 0,
            2 => limits.raw_headers.max_entries = 0,
            3 => limits.raw_headers.max_values = 0,
            4 => limits.raw_headers.max_output_bytes = 0,
            5 => limits.raw_headers.work_units = 0,
            _ => unreachable!(),
        }
        cases.push(limits);
    }
    for limits in cases {
        match HeaderDecodeSession::new(limits).await {
            Err(error) => assert_eq!(error, HeaderDecodeError::InvalidLimits),
            Ok(_) => panic!("invalid metadata unexpectedly constructed a worker session"),
        }
    }
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use mailtron::header_decode::{HeaderDecodeFactory, HeaderDecodePhase};
    use mailtron::raw_headers::RawHeaders;
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::collections::HashSet;
    use std::fmt::Write;

    fn units(value: &Value) -> Vec<u16> {
        let units: Vec<_> = value["utf16"]
            .as_array()
            .expect("exact UTF16 descriptor")
            .iter()
            .map(|unit| u16::try_from(unit.as_u64().expect("unsigned unit")).expect("u16"))
            .collect();
        match value["utf8"].as_str() {
            Some(utf8) => assert_eq!(
                String::from_utf16(&units).expect("wellformed descriptor"),
                utf8
            ),
            None => assert!(
                String::from_utf16(&units).is_err(),
                "null only for illformed UTF16"
            ),
        }
        units
    }
    fn text(value: &Value) -> String {
        String::from_utf16(&units(value)).expect("raw strings are wellformed")
    }
    fn texts(value: &Value) -> Vec<String> {
        value
            .as_array()
            .expect("ordered strings")
            .iter()
            .map(text)
            .collect()
    }
    fn digest(bytes: &[u8]) -> String {
        let mut result = String::new();
        for byte in Sha256::digest(bytes) {
            write!(&mut result, "{byte:02x}").expect("digest");
        }
        result
    }
    fn assert_profile(fixture: &Value, expected_loaded: usize) {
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
            fixture["source"]["stage_manifest_sha256"],
            "32434a0f0cddd399b8eabf817770755fce4605d66b2cfddbbd7d002dbb4524c4"
        );
        let loaded = fixture["source"]["loaded_modules"]
            .as_array()
            .expect("all loaded modules");
        assert_eq!(loaded.len(), expected_loaded);
        assert_eq!(
            loaded
                .iter()
                .map(|entry| entry["relative_path"].as_str().expect("stage path"))
                .collect::<HashSet<_>>()
                .len(),
            loaded.len()
        );
        for entry in loaded {
            assert_eq!(entry["sha256"].as_str().expect("loaded hash").len(), 64);
        }
        assert_eq!(fixture["native_witness"]["lite_supported"], false);
        assert_eq!(text(&fixture["native_witness"]["native_output"]), "あ");
        assert_eq!(text(&fixture["native_witness"]["source_try_convert"]), "あ");
    }
    fn assert_raw(raw: &RawHeaders, observation: &Value) {
        assert_eq!(raw.header_list(), texts(&observation["header_list"]));
        let fields: Vec<_> = raw
            .fields()
            .map(|field| (field.name().to_owned(), field.values().to_vec()))
            .collect();
        let expected: Vec<_> = observation["headers"]
            .as_array()
            .expect("raw fields")
            .iter()
            .map(|field| (text(&field["key"]), texts(&field["values"])))
            .collect();
        assert_eq!(fields, expected);
        let invalid = observation["invalid_headers"]["present"]
            .as_bool()
            .expect("presence")
            .then(|| texts(&observation["invalid_headers"]["values"]));
        assert_eq!(raw.invalid_headers(), invalid.as_deref());
        let orphan = observation["orphan"]["present"]
            .as_bool()
            .expect("presence")
            .then(|| text(&observation["orphan"]["value"]));
        assert_eq!(raw.orphan_continuation(), orphan.as_deref());
        assert_eq!(raw.from_joined(), text(&observation["from"]["get"]));
        assert_eq!(
            raw.from_values().unwrap_or_default(),
            texts(&observation["from"]["get_all"])
        );
    }
    fn assert_decoded(session: &HeaderDecodeSession, observation: &Value) {
        let actual: Vec<_> = session
            .decoded_fields()
            .map(|field| {
                (
                    field.name().to_owned(),
                    field
                        .values()
                        .iter()
                        .map(|value| {
                            let captured = value.as_utf16().to_vec();
                            assert_eq!(value.to_utf8().ok(), String::from_utf16(&captured).ok());
                            captured
                        })
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        let expected: Vec<_> = observation["headers_decoded"]
            .as_array()
            .expect("decoded fields")
            .iter()
            .map(|field| {
                (
                    text(&field["key"]),
                    field["values"]
                        .as_array()
                        .expect("decoded values")
                        .iter()
                        .map(units)
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        assert_eq!(actual, expected);
        let joined =
            actual
                .iter()
                .find(|(name, _)| name == "from")
                .map_or_else(Vec::new, |(_, values)| {
                    let mut result = Vec::new();
                    for (index, value) in values.iter().enumerate() {
                        if index != 0 {
                            result.push(10);
                        }
                        result.extend(value);
                    }
                    result
                });
        assert_eq!(joined, units(&observation["from"]["get_decoded"]));
    }
    fn count_illformed(value: &Value) -> usize {
        match value {
            Value::Object(map) if map.contains_key("utf16") && map.contains_key("utf8") => {
                usize::from(value["utf8"].is_null())
            }
            Value::Object(map) => map.values().map(count_illformed).sum(),
            Value::Array(values) => values.iter().map(count_illformed).sum(),
            _ => 0,
        }
    }
    async fn run_fixture(
        fixture: &Value,
        expected_sequences: usize,
        expected_calls: usize,
        expected_loaded: usize,
    ) {
        assert_profile(fixture, expected_loaded);
        let cases = fixture["cases"]
            .as_array()
            .expect("unfiltered case sequences");
        assert_eq!(cases.len(), expected_sequences);
        let mut names = HashSet::new();
        let mut total = 0;
        let factory = HeaderDecodeFactory::new()
            .await
            .expect("concrete installed verified native worker factory");
        for case in cases {
            assert!(names.insert(case["name"].as_str().expect("case name")));
            let calls = case["calls"].as_array().expect("calls");
            let observations = case["observations"].as_array().expect("all observations");
            assert_eq!(calls.len(), observations.len());
            let mut session = factory
                .session(HeaderDecodeLimits::default())
                .await
                .expect("isolated session on the concrete verified worker");
            assert_eq!(session.revision(), 0);
            assert_eq!(session.phase(), HeaderDecodePhase::Ready);
            assert!(session.completion().is_none());
            let mut epoch: Option<String> = None;
            for (index, (call, observation)) in calls.iter().zip(observations).enumerate() {
                assert_eq!(observation["ok"], true, "frozen observed source completion");
                assert!(observation["error"].is_null());
                let lines: Vec<_> = call
                    .as_array()
                    .expect("input lines")
                    .iter()
                    .map(|line| line.as_str().expect("synthetic UTF8 input"))
                    .collect();
                session
                    .parse_headers(&lines)
                    .await
                    .unwrap_or_else(|error| panic!("{} call {index}: {error:?}", case["name"]));
                assert_eq!(session.revision(), index as u64 + 1);
                assert_eq!(session.phase(), HeaderDecodePhase::Complete);
                let proof = session.completion().expect("all eager decoding finished");
                assert_eq!(proof.revision(), session.revision());
                assert!(!proof.profile_epoch().is_empty());
                if let Some(expected) = &epoch {
                    assert_eq!(proof.profile_epoch(), expected);
                } else {
                    epoch = Some(proof.profile_epoch().to_owned());
                }
                assert_raw(session.raw_headers(), observation);
                assert_decoded(&session, observation);
                total += 1;
            }
            session
                .close()
                .await
                .expect("invalidate and release session lease");
            assert_eq!(session.phase(), HeaderDecodePhase::Failed);
            assert!(session.completion().is_none());
            assert_eq!(
                session.parse_headers(&[]).await,
                Err(HeaderDecodeError::InvalidState)
            );
        }
        assert_eq!(total, expected_calls);
        factory.close().await.expect("factory worker kill and reap");
    }
    #[tokio::test]
    async fn every_original_native_parse_matches_raw_decoded_utf16_and_completion() {
        let bytes = include_bytes!("fixtures/haraka144-raw-headers.json");
        assert_eq!(
            digest(bytes),
            "0c18db7ad12f4371fea3ca534f5e9aebd3cd03e22379cf8b71b769ca11c08f0e"
        );
        let fixture: Value = serde_json::from_slice(bytes).expect("complete native source capture");
        assert_eq!(fixture["protocol"], "raw-header-reference-v1");
        assert_eq!(
            fixture["source"]["generator_sha256"],
            "3fac55cb4be4e3430e5e0bfd89e7e0d945d3b763fd09a4569a9b78f38e5ad98f"
        );
        assert_eq!(count_illformed(&fixture), 4);
        run_fixture(&fixture, 288, 545, 55).await;
    }
    #[tokio::test]
    async fn every_additional_native_decoder_edge_keeps_full_source_scope() {
        let bytes = include_bytes!("fixtures/haraka144-header-decode-edges.json");
        assert_eq!(bytes.len(), 699_432);
        assert_eq!(
            digest(bytes),
            "279e3171e96f4134369a929ed3d6e0ca37d50688e452cc1ac77872a38b8cc487"
        );
        let fixture: Value =
            serde_json::from_slice(bytes).expect("complete additional native capture");
        assert_eq!(fixture["protocol"], "header-decode-edges-reference-v1");
        assert_eq!(
            fixture["source"]["generator_sha256"],
            "9eb2a8ddba1c6b998e679a86c5acec4f956d7d7b1e04b9c7583cda293f6c4d8b"
        );
        assert_eq!(count_illformed(&fixture), 8);
        // All actual resolutions/hashes remain recorded. This corpus loads 54
        // modules; the original corpus additionally exercises a lazy codec.
        run_fixture(&fixture, 154, 317, 54).await;
    }
    #[tokio::test]
    async fn content_type_join_is_context_and_not_a_single_decoded_value() {
        let limits = HeaderDecodeLimits {
            max_value_units: 16,
            ..HeaderDecodeLimits::default()
        };
        let factory = HeaderDecodeFactory::new()
            .await
            .expect("concrete verified native worker");
        let mut session = factory.session(limits).await.expect("valid session limits");
        session
            .parse_headers(&[
                "Subject: é\n",
                "Content-Type: abcdefghij\n",
                "Content-Type: klmnopqrst\n",
            ])
            .await
            .expect("each value fits; the raw context join has its own bound");
        assert_eq!(session.phase(), HeaderDecodePhase::Complete);
        assert_eq!(session.revision(), 1);
        let proof = session.completion().expect("entire decoder pass finished");
        assert_eq!(proof.revision(), 1);
        let decoded: Vec<_> = session
            .decoded_fields()
            .map(|field| {
                (
                    field.name().to_owned(),
                    field
                        .values()
                        .iter()
                        .map(|value| value.to_utf8().expect("wellformed source result"))
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        assert_eq!(
            decoded,
            vec![
                ("subject".into(), vec!["é".into()]),
                (
                    "content-type".into(),
                    vec!["abcdefghij".into(), "klmnopqrst".into()]
                ),
            ]
        );
        session.close().await.expect("release session");
        factory.close().await.expect("reap concrete worker");
    }
    #[tokio::test]
    async fn parse_deadline_covers_synchronous_ascii_work() {
        let limits = HeaderDecodeLimits {
            parse_timeout: Duration::from_nanos(1),
            ..HeaderDecodeLimits::default()
        };
        let factory = HeaderDecodeFactory::new()
            .await
            .expect("concrete verified native worker");
        let mut session = factory.session(limits).await.expect("valid session limits");
        // A fresh task has its own cooperative scheduler budget. This prevents
        // a depleted parent-task budget from making the mutex yield by chance.
        let mut session = tokio::spawn(async move {
            let input = format!("Subject: {}\n", "a".repeat(20_000));
            assert_eq!(
                session.parse_headers(&[input.as_str()]).await,
                Err(HeaderDecodeError::CodecTimeout),
                "the total parse deadline includes synchronous scan work"
            );
            assert_eq!(session.phase(), HeaderDecodePhase::Failed);
            assert!(session.completion().is_none());
            session
        })
        .await
        .expect("deadline regression task");
        assert_eq!(
            session.parse_headers(&[]).await,
            Err(HeaderDecodeError::InvalidState)
        );
        session.close().await.expect("release failed session");
        factory.close().await.expect("reap concrete worker");
    }
    #[tokio::test]
    async fn raw_preflight_failure_preserves_raw_revision_but_invalidates_completion() {
        let mut limits = HeaderDecodeLimits::default();
        limits.raw_headers.max_input_bytes = 8;
        let mut session = HeaderDecodeSession::new(limits)
            .await
            .expect("verified worker");
        session
            .parse_headers(&["A:x\n"])
            .await
            .expect("first parse");
        assert_eq!(session.revision(), 1);
        assert!(session.completion().is_some());
        let before: Vec<_> = session
            .raw_headers()
            .fields()
            .map(|field| (field.name().to_owned(), field.values().to_vec()))
            .collect();
        assert_eq!(
            session.parse_headers(&["Subject: too long\n"]).await,
            Err(HeaderDecodeError::LimitExceeded)
        );
        assert_eq!(session.revision(), 1);
        assert_eq!(session.phase(), HeaderDecodePhase::Failed);
        assert!(session.completion().is_none());
        assert_eq!(
            session
                .raw_headers()
                .fields()
                .map(|field| (field.name().to_owned(), field.values().to_vec()))
                .collect::<Vec<_>>(),
            before
        );
        assert_eq!(
            session.parse_headers(&[]).await,
            Err(HeaderDecodeError::InvalidState)
        );
        session.close().await.expect("reap after failure");
    }
    #[tokio::test]
    async fn post_raw_value_limit_preserves_prefix_and_empty_current_decoded_key() {
        let limits = HeaderDecodeLimits {
            max_value_units: 3,
            ..HeaderDecodeLimits::default()
        };
        let mut session = HeaderDecodeSession::new(limits)
            .await
            .expect("verified worker");
        assert_eq!(
            session.parse_headers(&["A:ok\n", "B:long\n"]).await,
            Err(HeaderDecodeError::LimitExceeded)
        );
        assert_eq!(session.revision(), 1);
        assert_eq!(session.phase(), HeaderDecodePhase::Failed);
        assert!(session.completion().is_none());
        assert_eq!(session.raw_headers().fields().count(), 2);
        let fields: Vec<_> = session
            .decoded_fields()
            .map(|field| {
                (
                    field.name().to_owned(),
                    field
                        .values()
                        .iter()
                        .map(|value| value.as_utf16().to_vec())
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        assert_eq!(
            fields,
            vec![("a".into(), vec![vec![111, 107]]), ("b".into(), vec![])]
        );
        assert_eq!(
            session.parse_headers(&[]).await,
            Err(HeaderDecodeError::InvalidState)
        );
        session.close().await.expect("reap after partial failure");
    }
    #[tokio::test]
    async fn cumulative_value_budget_does_not_reset_between_parse_calls() {
        let limits = HeaderDecodeLimits {
            max_decoded_values: 2,
            ..HeaderDecodeLimits::default()
        };
        let mut session = HeaderDecodeSession::new(limits)
            .await
            .expect("verified worker");
        session
            .parse_headers(&["A:x\n"])
            .await
            .expect("first parse");
        assert_eq!(
            session.parse_headers(&[]).await,
            Err(HeaderDecodeError::LimitExceeded)
        );
        assert_eq!(session.revision(), 2);
        assert_eq!(session.phase(), HeaderDecodePhase::Failed);
        assert!(session.completion().is_none());
        let fields: Vec<_> = session.decoded_fields().collect();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].values().len(), 2);
        assert_eq!(
            session
                .raw_headers()
                .fields()
                .next()
                .expect("a")
                .values()
                .len(),
            2
        );
        session.close().await.expect("reap");
    }
}
