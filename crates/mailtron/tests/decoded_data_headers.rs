//! Actual native DATA/Header method snapshots composed through one Rust raw owner.
//! Completion covers header decoding, never MIME, message-stream durability or SMTP acceptance.
use mailtron::data_headers::{DataError, DecodedDataError};

#[test]
fn collection_and_decoder_failures_remain_distinct_metadata() {
    use mailtron::header_decode::HeaderDecodeError;
    assert_ne!(
        DecodedDataError::Collection(DataError::LimitExceeded),
        DecodedDataError::Decoder(HeaderDecodeError::LimitExceeded)
    );
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use mailtron::data_headers::{
        DataCollectionProfile, DataCollectorLimits, DataPhase, DecodedDataHeaderCollector,
        LineDisposition,
    };
    use mailtron::header_decode::{HeaderDecodeError, HeaderDecodeFactory, HeaderDecodeLimits};
    use mailtron::raw_headers::RawHeaders;
    use mailtron::smtp_input::BufferEncoding;
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::collections::HashSet;
    use std::fmt::Write;
    use std::num::NonZeroU64;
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

    async fn new_collector(
        factory: &HeaderDecodeFactory,
        profile: DataCollectionProfile,
        limits: DataCollectorLimits,
    ) -> DecodedDataHeaderCollector {
        DecodedDataHeaderCollector::new(factory, profile, limits, HeaderDecodeLimits::default())
            .await
            .unwrap_or_else(|error| panic!("collector settings: {error:?}"))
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
        generation: u64,
        parsed_generation: Option<u64>,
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
                LineDisposition::CapturedHeader => self.generation += 1,
                LineDisposition::Separator => {
                    self.raw_parses += 1;
                    self.parsed_generation = Some(self.generation);
                }
                _ => {}
            }
        }
    }

    fn compare(
        collector: &DecodedDataHeaderCollector,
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
        assert_eq!(
            collector.header_revision(),
            counters.raw_parses,
            "{context}"
        );
        assert_eq!(
            collector.completed_decode_count(),
            counters.raw_parses,
            "{context}"
        );
        assert_eq!(
            collector.capture_generation(),
            counters.generation,
            "{context}"
        );
        assert_eq!(
            collector.parsed_capture_generation(),
            counters.parsed_generation,
            "{context}"
        );
        let fresh = counters.parsed_generation == Some(counters.generation);
        assert_eq!(collector.header_completion().is_some(), fresh, "{context}");
        if let Some(proof) = collector.header_completion() {
            assert_eq!(proof.revision(), counters.raw_parses, "{context}");
            assert!(!proof.profile_epoch().is_empty());
        }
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

    #[tokio::test]
    async fn all_native_source_methods_match_full_cumulative_decoding_and_conditions() {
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
        assert_eq!(fixture["runtime"]["napi"], "10");
        assert_eq!(illformed_count(&fixture), 3);
        let loaded = fixture["source"]["loaded_modules"]
            .as_array()
            .expect("entire native source module closure");
        assert_eq!(loaded.len(), 54);
        assert_eq!(
            loaded
                .iter()
                .map(|module| module["relative_path"].as_str().expect("stage module path"))
                .collect::<HashSet<_>>()
                .len(),
            loaded.len()
        );
        let cases = fixture["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 289);
        let mut names = HashSet::new();
        let factory = HeaderDecodeFactory::new()
            .await
            .expect("concrete verified native worker");
        let mut event_count = 0;
        let mut wire_count = 0;
        let mut method_count = 0;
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
            let mut collector =
                new_collector(&factory, selected, DataCollectorLimits::default()).await;
            let mut counters = ObservedCounters::default();
            let events = case["events"].as_array().unwrap();
            let observations = case["observations"].as_array().unwrap();
            assert_eq!(events.len(), observations.len(), "{name}");
            let mut previous: Option<&Value> = None;
            for (index, (event, observation)) in events.iter().zip(observations).enumerate() {
                assert_eq!(observation["ok"], true, "{name} {index}");
                method_count += observation["method_calls"].as_array().unwrap().len();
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
                            if !counters.body.is_empty() {
                                counters.generation += 1;
                            }
                            counters.parsed_generation = Some(counters.generation);
                        }
                        collector.finish_reference_headers().await.unwrap();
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
                                collector.observe_framed_line(&raw, mime).await.unwrap(),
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
                            collector.seed_received_string(input, mime).await
                        } else {
                            counters.input_bytes += raw.len() as u64;
                            wire_count += 1;
                            collector.observe_framed_line(&raw, mime).await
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
                compare_decoded(&collector, observation);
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
            collector.close().await.expect("release concrete session");
            assert!(collector.header_completion().is_none());
        }
        factory.close().await.expect("reap concrete worker");
        assert_eq!(event_count, 1_173);
        assert_eq!(wire_count, 2_867);
        assert_eq!(method_count, 3_148);
    }

    fn units(value: &Value) -> Vec<u16> {
        let units: Vec<_> = value["utf16"]
            .as_array()
            .expect("exact UTF16")
            .iter()
            .map(|n| u16::try_from(n.as_u64().expect("unsigned unit")).expect("u16"))
            .collect();
        assert_eq!(
            String::from_utf16(&units).ok().as_deref(),
            value["utf8"].as_str()
        );
        units
    }
    fn illformed_count(value: &Value) -> usize {
        match value {
            Value::Object(m) if m.contains_key("utf16") && m.contains_key("utf8") => {
                usize::from(value["utf8"].is_null())
            }
            Value::Object(m) => m.values().map(illformed_count).sum(),
            Value::Array(a) => a.iter().map(illformed_count).sum(),
            _ => 0,
        }
    }
    fn decoded(collector: &DecodedDataHeaderCollector) -> Vec<(String, Vec<Vec<u16>>)> {
        collector
            .decoded_fields()
            .map(|field| {
                (
                    field.name().to_owned(),
                    field
                        .values()
                        .iter()
                        .map(|value| {
                            assert_eq!(
                                value.to_utf8().ok(),
                                String::from_utf16(value.as_utf16()).ok()
                            );
                            value.as_utf16().to_vec()
                        })
                        .collect(),
                )
            })
            .collect()
    }
    fn compare_decoded(collector: &DecodedDataHeaderCollector, observation: &Value) {
        let header = &observation["transaction"]["header"];
        let expected: Vec<_> = header["headers_decoded"]
            .as_array()
            .expect("all decoded source fields")
            .iter()
            .map(|field| {
                (
                    text(&field["key"]),
                    field["values"]
                        .as_array()
                        .expect("ordered decoded values")
                        .iter()
                        .map(units)
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        let actual = decoded(collector);
        assert_eq!(actual, expected);
        let mut joined = Vec::new();
        if let Some((_, values)) = actual.iter().find(|(key, _)| key == "from") {
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    joined.push(10);
                }
                joined.extend(value);
            }
        }
        assert_eq!(joined, units(&header["from"]["get_decoded"]));
    }

    async fn collector(
        factory: &HeaderDecodeFactory,
        collection: DataCollectorLimits,
        decode: HeaderDecodeLimits,
    ) -> DecodedDataHeaderCollector {
        DecodedDataHeaderCollector::new(factory, normal_profile(), collection, decode)
            .await
            .expect("concrete bounded decoded DATA collector")
    }
    async fn start(factory: &HeaderDecodeFactory) -> DecodedDataHeaderCollector {
        let mut result = collector(
            factory,
            DataCollectorLimits::default(),
            HeaderDecodeLimits::default(),
        )
        .await;
        result
            .reset_counter_after_354()
            .expect("explicit server boundary");
        result
    }
    async fn line(collector: &mut DecodedDataHeaderCollector, bytes: &[u8]) -> LineDisposition {
        collector
            .observe_framed_line(bytes, 0)
            .await
            .expect("synthetic framed line")
    }
    #[tokio::test]
    async fn repeated_empty_and_unsafe_only_separators_use_the_zero_position_sentinel() {
        let factory = HeaderDecodeFactory::new()
            .await
            .expect("verified native factory");
        let mut empty = start(&factory).await;
        assert_eq!(line(&mut empty, b"\r\n").await, LineDisposition::Separator);
        assert_eq!(line(&mut empty, b"\r\n").await, LineDisposition::Separator);
        assert_eq!(empty.header_revision(), 2);
        assert_eq!(empty.completed_decode_count(), 2);
        assert_eq!(empty.raw_parse_count(), 2);
        assert_eq!(empty.header_position(), 0);
        assert!(empty.separator_found());
        assert!(empty.header_completion().is_some());
        assert_eq!(
            line(&mut empty, b"From:a\r\n").await,
            LineDisposition::CapturedHeader
        );
        assert!(empty.header_completion().is_none());
        assert_eq!(line(&mut empty, b"\r\n").await, LineDisposition::Separator);
        assert_eq!(empty.header_revision(), 3);
        assert_eq!(
            empty.raw_headers().from_values().expect("source From"),
            &["a\n".to_owned()]
        );
        assert_eq!(decoded(&empty), vec![("from".into(), vec![vec![97]])]);
        empty.close().await.expect("release first session");
        let mut unsafe_only = start(&factory).await;
        line(&mut unsafe_only, b"__proto__:x\r\n").await;
        line(&mut unsafe_only, b"\r\n").await;
        assert_eq!(unsafe_only.header_position(), 0);
        assert_eq!(
            unsafe_only
                .raw_headers()
                .invalid_headers()
                .expect("unsafe retained")
                .len(),
            1
        );
        line(&mut unsafe_only, b"From:a\r\n").await;
        line(&mut unsafe_only, b"\r\n").await;
        assert_eq!(
            unsafe_only
                .raw_headers()
                .invalid_headers()
                .expect("reprocessed full capture")
                .len(),
            2
        );
        assert_eq!(unsafe_only.header_revision(), 2);
        assert_eq!(unsafe_only.completed_decode_count(), 2);
        assert_eq!(
            unsafe_only.raw_headers().from_values().expect("From"),
            &["a\n".to_owned()]
        );
        unsafe_only.close().await.expect("release second session");
        factory.close().await.expect("reap native worker");
    }
    #[tokio::test]
    async fn dirty_capture_at_dot_is_not_healed_by_an_invented_parse() {
        let factory = HeaderDecodeFactory::new().await.expect("verified factory");
        let mut current = start(&factory).await;
        line(&mut current, b"\r\n").await;
        assert_eq!(current.capture_generation(), 0);
        assert_eq!(current.parsed_capture_generation(), Some(0));
        assert!(current.header_completion().is_some());
        line(&mut current, b"From:a\r\n").await;
        assert_eq!(current.capture_generation(), 1);
        assert_eq!(current.parsed_capture_generation(), Some(0));
        assert!(current.header_completion().is_none());
        line(&mut current, b".\r\n").await;
        current
            .finish_reference_headers()
            .await
            .expect("source has already seen separator");
        assert_eq!(current.phase(), DataPhase::RawFinished);
        assert_eq!(current.header_revision(), 1);
        assert_eq!(current.completed_decode_count(), 1);
        assert!(current.raw_headers().from_values().is_none());
        assert!(current.header_completion().is_none());
        assert_eq!(current.header_lines(), &["From:a\n".to_owned()]);
        assert!(!current.recovery_applied());
        current.close().await.expect("release dirty session");
        let mut never = start(&factory).await;
        line(&mut never, b".\r\n").await;
        never
            .finish_reference_headers()
            .await
            .expect("empty DATA requires no Header.parse");
        assert_eq!(never.phase(), DataPhase::RawFinished);
        assert_eq!(never.header_revision(), 0);
        assert_eq!(never.raw_parse_count(), 0);
        assert_eq!(never.completed_decode_count(), 0);
        assert_eq!(never.parsed_capture_generation(), None);
        assert!(never.header_completion().is_none());
        never.close().await.expect("release never parsed session");
        factory.close().await.expect("reap native worker");
    }
    #[tokio::test]
    async fn pre354_parse_survives_counter_reset_without_resetting_header_state() {
        let factory = HeaderDecodeFactory::new().await.expect("verified factory");
        let mut current = collector(
            &factory,
            DataCollectorLimits::default(),
            HeaderDecodeLimits::default(),
        )
        .await;
        assert_eq!(
            current
                .seed_received_string("Received: =?UTF-8?Q?A?=\r\n", 0)
                .await
                .unwrap(),
            LineDisposition::CapturedHeader
        );
        assert_eq!(
            current.seed_received_string("\r\n", 0).await.unwrap(),
            LineDisposition::Separator
        );
        assert_eq!(current.phase(), DataPhase::Before354);
        assert_eq!(current.header_revision(), 1);
        assert_eq!(current.parsed_capture_generation(), Some(1));
        assert_eq!(decoded(&current), vec![("received".into(), vec![vec![65]])]);
        let observed = current.observed_lines();
        let input = current.input_bytes();
        let work = current.remaining_work();
        assert!(current.data_bytes() > 0);
        current.reset_counter_after_354().expect("explicit 354");
        assert_eq!(current.phase(), DataPhase::Receiving);
        assert_eq!(current.data_bytes(), 0);
        assert_eq!(current.observed_lines(), observed);
        assert_eq!(current.input_bytes(), input);
        assert_eq!(current.remaining_work(), work);
        assert_eq!(current.header_revision(), 1);
        assert!(current.header_completion().is_some());
        line(&mut current, b".\r\n").await;
        assert_eq!(current.end_received_count(), Some(1));
        current.finish_reference_headers().await.unwrap();
        assert_eq!(current.completed_decode_count(), 1);
        current.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn recovery_commits_the_source_split_before_a_decoder_partial_failure() {
        let factory = HeaderDecodeFactory::new().await.expect("verified factory");
        let decode = HeaderDecodeLimits {
            max_value_units: 3,
            ..HeaderDecodeLimits::default()
        };
        let mut current = collector(&factory, DataCollectorLimits::default(), decode).await;
        current.reset_counter_after_354().unwrap();
        for bytes in [
            b"A:ok\r\n".as_slice(),
            b"B:long\r\n",
            b"broken\r\n",
            b"tail\r\n",
        ] {
            line(&mut current, bytes).await;
        }
        line(&mut current, b".\r\n").await;
        assert_eq!(current.end_received_count(), Some(0));
        assert_eq!(
            current.finish_reference_headers().await,
            Err(DecodedDataError::Decoder(HeaderDecodeError::LimitExceeded))
        );
        assert_eq!(current.phase(), DataPhase::Incomplete);
        assert_eq!(current.failure(), Some(DataError::DecoderFailure));
        assert_eq!(
            current.header_lines(),
            &["A:ok\n".to_owned(), "B:long\n".to_owned()]
        );
        assert_eq!(
            current.reclassified_body_lines(),
            &["broken\n".to_owned(), "tail\n".to_owned()]
        );
        assert_eq!(current.capture_generation(), 5);
        assert_eq!(current.parsed_capture_generation(), None);
        assert_eq!(current.header_position(), 0);
        assert!(!current.separator_found());
        assert!(!current.recovery_applied());
        assert_eq!(current.raw_parse_count(), 1);
        assert_eq!(current.header_revision(), 1);
        assert_eq!(current.completed_decode_count(), 0);
        assert_eq!(current.raw_headers().fields().count(), 2);
        assert_eq!(
            decoded(&current),
            vec![("a".into(), vec![vec![111, 107]]), ("b".into(), vec![])]
        );
        assert!(current.header_completion().is_none());
        let counted = (
            current.data_bytes(),
            current.input_bytes(),
            current.observed_lines(),
        );
        assert_eq!(
            current.observe_framed_line(b"next\r\n", 0).await,
            Err(DecodedDataError::Collection(DataError::InvalidState))
        );
        assert_eq!(
            current.finish_reference_headers().await,
            Err(DecodedDataError::Collection(DataError::InvalidState))
        );
        assert_eq!(
            (
                current.data_bytes(),
                current.input_bytes(),
                current.observed_lines()
            ),
            counted
        );
        current.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn recovery_retains_first_invalid_and_samples_received_before_parsing() {
        let factory = HeaderDecodeFactory::new().await.expect("verified factory");
        let mut broken = start(&factory).await;
        line(&mut broken, b"broken\r\n").await;
        line(&mut broken, b"From:a\r\n").await;
        line(&mut broken, b".\r\n").await;
        broken.finish_reference_headers().await.unwrap();
        assert_eq!(broken.raw_headers().header_list(), &["broken\n".to_owned()]);
        assert_eq!(broken.reclassified_body_lines(), &["From:a\n".to_owned()]);
        assert_eq!(broken.header_position(), 1);
        assert!(broken.raw_headers().from_values().is_none());
        assert_eq!(broken.capture_generation(), 3);
        assert_eq!(broken.parsed_capture_generation(), Some(3));
        assert!(broken.header_completion().is_some());
        broken.close().await.unwrap();
        let mut received = start(&factory).await;
        line(&mut received, b"Received:a\r\n").await;
        line(&mut received, b".\r\n").await;
        assert_eq!(received.end_received_count(), Some(0));
        received.finish_reference_headers().await.unwrap();
        assert_eq!(received.end_received_count(), Some(0));
        assert_eq!(
            received.raw_headers().fields().next().unwrap().name(),
            "received"
        );
        assert_eq!(received.capture_generation(), 1);
        assert_eq!(received.parsed_capture_generation(), Some(1));
        received.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn raw_limit_intersection_and_collection_budget_failures_preserve_the_commit_boundary() {
        let factory = HeaderDecodeFactory::new().await.expect("verified factory");
        for collection_is_tighter in [true, false] {
            let mut collection = DataCollectorLimits::default();
            let mut decode = HeaderDecodeLimits::default();
            if collection_is_tighter {
                collection.raw_headers.max_input_bytes = 1;
            } else {
                decode.raw_headers.max_input_bytes = 1;
            }
            let mut current = collector(&factory, collection, decode).await;
            current.reset_counter_after_354().unwrap();
            line(&mut current, b"A:x\r\n").await;
            assert_eq!(
                current.observe_framed_line(b"\r\n", 0).await,
                Err(DecodedDataError::Decoder(HeaderDecodeError::LimitExceeded))
            );
            assert_eq!(current.failure(), Some(DataError::DecoderFailure));
            assert_eq!(current.phase(), DataPhase::Incomplete);
            assert_eq!(current.header_revision(), 0);
            assert_eq!(current.raw_parse_count(), 0);
            assert_eq!(current.completed_decode_count(), 0);
            assert_eq!(current.observed_lines(), 2);
            assert_eq!(current.input_bytes(), 7);
            assert_eq!(current.header_position(), 0);
            assert!(!current.separator_found());
            assert!(current.raw_headers().header_list().is_empty());
            assert!(decoded(&current).is_empty());
            assert!(current.header_completion().is_none());
            current.close().await.unwrap();
        }
        let collection = DataCollectorLimits {
            work_units: 1,
            ..DataCollectorLimits::default()
        };
        let mut current = collector(&factory, collection, HeaderDecodeLimits::default()).await;
        current.reset_counter_after_354().unwrap();
        assert_eq!(
            current.observe_framed_line(b"A:x\r\n", 0).await,
            Err(DecodedDataError::Collection(DataError::LimitExceeded))
        );
        assert_eq!(current.failure(), Some(DataError::LimitExceeded));
        assert_eq!(current.phase(), DataPhase::Incomplete);
        assert_eq!(current.observed_lines(), 1);
        assert_eq!(current.input_bytes(), 5);
        assert_eq!(current.data_bytes(), 5);
        assert_eq!(current.header_revision(), 0);
        assert!(current.header_completion().is_none());
        current.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn both_limit_sets_validate_and_decode_call_budget_covers_all_header_work() {
        let factory = HeaderDecodeFactory::new().await.expect("verified factory");
        let mut invalid_profile = normal_profile();
        invalid_profile.max_mime_parts = 9_007_199_254_740_992;
        match DecodedDataHeaderCollector::new(
            &factory,
            invalid_profile,
            DataCollectorLimits::default(),
            HeaderDecodeLimits::default(),
        )
        .await
        {
            Err(error) => assert_eq!(
                error,
                DecodedDataError::Collection(DataError::InvalidProfile)
            ),
            Ok(_) => panic!("invalid known server profile"),
        }
        let invalid_collection = DataCollectorLimits {
            work_units: 0,
            ..DataCollectorLimits::default()
        };
        match DecodedDataHeaderCollector::new(
            &factory,
            normal_profile(),
            invalid_collection,
            HeaderDecodeLimits::default(),
        )
        .await
        {
            Err(error) => assert_eq!(
                error,
                DecodedDataError::Collection(DataError::InvalidLimits)
            ),
            Ok(_) => panic!("invalid collection limits"),
        }
        let invalid_decode = HeaderDecodeLimits {
            work_units: 0,
            ..HeaderDecodeLimits::default()
        };
        match DecodedDataHeaderCollector::new(
            &factory,
            normal_profile(),
            DataCollectorLimits::default(),
            invalid_decode,
        )
        .await
        {
            Err(error) => assert_eq!(
                error,
                DecodedDataError::Decoder(HeaderDecodeError::InvalidLimits)
            ),
            Ok(_) => panic!("invalid decoder limits"),
        }
        let limits = HeaderDecodeLimits {
            max_codec_calls: 1,
            ..HeaderDecodeLimits::default()
        };
        let mut current = collector(&factory, DataCollectorLimits::default(), limits).await;
        current.reset_counter_after_354().unwrap();
        line(&mut current, b"A:ok\r\n").await;
        line(&mut current, b"Subject: =?UTF-8?Q?A?= =?UTF-8?Q?B?=\r\n").await;
        assert_eq!(
            current.observe_framed_line(b"\r\n", 0).await,
            Err(DecodedDataError::Decoder(HeaderDecodeError::LimitExceeded))
        );
        assert_eq!(current.header_revision(), 1);
        assert_eq!(current.raw_parse_count(), 1);
        assert_eq!(current.completed_decode_count(), 0);
        assert_eq!(
            decoded(&current),
            vec![
                ("a".into(), vec![vec![111, 107]]),
                ("subject".into(), vec![])
            ]
        );
        assert!(current.header_completion().is_none());
        assert_eq!(current.failure(), Some(DataError::DecoderFailure));
        current.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn explicit_abort_invalidates_proof_and_collection_work_is_cumulative() {
        let factory = HeaderDecodeFactory::new().await.expect("verified factory");
        let mut current = start(&factory).await;
        line(&mut current, b"From:a\r\n").await;
        line(&mut current, b"\r\n").await;
        assert!(current.header_completion().is_some());
        let observed = current.observed_lines();
        current.abort();
        assert_eq!(current.phase(), DataPhase::Incomplete);
        assert_eq!(current.failure(), Some(DataError::Aborted));
        assert!(current.header_completion().is_none());
        assert_eq!(current.header_revision(), 1);
        assert_eq!(current.completed_decode_count(), 1);
        assert_eq!(
            current.observe_framed_line(b"next\r\n", 0).await,
            Err(DecodedDataError::Collection(DataError::InvalidState))
        );
        assert_eq!(current.observed_lines(), observed);
        current.close().await.unwrap();
        assert_eq!(current.failure(), Some(DataError::Aborted));

        let limits = DataCollectorLimits {
            work_units: 300,
            ..DataCollectorLimits::default()
        };
        let mut bounded = collector(&factory, limits, HeaderDecodeLimits::default()).await;
        bounded.reset_counter_after_354().unwrap();
        assert_eq!(
            line(&mut bounded, b"A:x\r\n").await,
            LineDisposition::CapturedHeader
        );
        assert_eq!(
            bounded.observe_framed_line(b"A:x\r\n", 0).await,
            Err(DecodedDataError::Collection(DataError::LimitExceeded))
        );
        assert_eq!(bounded.observed_lines(), 2);
        assert_eq!(bounded.input_bytes(), 10);
        assert_eq!(bounded.capture_generation(), 1);
        assert_eq!(bounded.header_revision(), 0);
        assert_eq!(bounded.header_lines(), &["A:x\n".to_owned()]);
        assert!(bounded.header_completion().is_none());
        bounded.close().await.unwrap();
        factory.close().await.unwrap();
    }
}
