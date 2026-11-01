//! DATA-owned mutations preserve the source transaction header-position bridge.
//! A fresh header proof never implies DATA acceptance or durable queue completion.
use mailtron::data_headers::{DecodedDataError, DecodedDataHeaderCollector};
use mailtron::header_decode::{HeaderMutationOutcome, HeaderPlacement};

async fn utf8_api(
    collector: &mut DecodedDataHeaderCollector,
) -> Result<HeaderMutationOutcome, DecodedDataError> {
    collector
        .add_header("X", "value", HeaderPlacement::Append)
        .await
}
async fn units_api(
    collector: &mut DecodedDataHeaderCollector,
) -> Result<HeaderMutationOutcome, DecodedDataError> {
    collector
        .add_header_units("X", &[0xd800], HeaderPlacement::Prepend)
        .await
}
#[test]
fn public_mutators_have_typed_results_without_starting_a_platform_worker() {
    // Referencing these bodies typechecks the async public methods on Windows;
    // neither future is created/polled and no native backend is substituted.
    let _ = utf8_api;
    let _ = units_api;
    let _: fn(
        &mut DecodedDataHeaderCollector,
        &str,
    ) -> Result<HeaderMutationOutcome, DecodedDataError> =
        DecodedDataHeaderCollector::remove_header;
    assert_ne!(
        HeaderMutationOutcome::Applied,
        HeaderMutationOutcome::RefusedUnsafe
    );
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use mailtron::data_headers::{
        DataCollectionProfile, DataCollectorLimits, DataError, DataPhase, LineDisposition,
    };
    use mailtron::header_decode::{HeaderDecodeError, HeaderDecodeFactory, HeaderDecodeLimits};
    use mailtron::smtp_input::BufferEncoding;

    fn profile() -> DataCollectionProfile {
        DataCollectionProfile {
            transaction_encoding: BufferEncoding::Utf8,
            source_max_header_lines: Some(1000),
            max_message_bytes: None,
            max_mime_parts: 1000,
        }
    }
    async fn new(
        factory: &HeaderDecodeFactory,
        collection: DataCollectorLimits,
        decode: HeaderDecodeLimits,
    ) -> DecodedDataHeaderCollector {
        DecodedDataHeaderCollector::new(factory, profile(), collection, decode)
            .await
            .expect("concrete verified native session")
    }
    async fn receiving(factory: &HeaderDecodeFactory) -> DecodedDataHeaderCollector {
        let mut collector = new(
            factory,
            DataCollectorLimits::default(),
            HeaderDecodeLimits::default(),
        )
        .await;
        collector.reset_counter_after_354().unwrap();
        collector
    }
    async fn line(collector: &mut DecodedDataHeaderCollector, bytes: &[u8]) -> LineDisposition {
        collector
            .observe_framed_line(bytes, 0)
            .await
            .expect("framed synthetic line")
    }
    fn fields(collector: &DecodedDataHeaderCollector) -> Vec<(String, Vec<Vec<u16>>)> {
        collector
            .decoded_fields()
            .map(|field| {
                (
                    field.name().to_owned(),
                    field
                        .values()
                        .iter()
                        .map(|value| value.as_utf16().to_vec())
                        .collect(),
                )
            })
            .collect()
    }
    fn counters(collector: &DecodedDataHeaderCollector) -> (u64, u64, u64, u64, u64) {
        (
            collector.data_bytes(),
            collector.input_bytes(),
            collector.observed_lines(),
            collector.raw_parse_count(),
            collector.completed_decode_count(),
        )
    }
    #[tokio::test]
    async fn successful_fresh_mutations_have_a_proof_without_fabricating_a_capture_parse() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut collector = new(
            &factory,
            DataCollectorLimits::default(),
            HeaderDecodeLimits::default(),
        )
        .await;
        assert_eq!(
            collector
                .add_header("__proto__", "ignored", HeaderPlacement::Append)
                .await,
            Ok(HeaderMutationOutcome::RefusedUnsafe)
        );
        assert_eq!(
            collector.remove_header("missing"),
            Ok(HeaderMutationOutcome::Unchanged)
        );
        assert_eq!(collector.header_revision(), 0);
        assert!(collector.header_completion().is_none());
        assert_eq!(
            collector
                .add_header_units("Subject", &[0xd800], HeaderPlacement::Prepend)
                .await,
            Ok(HeaderMutationOutcome::Applied)
        );
        assert_eq!(collector.phase(), DataPhase::Before354);
        assert_eq!(collector.header_position(), 0);
        assert!(!collector.separator_found());
        assert_eq!(collector.capture_generation(), 0);
        assert_eq!(collector.parsed_capture_generation(), None);
        assert!(collector.header_lines().is_empty());
        assert_eq!(counters(&collector), (0, 0, 0, 0, 0));
        assert_eq!(collector.header_revision(), 1);
        assert_eq!(
            fields(&collector),
            vec![("subject".into(), vec![vec![0xfffd]])]
        );
        assert_eq!(
            collector
                .header_completion()
                .expect("actual mutation chain completed")
                .revision(),
            1
        );
        assert_eq!(
            collector.remove_header("subject"),
            Ok(HeaderMutationOutcome::Applied)
        );
        assert_eq!(collector.header_revision(), 2);
        assert!(collector.header_completion().is_some());
        assert_eq!(collector.parsed_capture_generation(), None);
        assert_eq!(counters(&collector), (0, 0, 0, 0, 0));
        collector.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn last_header_removal_reopens_capture_even_after_a_real_separator() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut collector = receiving(&factory).await;
        line(&mut collector, b"From:old\r\n").await;
        line(&mut collector, b"\r\n").await;
        assert_eq!(collector.header_position(), 1);
        assert!(collector.separator_found());
        assert_eq!(collector.header_revision(), 1);
        let counted = counters(&collector);
        collector
            .add_header("Subject", "side", HeaderPlacement::Append)
            .await
            .unwrap();
        assert_eq!(collector.header_position(), 2);
        collector.remove_header("from").unwrap();
        assert_eq!(collector.header_position(), 1);
        collector.remove_header("subject").unwrap();
        assert_eq!(collector.header_position(), 0);
        assert!(collector.separator_found());
        assert_eq!(collector.header_revision(), 4);
        assert_eq!(counters(&collector), counted);
        assert_eq!(collector.capture_generation(), 1);
        assert_eq!(collector.parsed_capture_generation(), Some(1));
        assert!(collector.header_completion().is_some());
        assert_eq!(
            line(&mut collector, b"From:new\r\n").await,
            LineDisposition::CapturedHeader
        );
        assert!(collector.header_completion().is_none());
        assert_eq!(collector.capture_generation(), 2);
        assert_eq!(
            line(&mut collector, b"\r\n").await,
            LineDisposition::Separator
        );
        assert_eq!(collector.header_revision(), 5);
        assert_eq!(collector.header_position(), 2);
        assert_eq!(collector.raw_parse_count(), 2);
        assert_eq!(collector.completed_decode_count(), 2);
        assert_eq!(collector.parsed_capture_generation(), Some(2));
        assert!(collector.header_completion().is_some());
        assert_eq!(
            collector.raw_headers().from_values().unwrap(),
            &["old\n".to_owned(), "new\n".to_owned()]
        );
        assert_eq!(
            fields(&collector),
            vec![(
                "from".into(),
                vec![vec![111, 108, 100], vec![110, 101, 119]]
            )]
        );
        collector.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn mutations_never_heal_a_dirty_captured_tail_or_invent_a_dot_parse() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut collector = receiving(&factory).await;
        line(&mut collector, b"\r\n").await;
        line(&mut collector, b"From:tail\r\n").await;
        assert_eq!(collector.capture_generation(), 1);
        assert_eq!(collector.parsed_capture_generation(), Some(0));
        assert!(collector.header_completion().is_none());
        collector
            .add_header("X", "side", HeaderPlacement::Append)
            .await
            .unwrap();
        assert_eq!(collector.header_position(), 1);
        assert_eq!(collector.parsed_capture_generation(), Some(0));
        assert!(collector.header_completion().is_none());
        collector.remove_header("x").unwrap();
        assert_eq!(collector.header_position(), 0);
        assert!(collector.header_completion().is_none());
        assert_eq!(
            collector
                .add_header("prototype", "refused", HeaderPlacement::Prepend)
                .await,
            Ok(HeaderMutationOutcome::RefusedUnsafe)
        );
        line(&mut collector, b".\r\n").await;
        collector.finish_reference_headers().await.unwrap();
        assert_eq!(collector.phase(), DataPhase::RawFinished);
        assert_eq!(collector.header_revision(), 3);
        assert_eq!(collector.raw_parse_count(), 1);
        assert_eq!(collector.completed_decode_count(), 1);
        assert_eq!(collector.capture_generation(), 1);
        assert_eq!(collector.parsed_capture_generation(), Some(0));
        assert!(!collector.recovery_applied());
        assert!(collector.raw_headers().from_values().is_none());
        assert!(collector.header_completion().is_none());
        assert_eq!(collector.header_lines(), &["From:tail\n".to_owned()]);
        collector.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn post_raw_mutation_failure_keeps_position_prefix_and_parse_counts() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let decode = HeaderDecodeLimits {
            max_value_units: 8,
            ..HeaderDecodeLimits::default()
        };
        let mut collector = new(&factory, DataCollectorLimits::default(), decode).await;
        collector.reset_counter_after_354().unwrap();
        line(&mut collector, b"A:ok\r\n").await;
        line(&mut collector, b"\r\n").await;
        let counted = counters(&collector);
        assert_eq!(
            collector
                .add_header("B", "a*=b", HeaderPlacement::Prepend)
                .await,
            Err(DecodedDataError::Decoder(HeaderDecodeError::LimitExceeded))
        );
        assert_eq!(collector.phase(), DataPhase::Incomplete);
        assert_eq!(collector.failure(), Some(DataError::DecoderFailure));
        assert!(collector.header_completion().is_none());
        assert_eq!(collector.header_position(), 1);
        assert!(collector.separator_found());
        assert_eq!(collector.header_revision(), 2);
        assert_eq!(counters(&collector), counted);
        assert_eq!(collector.capture_generation(), 1);
        assert_eq!(collector.parsed_capture_generation(), Some(1));
        assert_eq!(
            collector.raw_headers().header_list(),
            &["A:ok\n".to_owned()]
        );
        assert_eq!(
            collector
                .raw_headers()
                .fields()
                .find(|field| field.name() == "b")
                .unwrap()
                .values(),
            &["a*=b".to_owned()]
        );
        assert_eq!(
            fields(&collector),
            vec![("a".into(), vec![vec![111, 107]]), ("b".into(), vec![])]
        );
        assert_eq!(
            collector.remove_header("b"),
            Err(DecodedDataError::Collection(DataError::InvalidState))
        );
        assert_eq!(
            collector
                .add_header("X", "retry", HeaderPlacement::Append)
                .await,
            Err(DecodedDataError::Collection(DataError::InvalidState))
        );
        collector.close().await.unwrap();
        assert_eq!(collector.failure(), Some(DataError::DecoderFailure));
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn source_post_finish_mutators_preserve_dot_snapshots_and_capture_generation() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut collector = receiving(&factory).await;
        line(&mut collector, b"From:a\r\n").await;
        line(&mut collector, b"\r\n").await;
        line(&mut collector, b".\r\n").await;
        collector.finish_reference_headers().await.unwrap();
        assert_eq!(collector.end_received_count(), Some(0));
        let counted = counters(&collector);
        assert_eq!(
            collector
                .add_header("Received", "local", HeaderPlacement::Prepend)
                .await,
            Ok(HeaderMutationOutcome::Applied)
        );
        assert_eq!(collector.phase(), DataPhase::RawFinished);
        assert_eq!(collector.header_position(), 2);
        assert_eq!(collector.end_received_count(), Some(0));
        assert_eq!(collector.header_revision(), 2);
        assert_eq!(counters(&collector), counted);
        assert_eq!(collector.capture_generation(), 1);
        assert_eq!(collector.parsed_capture_generation(), Some(1));
        assert!(collector.header_completion().is_some());
        assert_eq!(
            collector.raw_headers().header_list()[0],
            "Received: local\n"
        );
        collector.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn one_mutation_fits_a_single_raw_receipt_budget_not_double_charging() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let collection = DataCollectorLimits {
            work_units: 1000,
            ..DataCollectorLimits::default()
        };
        let mut collector = new(&factory, collection, HeaderDecodeLimits::default()).await;
        assert_eq!(
            collector
                .add_header("X", "ok", HeaderPlacement::Append)
                .await,
            Ok(HeaderMutationOutcome::Applied)
        );
        // The independently bounded map+list receipts fit 1000 once, twice do
        // not. A separate decoder ledger retains its own lifetime charges.
        assert!(collector.remaining_work() > 0 && collector.remaining_work() < 1000);
        assert_eq!(collector.raw_parse_count(), 0);
        assert_eq!(collector.completed_decode_count(), 0);
        assert_eq!(collector.header_revision(), 1);
        assert_eq!(
            collector.raw_headers().header_list(),
            &["X: ok\n".to_owned()]
        );
        assert!(collector.header_completion().is_some());
        collector.close().await.unwrap();
        factory.close().await.unwrap();
    }

    fn tx_units(value: &serde_json::Value) -> Vec<u16> {
        assert_eq!(
            value
                .as_object()
                .expect("exact source text descriptor")
                .len(),
            2
        );
        assert!(value["utf8"].is_string() || value["utf8"].is_null());
        let units: Vec<_> = value["utf16"]
            .as_array()
            .expect("full UTF16")
            .iter()
            .map(|n| u16::try_from(n.as_u64().expect("unsigned unit")).expect("u16"))
            .collect();
        assert_eq!(
            String::from_utf16(&units).ok().as_deref(),
            value["utf8"].as_str()
        );
        units
    }
    fn tx_text(value: &serde_json::Value) -> String {
        String::from_utf16(&tx_units(value)).expect("wellformed string-core raw text")
    }
    fn tx_texts(value: &serde_json::Value) -> Vec<String> {
        value
            .as_array()
            .expect("ordered source texts")
            .iter()
            .map(tx_text)
            .collect()
    }
    fn tx_all_texts(value: &serde_json::Value) -> usize {
        match value {
            serde_json::Value::Object(map) if map.contains_key("utf16") => {
                tx_units(value);
                1
            }
            serde_json::Value::Object(map) => map.values().map(tx_all_texts).sum(),
            serde_json::Value::Array(values) => values.iter().map(tx_all_texts).sum(),
            _ => 0,
        }
    }
    type TxFields = Vec<(String, Vec<Vec<u16>>)>;
    fn tx_expected_fields(value: &serde_json::Value) -> TxFields {
        value
            .as_array()
            .expect("all ordered fields")
            .iter()
            .map(|field| {
                (
                    tx_text(&field["key"]),
                    field["values"]
                        .as_array()
                        .expect("all raw/decoded values")
                        .iter()
                        .map(|arg| {
                            assert_eq!(
                                arg["kind"], "String",
                                "only selected string-core values project to Rust"
                            );
                            tx_units(&arg["text"])
                        })
                        .collect(),
                )
            })
            .collect()
    }
    fn tx_store_changed(before: &serde_json::Value, after: &serde_json::Value) -> bool {
        [
            "header_list",
            "headers",
            "headers_decoded",
            "invalid_headers",
            "orphan",
        ]
        .iter()
        .any(|&key| before[key] != after[key])
    }
    fn tx_compare(
        collector: &DecodedDataHeaderCollector,
        source: &serde_json::Value,
        context: &str,
    ) {
        assert_eq!(source["encoding"], "utf8");
        assert_eq!(source["parse_body"], false);
        assert_eq!(source["discard_data"], false);
        assert_eq!(
            collector.header_position(),
            source["header_pos"].as_u64().unwrap() as usize,
            "{context}"
        );
        assert_eq!(
            collector.separator_found(),
            source["found_hb_sep"].as_bool().unwrap(),
            "{context}"
        );
        assert_eq!(
            collector.header_lines(),
            tx_texts(&source["header_lines"]),
            "{context}"
        );
        let header = &source["header"];
        let raw = collector.raw_headers();
        assert_eq!(
            raw.header_list(),
            tx_texts(&header["header_list"]),
            "{context}"
        );
        let actual_raw: TxFields = raw
            .fields()
            .map(|field| {
                (
                    field.name().to_owned(),
                    field
                        .values()
                        .iter()
                        .map(|value| value.encode_utf16().collect())
                        .collect(),
                )
            })
            .collect();
        assert_eq!(
            actual_raw,
            tx_expected_fields(&header["headers"]),
            "{context}"
        );
        assert_eq!(
            fields(collector),
            tx_expected_fields(&header["headers_decoded"]),
            "{context}"
        );
        let invalid = header["invalid_headers"]["present"]
            .as_bool()
            .unwrap()
            .then(|| tx_texts(&header["invalid_headers"]["values"]));
        let orphan = header["orphan"]["present"]
            .as_bool()
            .unwrap()
            .then(|| tx_text(&header["orphan"]["value"]));
        assert_eq!(raw.invalid_headers(), invalid.as_deref(), "{context}");
        assert_eq!(raw.orphan_continuation(), orphan.as_deref(), "{context}");
        assert_eq!(
            raw.from_joined().encode_utf16().collect::<Vec<_>>(),
            tx_units(&header["from"]["get"]),
            "{context}"
        );
        let from: Vec<Vec<u16>> = raw
            .from_values()
            .unwrap_or_default()
            .iter()
            .map(|value| value.encode_utf16().collect())
            .collect();
        let source_from: Vec<_> = header["from"]["get_all"]
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| {
                assert_eq!(arg["kind"], "String");
                tx_units(&arg["text"])
            })
            .collect();
        assert_eq!(from, source_from, "{context}");
        let mut decoded_from = Vec::new();
        if let Some((_, values)) = fields(collector).iter().find(|(name, _)| name == "from") {
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    decoded_from.push(10);
                }
                decoded_from.extend(value);
            }
        }
        assert_eq!(
            decoded_from,
            tx_units(&header["from"]["get_decoded"]),
            "{context}"
        );
        assert_eq!(header["from"]["get_all_frozen"], true);
        assert_eq!(header["lines_frozen"], true);
        assert_eq!(tx_texts(&header["lines"]), raw.header_list(), "{context}");
        let mut rendered = String::new();
        for line in raw.header_list() {
            rendered.push_str(line);
            if !line.ends_with('\n') {
                rendered.push('\n');
            }
        }
        assert_eq!(
            rendered.encode_utf16().collect::<Vec<_>>(),
            tx_units(&header["to_string"]),
            "{context}"
        );
        // The source keeps its own Array identity; Rust does not claim JS pointer identity.
        assert_eq!(header["original_header_list_identity"], true);
    }
    fn tx_closure(value: &serde_json::Value) -> std::collections::BTreeMap<String, String> {
        value["source"]["loaded_modules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                (
                    entry["relative_path"].as_str().unwrap().to_owned(),
                    entry["sha256"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }
    #[tokio::test]
    async fn actual_transaction_mutator_reference_compares_only_declared_default_string_setups() {
        use serde_json::Value;
        use sha2::{Digest, Sha256};
        use std::{collections::HashSet, fmt::Write};
        let bytes = include_bytes!("fixtures/haraka335-transaction-mutators.json");
        assert_eq!(bytes.len(), 710_203);
        let mut hash = String::new();
        for byte in Sha256::digest(bytes) {
            write!(&mut hash, "{byte:02x}").unwrap();
        }
        assert_eq!(
            hash,
            "2b59832ec1cddc6796e77f6413536513dfcb8316b068032572f31650d2e4c05a"
        );
        let fixture: Value = serde_json::from_slice(bytes)
            .expect("unfiltered actual native transaction method capture");
        assert_eq!(fixture["protocol"], "transaction-mutators-reference-v1");
        assert_eq!(tx_all_texts(&fixture), 5856);
        assert_eq!(fixture["runtime"]["node"], "v24.22.1");
        assert_eq!(fixture["runtime"]["unicode"], "17.0");
        assert_eq!(fixture["runtime"]["icu"], "78.3");
        assert_eq!(fixture["runtime"]["modules"], "137");
        assert_eq!(fixture["runtime"]["napi"], "10");
        assert_eq!(
            fixture["runtime"]["node_sha256"],
            "e32e2d16081cf644f88392934288086e7662529d0d43277c34f7aad2207cfafb"
        );
        assert_eq!(
            fixture["source"]["generator_sha256"],
            "e61514ff64cdf10accf250039bfdbf811a446c4f422bd8cb36f41377be6ee26b"
        );
        assert_eq!(
            fixture["source"]["transaction_sha256"],
            "e17ef0bac2d84934bec67c13c8cc2e5230e01e37ed0d5870269c0c4049172e45"
        );
        assert_eq!(
            fixture["source"]["stage_manifest_sha256"],
            "32434a0f0cddd399b8eabf817770755fce4605d66b2cfddbbd7d002dbb4524c4"
        );
        assert_eq!(fixture["source"]["native_profile"], "native-present");
        assert_eq!(fixture["source"]["native_iconv_loaded"], true);
        assert_eq!(
            fixture["source"]["selected_binding_sha256"],
            "3b3f7719e0544f85123b0864a48118e1a7434b285c525815ec034d45c0d46019"
        );
        assert_eq!(fixture["native_witness"]["lite_supported"], false);
        assert_eq!(
            tx_text(&fixture["native_witness"]["source_try_convert"]),
            "あ"
        );
        let old: Value =
            serde_json::from_slice(include_bytes!("fixtures/haraka144-data-headers.json")).unwrap();
        assert_eq!(tx_closure(&fixture).len(), 54);
        assert_eq!(tx_closure(&fixture), tx_closure(&old));
        let expected_methods = [
            (
                "add_data",
                131,
                1520,
                "0c03983b7b35ea60afd0609587849b1c4fa9894353ddebcead4fb2c27ea1b62f",
            ),
            (
                "add_header",
                216,
                128,
                "51cf638772bc664395545ba80e9bcaa903ad6c4e010dcfd00b4933ed4a7bc0cd",
            ),
            (
                "add_leading_header",
                221,
                132,
                "36cd1e2a9856fe7b812390ff8903fadfbd0ce22e51eb8211ed550af9260d8f22",
            ),
            (
                "reset_headers",
                226,
                117,
                "032aa8f40515257a5af3b2fa3a50493a615949c06985ec667fb227a23a62f639",
            ),
            (
                "remove_header",
                230,
                116,
                "1af78e9cb0231266ba57ead7ba87a9c94e97a2c2de49046f02b39ae1f8493d92",
            ),
        ];
        for (source, (name, line, bytes, hash)) in fixture["source"]["methods"]
            .as_array()
            .unwrap()
            .iter()
            .zip(expected_methods)
        {
            assert_eq!(source["source_file"], "transaction.js");
            assert_eq!(source["name"], name);
            assert_eq!(source["start_line"], line);
            assert_eq!(source["bytes"], bytes);
            assert_eq!(source["sha256"], hash);
        }
        assert_eq!(fixture["source"]["methods"].as_array().unwrap().len(), 5);
        let factory = HeaderDecodeFactory::new()
            .await
            .expect("concrete native verified factory");
        let mut names = HashSet::new();
        let (
            mut cases_seen,
            mut events_seen,
            mut core_cases,
            mut core_events,
            mut stale_cases,
            mut stale_events,
            mut bridge_cases,
            mut bridge_events,
            mut observed_errors,
            mut wire_events,
            mut mutation_events,
        ) = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        for case in fixture["cases"].as_array().unwrap() {
            assert!(names.insert(case["name"].as_str().unwrap()));
            cases_seen += 1;
            let events = case["events"].as_array().unwrap();
            let observations = case["observations"].as_array().unwrap();
            assert_eq!(events.len(), observations.len());
            events_seen += events.len();
            assert_eq!(case["setup"]["encoding"], "utf8");
            for observation in observations {
                for state in [&observation["before"], &observation["transaction"]] {
                    assert_eq!(state["header"]["original_header_list_identity"], true);
                    assert_eq!(state["parse_body"], false);
                    assert_eq!(state["discard_data"], false);
                }
                if observation["ok"] == false {
                    assert_eq!(tx_text(&observation["error"]["name"]), "TypeError");
                    observed_errors += 1;
                }
            }
            let default_setup =
                case["setup"]["found_hb_sep"] == false && case["setup"]["header_pos"] == 0;
            // This is an INPUT/setup predicate. No outcome selects a parity case.
            if !default_setup {
                assert_eq!(case["setup"]["found_hb_sep"], true);
                assert_eq!(case["setup"]["header_pos"], 37);
                if case["input_scope"]
                    == "String API with deliberately stale synthetic post-separator header_pos"
                {
                    stale_cases += 1;
                    stale_events += events.len();
                } else {
                    assert_eq!(
                        case["input_scope"],
                        "JS type-bridge diagnostic outside Rust string-mutator API; all outcomes and partial values retained"
                    );
                    bridge_cases += 1;
                    bridge_events += events.len();
                }
                continue;
            }
            assert_eq!(
                case["input_scope"],
                "String mutators and already-framed transaction Buffer inputs"
            );
            core_cases += 1;
            core_events += events.len();
            let mut collector = new(
                &factory,
                DataCollectorLimits::default(),
                HeaderDecodeLimits::default(),
            )
            .await;
            tx_compare(
                &collector,
                &case["initial"],
                "actual default initial header state",
            );
            let (
                mut revision,
                mut capture_gen,
                mut parsed_gen,
                mut parses,
                mut input_bytes,
                mut input_lines,
                mut chain_complete,
            ) = (0u64, 0u64, None, 0u64, 0u64, 0u64, false);
            for (index, (event, observation)) in events.iter().zip(observations).enumerate() {
                let context = format!("{} event {index} {}", case["name"], event["kind"]);
                assert_eq!(observation["ok"], true, "{context}");
                assert!(observation["error"].is_null());
                let before = &observation["before"];
                let after = &observation["transaction"];
                tx_compare(&collector, before, &context);
                let changed = tx_store_changed(&before["header"], &after["header"]);
                match event["kind"].as_str().unwrap() {
                    "add_data" => {
                        if collector.phase() == DataPhase::Before354 {
                            collector.reset_counter_after_354().unwrap();
                        }
                        let hex = event["bytes_hex"].as_str().unwrap();
                        assert_eq!(hex.len() % 2, 0);
                        let bytes: Vec<_> = (0..hex.len())
                            .step_by(2)
                            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                            .collect();
                        let disposition = if before["header_pos"].as_u64().unwrap() > 0 {
                            LineDisposition::Body
                        } else if bytes.starts_with(b"\r\n") {
                            LineDisposition::Separator
                        } else {
                            LineDisposition::CapturedHeader
                        };
                        assert_eq!(
                            collector.observe_framed_line(&bytes, 0).await,
                            Ok(disposition),
                            "{context}"
                        );
                        if disposition == LineDisposition::CapturedHeader {
                            capture_gen += 1;
                        }
                        if disposition == LineDisposition::Separator {
                            parses += 1;
                            revision += 1;
                            parsed_gen = Some(capture_gen);
                            chain_complete = true;
                        }
                        input_lines += 1;
                        input_bytes += bytes.len() as u64;
                        wire_events += 1;
                        let stream = observation["stream_effects"].as_array().unwrap();
                        assert_eq!(stream.len(), 1);
                        assert_eq!(stream[0]["kind"], "add_line");
                        assert_eq!(stream[0]["bytes_hex"], hex);
                    }
                    "add_header" | "add_leading_header" => {
                        assert_eq!(event["key"]["kind"], "String");
                        assert_eq!(event["value"]["kind"], "String");
                        let placement = if event["kind"] == "add_header" {
                            HeaderPlacement::Append
                        } else {
                            HeaderPlacement::Prepend
                        };
                        assert_eq!(
                            collector
                                .add_header(
                                    &tx_text(&event["key"]["text"]),
                                    &tx_text(&event["value"]["text"]),
                                    placement
                                )
                                .await,
                            Ok(if changed {
                                HeaderMutationOutcome::Applied
                            } else {
                                HeaderMutationOutcome::RefusedUnsafe
                            }),
                            "{context}"
                        );
                        if changed {
                            revision += 1;
                            chain_complete = true;
                        }
                        mutation_events += 1;
                        assert!(observation["stream_effects"].as_array().unwrap().is_empty());
                    }
                    "remove_header" => {
                        assert_eq!(event["key"]["kind"], "String");
                        assert_eq!(
                            collector.remove_header(&tx_text(&event["key"]["text"])),
                            Ok(if changed {
                                HeaderMutationOutcome::Applied
                            } else {
                                HeaderMutationOutcome::Unchanged
                            }),
                            "{context}"
                        );
                        if changed {
                            revision += 1;
                            chain_complete = true;
                        }
                        mutation_events += 1;
                        assert!(observation["stream_effects"].as_array().unwrap().is_empty());
                    }
                    _ => panic!("unknown frozen actual source event"),
                }
                tx_compare(&collector, after, &context);
                assert_eq!(
                    counters(&collector),
                    (input_bytes, input_bytes, input_lines, parses, parses),
                    "{context}"
                );
                assert_eq!(collector.header_revision(), revision, "{context}");
                assert_eq!(collector.capture_generation(), capture_gen, "{context}");
                assert_eq!(
                    collector.parsed_capture_generation(),
                    parsed_gen,
                    "{context}"
                );
                let fresh = parsed_gen == Some(capture_gen)
                    || (capture_gen == 0 && collector.header_lines().is_empty());
                assert_eq!(
                    collector.header_completion().is_some(),
                    chain_complete && fresh,
                    "{context}"
                );
                if let Some(proof) = collector.header_completion() {
                    assert_eq!(proof.revision(), revision);
                    assert!(!proof.profile_epoch().is_empty());
                }
            }
            collector.close().await.unwrap();
        }
        factory.close().await.unwrap();
        assert_eq!((cases_seen, events_seen), (67, 300));
        assert_eq!((core_cases, core_events), (40, 199));
        assert_eq!((stale_cases, stale_events), (18, 74));
        assert_eq!((bridge_cases, bridge_events), (9, 27));
        assert_eq!(observed_errors, 5);
        assert_eq!((wire_events, mutation_events), (74, 125));
    }
}
