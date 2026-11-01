//! Actual unchanged native Header mutation chains, including every captured diagnostic.
//! Rust parity scope is declared by input profile, never selected by observed results.
use mailtron::header_decode::{HeaderMutationOutcome, HeaderPlacement};

#[test]
fn mutation_outcomes_and_placement_are_explicit_metadata() {
    assert_ne!(HeaderPlacement::Prepend, HeaderPlacement::Append);
    assert_ne!(
        HeaderMutationOutcome::Applied,
        HeaderMutationOutcome::Unchanged
    );
    assert_ne!(
        HeaderMutationOutcome::RefusedUnsafe,
        HeaderMutationOutcome::Unchanged
    );
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use mailtron::header_decode::{
        HeaderDecodeError, HeaderDecodeFactory, HeaderDecodeLimits, HeaderDecodePhase,
        HeaderDecodeSession,
    };
    use mailtron::raw_headers::RawHeaderLimits;
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, HashSet};
    use std::time::Duration;

    type Fields = Vec<(String, Vec<Vec<u16>>)>;
    struct TextTable {
        units: Vec<Vec<u16>>,
    }
    impl TextTable {
        fn new(fixture: &Value) -> Self {
            let mut unique = HashSet::new();
            let units = fixture["text_table"]
                .as_array()
                .expect("complete lossless string table")
                .iter()
                .map(|entry| {
                    assert_eq!(entry.as_object().expect("descriptor").len(), 2);
                    assert!(entry["utf8"].is_string() || entry["utf8"].is_null());
                    let units: Vec<_> = entry["utf16"]
                        .as_array()
                        .expect("exact units")
                        .iter()
                        .map(|unit| {
                            u16::try_from(unit.as_u64().expect("unsigned unit")).expect("u16")
                        })
                        .collect();
                    assert_eq!(
                        String::from_utf16(&units).ok().as_deref(),
                        entry["utf8"].as_str()
                    );
                    assert!(
                        unique.insert(units.clone()),
                        "one ID per exact UTF16 sequence"
                    );
                    units
                })
                .collect();
            Self { units }
        }
        fn units(&self, reference: &Value) -> &[u16] {
            assert_eq!(reference.as_object().expect("text reference").len(), 1);
            let id = usize::try_from(reference["text_ref"].as_u64().expect("unsigned text ID"))
                .expect("usize ID");
            self.units.get(id).expect("reference within full table")
        }
        fn string(&self, reference: &Value) -> String {
            String::from_utf16(self.units(reference)).expect("wellformed core raw/key input")
        }
        fn strings(&self, refs: &Value) -> Vec<String> {
            refs.as_array()
                .expect("text array")
                .iter()
                .map(|r| self.string(r))
                .collect()
        }
        fn all_refs(&self, value: &Value) {
            match value {
                Value::Object(map) if map.contains_key("text_ref") => {
                    self.units(value);
                }
                Value::Object(map) => {
                    for child in map.values() {
                        self.all_refs(child);
                    }
                }
                Value::Array(items) => {
                    for child in items {
                        self.all_refs(child);
                    }
                }
                _ => {}
            }
        }
        fn fields(&self, value: &Value) -> Fields {
            value
                .as_array()
                .expect("ordered field objects")
                .iter()
                .map(|field| {
                    (
                        self.string(&field["key"]),
                        field["values"]
                            .as_array()
                            .expect("ordered values")
                            .iter()
                            .map(|v| self.units(v).to_vec())
                            .collect(),
                    )
                })
                .collect()
        }
    }
    fn fixture() -> Value {
        serde_json::from_slice(include_bytes!("fixtures/haraka144-header-mutators.json"))
            .expect("unchanged full native capture")
    }
    fn digest(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
    fn profile_limits() -> HeaderDecodeLimits {
        HeaderDecodeLimits {
            raw_headers: RawHeaderLimits {
                max_input_bytes: 1_048_576,
                max_input_lines: 65_536,
                max_entries: 65_536,
                max_values: 131_072,
                max_output_bytes: 8_388_608,
                work_units: 64_000_000,
            },
            max_value_units: 1_048_576,
            max_decoded_values: 131_072,
            max_decoded_units: 16_777_216,
            work_units: 68_719_476_736,
            max_codec_calls: 1_048_576,
            codec_timeout: Duration::from_secs(30),
            parse_timeout: Duration::from_secs(300),
        }
    }
    #[derive(Default, Debug, PartialEq, Eq)]
    struct Store {
        list: Vec<String>,
        raw: Fields,
        decoded: Fields,
        invalid: Option<Vec<String>>,
        orphan: Option<String>,
    }
    fn source_store(table: &TextTable, observation: &Value) -> Store {
        Store {
            list: table.strings(&observation["header_list"]),
            raw: table.fields(&observation["headers"]),
            decoded: table.fields(&observation["headers_decoded"]),
            invalid: observation["invalid_headers"]["present"]
                .as_bool()
                .expect("own optional invalid list")
                .then(|| table.strings(&observation["invalid_headers"]["values"])),
            orphan: observation["orphan"]["present"]
                .as_bool()
                .expect("own negative array property")
                .then(|| table.string(&observation["orphan"]["value"])),
        }
    }
    fn raw_fields(session: &HeaderDecodeSession) -> Fields {
        session
            .raw_headers()
            .fields()
            .map(|field| {
                (
                    field.name().to_owned(),
                    field
                        .values()
                        .iter()
                        .map(|v| v.encode_utf16().collect())
                        .collect(),
                )
            })
            .collect()
    }
    fn decoded_fields(session: &HeaderDecodeSession) -> Fields {
        session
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
    fn joined(values: &[Vec<u16>]) -> Vec<u16> {
        let mut result = Vec::new();
        for (index, value) in values.iter().enumerate() {
            if index != 0 {
                result.push(10);
            }
            result.extend(value);
        }
        result
    }
    fn source_string(lines: &[String]) -> String {
        let mut result = String::new();
        for line in lines {
            result.push_str(line);
            if !line.ends_with('\n') {
                result.push('\n');
            }
        }
        result
    }
    fn assert_state(
        session: &HeaderDecodeSession,
        table: &TextTable,
        observation: &Value,
        expected: &Store,
        context: &str,
    ) {
        let raw = session.raw_headers();
        assert_eq!(raw.header_list(), expected.list, "{context}");
        assert_eq!(raw_fields(session), expected.raw, "{context}");
        assert_eq!(decoded_fields(session), expected.decoded, "{context}");
        assert_eq!(
            raw.invalid_headers(),
            expected.invalid.as_deref(),
            "{context}"
        );
        assert_eq!(
            raw.orphan_continuation(),
            expected.orphan.as_deref(),
            "{context}"
        );
        assert_eq!(
            raw.from_joined(),
            table.string(&observation["from"]["get"]),
            "{context}"
        );
        assert_eq!(
            raw.from_values().unwrap_or_default(),
            table.strings(&observation["from"]["get_all"]),
            "{context}"
        );
        assert_eq!(observation["from"]["get_all_frozen"], true);
        let from = expected
            .decoded
            .iter()
            .find(|(name, _)| name == "from")
            .map(|(_, values)| values.as_slice())
            .unwrap_or_default();
        assert_eq!(
            joined(from),
            table.units(&observation["from"]["get_decoded"]),
            "{context}"
        );
        assert_eq!(
            session
                .raw_lines_snapshot()
                .expect("bounded owned list snapshot"),
            table.strings(&observation["lines"]["values"]),
            "{context}"
        );
        assert_eq!(observation["lines"]["frozen"], true);
        assert_eq!(
            source_string(raw.header_list())
                .encode_utf16()
                .collect::<Vec<_>>(),
            table.units(&observation["string"]),
            "{context}"
        );
    }
    fn closure(fixture: &Value) -> BTreeMap<String, String> {
        fixture["source"]["loaded_modules"]
            .as_array()
            .expect("all actually loaded modules")
            .iter()
            .map(|item| {
                (
                    item["relative_path"]
                        .as_str()
                        .expect("relative module path")
                        .to_owned(),
                    item["sha256"].as_str().expect("exact file hash").to_owned(),
                )
            })
            .collect()
    }
    #[test]
    fn all_input_profiles_and_lossless_text_references_are_frozen_without_result_filtering() {
        let bytes = include_bytes!("fixtures/haraka144-header-mutators.json");
        assert_eq!(bytes.len(), 15_691_293);
        assert_eq!(
            digest(bytes),
            "c97e63ab977dcef3cb542c87542b1dca643917e516bb1ad0219cd97d3bfefc4e"
        );
        let fixture = fixture();
        let table = TextTable::new(&fixture);
        assert_eq!(table.units.len(), 2126);
        table.all_refs(&fixture["cases"]);
        table.all_refs(&fixture["diagnostics"]);
        table.all_refs(&fixture["native_witness"]);
        assert_eq!(fixture["protocol"], "header-mutators-reference-v1");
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
            "2c0e3e03746051d08edf60627b8a76b76c7004e465239428089ccf4bc6db403f"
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
            table.string(&fixture["native_witness"]["source_try_convert"]),
            "あ"
        );
        let reference: Value =
            serde_json::from_slice(include_bytes!("fixtures/haraka144-raw-headers.json"))
                .expect("existing full header source reference");
        assert_eq!(closure(&fixture).len(), 55);
        assert_eq!(closure(&fixture), closure(&reference));
        let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        let mut errors: BTreeMap<String, usize> = BTreeMap::new();
        let mut names = HashSet::new();
        for case in fixture["cases"].as_array().expect("all cases") {
            assert!(names.insert(case["name"].as_str().unwrap()));
            let scope = case["scope"].as_str().expect("predeclared input profile");
            let events = case["operations"].as_array().expect("all operations");
            let observations = case["observations"]
                .as_array()
                .expect("all outcomes including diagnostics");
            assert_eq!(events.len(), observations.len());
            let count = counts.entry(scope.to_owned()).or_default();
            count.0 += 1;
            count.1 += events.len();
            for (event, observation) in events.iter().zip(observations) {
                if scope == "core-utf8-keys" {
                    assert_eq!(observation["ok"], true);
                    assert!(observation["error"].is_null());
                    if event["method"] != "parse" {
                        for arg in event["args"].as_array().unwrap() {
                            assert_eq!(arg["kind"], "String");
                        }
                    }
                }
                if observation["ok"] == false {
                    *errors
                        .entry(table.string(&observation["error"]["name"]))
                        .or_default() += 1;
                }
            }
        }
        assert_eq!(names.len(), 394);
        assert_eq!(
            counts,
            BTreeMap::from([
                ("core-utf8-keys".into(), (382, 6347)),
                ("diagnostic-illformed-key".into(), (4, 24)),
                ("diagnostic-nonstring-caller".into(), (7, 56)),
                ("diagnostic-runtime-resource-profile".into(), (1, 5)),
            ])
        );
        assert_eq!(
            errors,
            BTreeMap::from([("TypeError".into(), 38), ("RangeError".into(), 1)])
        );
        let declared = fixture["declared_profiles"]
            .as_array()
            .expect("declared input scope counts");
        for item in declared {
            assert_eq!(
                counts[item["scope"].as_str().unwrap()],
                (
                    item["sequences"].as_u64().unwrap() as usize,
                    item["operations"].as_u64().unwrap() as usize
                )
            );
        }
    }

    #[tokio::test]
    async fn every_core_native_mutation_chain_matches_full_store_getters_and_owned_history() {
        let fixture = fixture();
        let table = TextTable::new(&fixture);
        let factory = HeaderDecodeFactory::new()
            .await
            .expect("concrete installed verified native worker");
        let mut sequences = 0;
        let mut operations = 0;
        let mut diagnostic_sequences = 0;
        let mut diagnostic_operations = 0;
        for case in fixture["cases"].as_array().unwrap() {
            // Scope selected exclusively by declared input shape, never a source outcome.
            if case["scope"] != "core-utf8-keys" {
                diagnostic_sequences += 1;
                diagnostic_operations += case["operations"].as_array().unwrap().len();
                continue;
            }
            sequences += 1;
            let mut session = factory
                .session(profile_limits())
                .await
                .expect("explicit source-corpus resource profile");
            let mut previous = Store::default();
            let mut revision = 0u64;
            let mut phase = HeaderDecodePhase::Ready;
            let mut retained: Vec<(usize, Vec<Vec<u16>>)> = Vec::new();
            for (index, (event, observation)) in case["operations"]
                .as_array()
                .unwrap()
                .iter()
                .zip(case["observations"].as_array().unwrap())
                .enumerate()
            {
                let context = format!("{} operation {index} {}", case["name"], event["method"]);
                let expected = source_store(&table, observation);
                let changed = previous != expected;
                assert_eq!(observation["ok"], true, "{context}");
                let method = event["method"].as_str().unwrap();
                let args = event["args"].as_array();
                match method {
                    "parse" => {
                        let lines = table.strings(&Value::Array(
                            event["lines"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|arg| arg["text"].clone())
                                .collect(),
                        ));
                        let refs: Vec<_> = lines.iter().map(String::as_str).collect();
                        session
                            .parse_headers(&refs)
                            .await
                            .unwrap_or_else(|error| panic!("{context}: {error:?}"));
                        revision += 1;
                        phase = HeaderDecodePhase::Complete;
                        assert_eq!(observation["result"]["kind"], "Undefined");
                    }
                    "add" | "add_end" => {
                        let args = args.unwrap();
                        let key = table.string(&args[0]["text"]);
                        let placement = if method == "add" {
                            HeaderPlacement::Prepend
                        } else {
                            HeaderPlacement::Append
                        };
                        let result = if args[1]["input_kind"] == "utf16-units" {
                            session
                                .add_header_units(&key, table.units(&args[1]["text"]), placement)
                                .await
                        } else {
                            session
                                .add_header(&key, &table.string(&args[1]["text"]), placement)
                                .await
                        };
                        let expected_outcome = if changed {
                            HeaderMutationOutcome::Applied
                        } else {
                            HeaderMutationOutcome::RefusedUnsafe
                        };
                        assert_eq!(result, Ok(expected_outcome), "{context}");
                        if changed {
                            revision += 1;
                            phase = HeaderDecodePhase::Complete;
                        }
                        assert_eq!(observation["result"]["kind"], "Undefined");
                    }
                    "remove" => {
                        let key = table.string(&args.unwrap()[0]["text"]);
                        assert_eq!(
                            session.remove_header(&key),
                            Ok(if changed {
                                HeaderMutationOutcome::Applied
                            } else {
                                HeaderMutationOutcome::Unchanged
                            }),
                            "{context}"
                        );
                        if changed {
                            revision += 1;
                            phase = HeaderDecodePhase::Complete;
                        }
                        assert_eq!(observation["result"]["kind"], "Undefined");
                    }
                    "get" | "get_all" => {
                        let key = table.string(&args.unwrap()[0]["text"]);
                        let values = session
                            .raw_values_snapshot(&key)
                            .expect("bounded independent raw value copy");
                        let units: Vec<Vec<u16>> = values
                            .iter()
                            .map(|value| value.encode_utf16().collect())
                            .collect();
                        if method == "get" {
                            assert_eq!(
                                joined(&units),
                                table.units(&observation["result"]["text"]),
                                "{context}"
                            );
                        } else {
                            assert_eq!(observation["result"]["kind"], "Array");
                            assert_eq!(observation["result"]["frozen"], true);
                            assert_eq!(
                                units,
                                observation["result"]["values"]
                                    .as_array()
                                    .unwrap()
                                    .iter()
                                    .map(|v| table.units(v).to_vec())
                                    .collect::<Vec<_>>(),
                                "{context}"
                            );
                            retained.push((index, units));
                        }
                    }
                    "get_decoded" => {
                        let key = table.string(&args.unwrap()[0]["text"]).to_lowercase();
                        let fields = decoded_fields(&session);
                        let values = fields
                            .iter()
                            .find(|(name, _)| name == &key)
                            .map(|(_, values)| values.as_slice())
                            .unwrap_or_default();
                        assert_eq!(
                            joined(values),
                            table.units(&observation["result"]["text"]),
                            "{context}"
                        );
                    }
                    "lines" => {
                        let values = session
                            .raw_lines_snapshot()
                            .expect("bounded owned lines copy");
                        let units: Vec<Vec<u16>> = values
                            .iter()
                            .map(|value| value.encode_utf16().collect())
                            .collect();
                        assert_eq!(observation["result"]["kind"], "Array");
                        assert_eq!(observation["result"]["frozen"], true);
                        assert_eq!(
                            units,
                            observation["result"]["values"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|v| table.units(v).to_vec())
                                .collect::<Vec<_>>(),
                            "{context}"
                        );
                        retained.push((index, units));
                    }
                    "toString" => {
                        assert_eq!(
                            source_string(
                                &session.raw_lines_snapshot().expect("owned source lines")
                            )
                            .encode_utf16()
                            .collect::<Vec<_>>(),
                            table.units(&observation["result"]["text"]),
                            "{context}"
                        );
                    }
                    _ => panic!("unrecognized frozen method"),
                }
                assert_state(&session, &table, observation, &expected, &context);
                assert_eq!(session.revision(), revision, "{context}");
                assert_eq!(session.phase(), phase, "{context}");
                assert_eq!(
                    session.completion().is_some(),
                    phase == HeaderDecodePhase::Complete,
                    "{context}"
                );
                if let Some(proof) = session.completion() {
                    assert_eq!(proof.revision(), revision);
                    assert_eq!(
                        proof.profile_epoch(),
                        "2f47b1752524dd4defeb27a7b06d8e5406e3e427cebb08bffce3600c8071e85f"
                    );
                }
                let saved = observation["retained_reads"]
                    .as_array()
                    .expect("all previous frozen array reads");
                assert_eq!(saved.len(), retained.len());
                for ((saved_index, saved_units), source) in retained.iter().zip(saved) {
                    assert_eq!(
                        *saved_index,
                        source["operation_index"].as_u64().unwrap() as usize
                    );
                    assert_eq!(source["result"]["frozen"], true);
                    assert_eq!(
                        *saved_units,
                        source["result"]["values"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|v| table.units(v).to_vec())
                            .collect::<Vec<_>>(),
                        "{context}: historical snapshot must not become a live view"
                    );
                }
                previous = expected;
                operations += 1;
            }
            session.close().await.expect("release session only");
            assert!(session.completion().is_none());
        }
        assert_eq!((sequences, operations), (382, 6347));
        assert_eq!((diagnostic_sequences, diagnostic_operations), (12, 85));
        factory
            .close()
            .await
            .expect("kill and reap verified worker");
    }

    #[tokio::test]
    async fn noops_keep_ready_or_complete_and_owned_readers_never_change_revision() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut session = factory
            .session(HeaderDecodeLimits::default())
            .await
            .unwrap();
        assert_eq!(
            session
                .add_header("__proto__", "refused", HeaderPlacement::Prepend)
                .await,
            Ok(HeaderMutationOutcome::RefusedUnsafe)
        );
        assert_eq!(
            session.remove_header("missing"),
            Ok(HeaderMutationOutcome::Unchanged)
        );
        assert_eq!(session.revision(), 0);
        assert_eq!(session.phase(), HeaderDecodePhase::Ready);
        assert!(session.completion().is_none());
        assert_eq!(
            session.add_header("X", "ok", HeaderPlacement::Append).await,
            Ok(HeaderMutationOutcome::Applied)
        );
        let values = session.raw_values_snapshot("x").unwrap();
        let lines = session.raw_lines_snapshot().unwrap();
        assert_eq!(values, vec!["ok"]);
        assert_eq!(lines, vec!["X: ok\n"]);
        assert_eq!(
            session
                .add_header(" constructor ", "refused", HeaderPlacement::Append)
                .await,
            Ok(HeaderMutationOutcome::RefusedUnsafe)
        );
        assert_eq!(
            session.remove_header("missing"),
            Ok(HeaderMutationOutcome::Unchanged)
        );
        assert_eq!(session.revision(), 1);
        assert_eq!(session.phase(), HeaderDecodePhase::Complete);
        assert!(session.completion().is_some());
        assert_eq!(
            session.remove_header("x"),
            Ok(HeaderMutationOutcome::Applied)
        );
        assert_eq!(session.revision(), 2);
        assert!(session.completion().is_some());
        assert!(session.raw_lines_snapshot().unwrap().is_empty());
        assert_eq!(values, vec!["ok"]);
        assert_eq!(lines, vec!["X: ok\n"]);
        assert_eq!(session.revision(), 2);
        session.close().await.unwrap();
        assert_eq!(
            session.remove_header("missing"),
            Err(HeaderDecodeError::InvalidState)
        );
        assert_eq!(
            session
                .add_header("__proto__", "refused", HeaderPlacement::Append)
                .await,
            Err(HeaderDecodeError::InvalidState)
        );
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn post_raw_decoder_limit_keeps_raw_map_empty_decoded_key_and_old_list() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let limits = HeaderDecodeLimits {
            max_value_units: 8,
            ..HeaderDecodeLimits::default()
        };
        let mut session = factory.session(limits).await.unwrap();
        session
            .add_header("A", "ok", HeaderPlacement::Append)
            .await
            .unwrap();
        assert_eq!(
            session
                .add_header("B", "a*=b", HeaderPlacement::Prepend)
                .await,
            Err(HeaderDecodeError::LimitExceeded)
        );
        assert_eq!(session.revision(), 2);
        assert_eq!(session.phase(), HeaderDecodePhase::Failed);
        assert!(session.completion().is_none());
        assert_eq!(session.raw_values_snapshot("b").unwrap(), vec!["a*=b"]);
        assert_eq!(session.raw_lines_snapshot().unwrap(), vec!["A: ok\n"]);
        assert_eq!(
            decoded_fields(&session),
            vec![("a".into(), vec![vec![111, 107]]), ("b".into(), vec![])]
        );
        assert_eq!(
            session.remove_header("b"),
            Err(HeaderDecodeError::InvalidState)
        );
        assert_eq!(
            session.parse_headers(&[]).await,
            Err(HeaderDecodeError::InvalidState)
        );
        session.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn codec_call_budget_is_not_reset_between_successful_mutators() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let limits = HeaderDecodeLimits {
            max_codec_calls: 1,
            ..HeaderDecodeLimits::default()
        };
        let mut session = factory.session(limits).await.unwrap();
        session
            .add_header("A", "=?UTF-8?Q?A?=", HeaderPlacement::Append)
            .await
            .unwrap();
        assert_eq!(
            session
                .add_header("B", "=?UTF-8?Q?B?=", HeaderPlacement::Append)
                .await,
            Err(HeaderDecodeError::LimitExceeded)
        );
        assert_eq!(session.revision(), 2);
        assert_eq!(
            session.raw_lines_snapshot().unwrap(),
            vec!["A: =?UTF-8?Q?A?=\n"]
        );
        assert_eq!(
            decoded_fields(&session),
            vec![("a".into(), vec![vec![65]]), ("b".into(), vec![])]
        );
        assert!(session.completion().is_none());
        session.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn changing_content_type_decodes_only_the_new_value_until_a_real_parse() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut session = factory
            .session(HeaderDecodeLimits::default())
            .await
            .unwrap();
        session
            .parse_headers(&[
                "Subject: \u{80}\n",
                "Content-Type: text/plain; charset=windows-1252\n",
            ])
            .await
            .unwrap();
        assert_eq!(
            decoded_fields(&session)[0],
            ("subject".into(), vec![vec![0x20ac]])
        );
        session.remove_header("content-type").unwrap();
        session
            .add_header(
                "Content-Type",
                "text/plain; charset=UTF-8",
                HeaderPlacement::Append,
            )
            .await
            .unwrap();
        assert_eq!(session.revision(), 3);
        assert!(session.completion().is_some());
        assert_eq!(
            decoded_fields(&session)[0],
            ("subject".into(), vec![vec![0x20ac]])
        );
        session.parse_headers(&[]).await.unwrap();
        assert_eq!(session.revision(), 4);
        assert_eq!(
            decoded_fields(&session)[0],
            ("subject".into(), vec![vec![0x20ac], vec![0x80], vec![0x80]])
        );
        session.close().await.unwrap();
        factory.close().await.unwrap();
    }
}
