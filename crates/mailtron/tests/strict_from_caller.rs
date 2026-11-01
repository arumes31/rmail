//! Actual strict_from caller evidence and its real parser/codec projections.
//! Recording callback roles are not a database, SmtpAuthGrant or Rust policy adapter.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write;

fn fixture() -> Value {
    serde_json::from_slice(include_bytes!("fixtures/strict-from-caller.json"))
        .expect("unmodified full caller capture")
}
struct Texts {
    units: Vec<Vec<u16>>,
}
impl Texts {
    fn new(value: &Value) -> Self {
        let mut seen = HashSet::new();
        let units = value["text_table"]
            .as_array()
            .expect("lossless table")
            .iter()
            .map(|entry| {
                assert_eq!(entry.as_object().unwrap().len(), 2);
                assert!(entry["utf8"].is_string() || entry["utf8"].is_null());
                let units: Vec<_> = entry["utf16"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|u| u16::try_from(u.as_u64().unwrap()).unwrap())
                    .collect();
                assert_eq!(
                    String::from_utf16(&units).ok().as_deref(),
                    entry["utf8"].as_str()
                );
                assert!(seen.insert(units.clone()));
                units
            })
            .collect();
        Self { units }
    }
    fn units(&self, value: &Value) -> &[u16] {
        assert_eq!(value.as_object().expect("text reference").len(), 1);
        self.units
            .get(usize::try_from(value["text_ref"].as_u64().unwrap()).unwrap())
            .expect("text ID within full table")
    }
    fn text(&self, value: &Value) -> String {
        String::from_utf16(self.units(value)).expect("wellformed typed text")
    }
    fn tagged_text(&self, value: &Value) -> String {
        assert_eq!(value["kind"], "String");
        self.text(&value["text"])
    }
    #[cfg(target_os = "linux")]
    fn strings(&self, value: &Value) -> Vec<String> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|v| self.text(v))
            .collect()
    }
    fn refs(&self, value: &Value) -> usize {
        match value {
            Value::Object(map) if map.contains_key("text_ref") => {
                self.units(value);
                1
            }
            Value::Object(map) => map.values().map(|v| self.refs(v)).sum(),
            Value::Array(items) => items.iter().map(|v| self.refs(v)).sum(),
            _ => 0,
        }
    }
    fn property<'a>(&self, object: &'a Value, name: &str) -> Option<&'a Value> {
        assert_eq!(object["kind"], "Object");
        object["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| self.text(&p["key"]) == name)
            .map(|p| &p["value"])
    }
    fn required<'a>(&self, object: &'a Value, name: &str) -> &'a Value {
        self.property(object, name)
            .unwrap_or_else(|| panic!("missing captured property {name}"))
    }
    fn packed(&self, value: &Value, seen: &mut HashSet<u64>) -> usize {
        let mut references = 0;
        match value["kind"].as_str().expect("packed value kind") {
            "String" => {
                self.units(&value["text"]);
            }
            "Undefined" | "Null" => {}
            "Boolean" => {
                assert!(value["value"].is_boolean());
            }
            "Number" => {
                assert!(
                    value["value"].is_number()
                        || matches!(
                            value["value"].as_str(),
                            Some("NaN" | "Infinity" | "-Infinity")
                        )
                );
            }
            "RoleReference" => {
                assert!(value["role"].is_string());
            }
            "Function" => {
                self.units(&value["name"]);
            }
            "GraphReference" => {
                assert!(
                    seen.contains(&value["id"].as_u64().unwrap()),
                    "graph reference resolves within this pack invocation"
                );
                references += 1;
            }
            "Object" | "Array" => {
                let id = value["id"].as_u64().unwrap();
                assert_eq!(id, seen.len() as u64);
                assert!(seen.insert(id));
                if value["kind"] == "Object" {
                    let mut keys = HashSet::new();
                    for property in value["properties"].as_array().unwrap() {
                        assert!(keys.insert(self.units(&property["key"]).to_vec()));
                        references += self.packed(&property["value"], seen);
                    }
                } else {
                    for item in value["values"].as_array().unwrap() {
                        references += self.packed(item, seen);
                    }
                }
            }
            _ => panic!("unknown captured packed-value shape"),
        }
        references
    }
    fn graph_roots(&self, value: &Value) -> usize {
        match value {
            Value::Object(map) if map.contains_key("kind") => {
                self.packed(value, &mut HashSet::new())
            }
            Value::Object(map) => map.values().map(|v| self.graph_roots(v)).sum(),
            Value::Array(items) => items.iter().map(|v| self.graph_roots(v)).sum(),
            _ => 0,
        }
    }
}
fn closure(value: &Value) -> BTreeMap<String, String> {
    value["source"]["loaded_modules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["relative_path"].as_str().unwrap().to_owned(),
                m["sha256"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}
#[test]
fn all_caller_scopes_text_graphs_and_deliveries_remain_complete_source_evidence() {
    let bytes = include_bytes!("fixtures/strict-from-caller.json");
    assert_eq!(bytes.len(), 739_800);
    let mut digest = String::new();
    for byte in Sha256::digest(bytes) {
        write!(&mut digest, "{byte:02x}").unwrap();
    }
    assert_eq!(
        digest,
        "7c82282b81f10fe8db9b7303ba9b112e51f54c1791dc94f80cf2bdf6d3278e37"
    );
    let value = fixture();
    let texts = Texts::new(&value);
    assert_eq!(texts.units.len(), 193);
    assert_eq!(texts.refs(&value), 9890);
    assert!(
        texts.graph_roots(&value) > 0,
        "group cycles/shared objects must not be flattened"
    );
    assert_eq!(value["protocol"], "strict-from-caller-reference-v1");
    assert_eq!(value["declared_case_count"], 110);
    assert_eq!(
        value["input_cases_sha256"],
        "70c1444db4e4d24303586e3b4f007cfd9cf2d47dacf9c7de1b47fa3f7fb774ea"
    );
    assert_eq!(value["runtime"]["node"], "v24.22.1");
    assert_eq!(value["runtime"]["unicode"], "17.0");
    assert_eq!(value["runtime"]["icu"], "78.3");
    assert_eq!(value["runtime"]["modules"], "137");
    assert_eq!(value["runtime"]["napi"], "10");
    assert_eq!(
        value["runtime"]["node_sha256"],
        "e32e2d16081cf644f88392934288086e7662529d0d43277c34f7aad2207cfafb"
    );
    assert_eq!(
        value["source"]["generator_sha256"],
        "c9a6aee700d07fe0e2abb961d4c67e672ab1d815972fc33d2a4ea0262edebfb4"
    );
    assert_eq!(
        value["source"]["stage_manifest_sha256"],
        "0b6b0c39c8f2137cd775c1dd9b797921add6a6d5d510c0c89e6911f63c49ca1f"
    );
    assert_eq!(
        value["source"]["strict_from_sha256"],
        "6d563d925a8a1cce6705fdc1e797bc4d658a9e9116f0d1e065a48b5bb333f408"
    );
    assert_eq!(value["source"]["source_bytes_unmodified"], true);
    assert_eq!(value["source"]["native_profile"], "native-present");
    assert_eq!(value["source"]["native_iconv_loaded"], true);
    assert_eq!(
        value["source"]["selected_binding_sha256"],
        "3b3f7719e0544f85123b0864a48118e1a7434b285c525815ec034d45c0d46019"
    );
    assert!(
        value["roles"]["lookups"]
            .as_str()
            .unwrap()
            .contains("no DB implementation")
    );
    assert!(
        value["roles"]["results"]
            .as_str()
            .unwrap()
            .contains("not actual ResultStore")
    );
    assert_eq!(value["native_witness"]["native_present"], true);
    assert_eq!(
        value["native_witness"]["native_absent_process_executed"],
        false
    );
    assert_eq!(value["native_witness"]["lite_supported"], false);
    assert_eq!(
        texts.text(&value["native_witness"]["actual_header_subject_decoded"]),
        "あ"
    );
    let old: Value =
        serde_json::from_slice(include_bytes!("fixtures/haraka144-data-headers.json")).unwrap();
    let mut expected_closure = closure(&old);
    expected_closure.insert(
        "haraka/node_modules/haraka-constants/index.js".into(),
        "59f177e629a7987c137edac0b398e96e0dd1472616c657c054347fda0bf9df50".into(),
    );
    assert_eq!(closure(&value).len(), 55);
    assert_eq!(closure(&value), expected_closure);
    let mut scopes: BTreeMap<String, usize> = BTreeMap::new();
    let mut names = HashSet::new();
    let (mut deliveries, mut next_count, mut caller_ok, mut caller_throw, mut pending_cases) =
        (0, 0, 0, 0, 0);
    let mut multiple_next = Vec::new();
    for case in value["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        assert!(names.insert(name));
        *scopes
            .entry(case["scope"].as_str().unwrap().to_owned())
            .or_default() += 1;
        assert_eq!(case["input_definition_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(case["registration"]["ok"], true);
        assert_eq!(
            case["actual_header_before"], case["actual_header_after"],
            "caller/library reads do not mutate the actual header"
        );
        match case["source_invocation"]["ok"].as_bool() {
            Some(true) => caller_ok += 1,
            Some(false) => caller_throw += 1,
            None => panic!("all captured calls were actually invoked"),
        }
        let events = case["events"].as_array().unwrap();
        for (index, event) in events.iter().enumerate() {
            assert_eq!(event["index"].as_u64().unwrap() as usize, index);
        }
        let actual_next: Vec<_> = events
            .iter()
            .filter(|e| e["event"] == "next")
            .map(|e| e["arguments"].clone())
            .collect();
        assert_eq!(actual_next, *case["next_calls"].as_array().unwrap());
        next_count += actual_next.len();
        if actual_next.len() > 1 {
            multiple_next.push(name);
        }
        let ends: Vec<_> = events
            .iter()
            .filter(|e| e["event"] == "lookup.delivery.end")
            .collect();
        assert_eq!(ends.len(), case["deliveries"].as_array().unwrap().len());
        for (delivery, end) in case["deliveries"].as_array().unwrap().iter().zip(ends) {
            assert_eq!(
                texts.tagged_text(&end["arguments"][0]),
                delivery["channel"].as_str().unwrap()
            );
            assert_eq!(end["arguments"][1]["value"], delivery["response_index"]);
            assert_eq!(end["arguments"][2]["value"], delivery["outcome"]["ok"]);
            assert!(matches!(
                delivery["scheduling"].as_str(),
                Some("sync-role-delivery" | "deferred-explicit-driver-step")
            ));
            let start = events
                .iter()
                .find(|e| {
                    e["event"] == "lookup.delivery.begin"
                        && texts.tagged_text(&e["arguments"][0])
                            == delivery["channel"].as_str().unwrap()
                        && e["arguments"][1]["value"] == delivery["response_index"]
                })
                .expect("every delivery has its actual begin record");
            assert_eq!(
                texts.tagged_text(&start["arguments"][2]),
                delivery["scheduling"].as_str().unwrap()
            );
            deliveries += 1;
        }
        let mut had_pending = false;
        for pending in case["pending_lookups"].as_array().unwrap() {
            let channel = pending["channel"].as_str().unwrap();
            let calls = events
                .iter()
                .filter(|e| {
                    e["event"] == "lookup.call" && texts.tagged_text(&e["arguments"][0]) == channel
                })
                .count();
            let delivered = case["deliveries"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|d| d["channel"] == channel)
                .count();
            assert_eq!(pending["calls"].as_u64().unwrap() as usize, calls);
            assert_eq!(pending["delivered"].as_u64().unwrap() as usize, delivered);
            assert_eq!(
                pending["callbacks_not_delivered"],
                calls > 0 && delivered == 0
            );
            had_pending |= calls > 0 && delivered == 0;
        }
        pending_cases += usize::from(had_pending);
    }
    assert_eq!(
        scopes,
        BTreeMap::from([
            ("typed-caller-core".into(), 92),
            ("diagnostic-shape-truthiness".into(), 12),
            ("diagnostic-declared-callback-schedule".into(), 6)
        ])
    );
    for declared in value["declared_profiles"].as_array().unwrap() {
        assert_eq!(
            scopes[declared["scope"].as_str().unwrap()],
            declared["sequences"].as_u64().unwrap() as usize
        );
    }
    assert_eq!(names.len(), 110);
    assert_eq!(
        (
            caller_ok,
            caller_throw,
            deliveries,
            next_count,
            pending_cases
        ),
        (100, 10, 47, 97, 2)
    );
    assert_eq!(
        multiple_next,
        vec![
            "schedule-multiple-user-callbacks",
            "schedule-multiple-redirect-callbacks"
        ]
    );
}

fn normalized(user: &str, host: &str) -> String {
    use mailtron::sender_normalization::{javascript_lowercase, punycode_to_ascii};
    let host = punycode_to_ascii(host).expect("bounded actual host projection");
    javascript_lowercase(&format!("{user}@{host}")).expect("whole address JS lowercase")
}
fn compare_mailbox(
    texts: &Texts,
    actual: &mailtron::header_address::HeaderMailbox,
    source: &Value,
    group: Option<(&[u16], u64)>,
) {
    for (name, actual) in [
        ("user", actual.user()),
        ("host", actual.host()),
        ("original_host", actual.original_host()),
        ("original", actual.original()),
        ("comment", actual.comment()),
    ] {
        assert_eq!(
            actual,
            texts.tagged_text(texts.required(source, name)),
            "actual parsed mailbox property {name}"
        );
    }
    assert_eq!(
        actual.phrase().as_utf16(),
        texts.units(&texts.required(source, "phrase")["text"])
    );
    if let Some(flag) = texts.property(source, "is_utf8") {
        assert_eq!(flag["kind"], "Boolean");
        assert_eq!(actual.is_utf8(), flag["value"].as_bool().unwrap());
    } else {
        assert!(!actual.is_utf8());
    }
    let source_group = texts.required(source, "group");
    if let Some((phrase, id)) = group {
        assert_eq!(source_group["kind"], "GraphReference");
        assert_eq!(source_group["id"].as_u64().unwrap(), id);
        assert_eq!(actual.group_phrase().unwrap().as_utf16(), phrase);
    } else {
        assert_eq!(source_group["kind"], "Null");
        assert!(actual.group_phrase().is_none());
    }
}
#[test]
fn existing_parsers_and_normalizers_match_additional_typed_raw_from_projections() {
    use mailtron::{
        envelope_address::{EnvelopeProfile, parse_envelope},
        header_address::{HeaderItem, HeaderLimits, HeaderOptions, parse_header},
        sender_normalization::javascript_lowercase,
    };
    let value = fixture();
    let texts = Texts::new(&value);
    let (
        mut typed,
        mut falsy,
        mut parsed_ok,
        mut parse_errors,
        mut first_groups,
        mut mail_ok,
        mut header_ok,
        mut login_ok,
    ) = (0, 0, 0, 0, 0, 0, 0, 0);
    for case in value["cases"].as_array().unwrap() {
        if case["scope"] != "typed-caller-core" {
            continue;
        }
        typed += 1;
        let input = &case["input"];
        let extra = &case["additional_observations"];
        let comparisons = &extra["comparisons"];
        let mail = texts.required(input, "mail");
        let mail_kind = texts.tagged_text(texts.required(mail, "kind"));
        if mail_kind == "path" {
            let profile = if texts.required(mail, "postel")["value"] == true {
                EnvelopeProfile::Postel
            } else {
                EnvelopeProfile::Strict
            };
            let parsed = parse_envelope(&texts.tagged_text(texts.required(mail, "value")), profile)
                .expect("actual Address constructor succeeded");
            assert_eq!(case["mail_preparation"]["ok"], true);
            let source = &case["mail_preparation"]["returned"];
            assert_eq!(
                parsed.user(),
                texts.tagged_text(texts.required(source, "user"))
            );
            assert_eq!(
                parsed.host(),
                texts.tagged_text(texts.required(source, "host"))
            );
            assert_eq!(comparisons["mail"]["ok"], true);
            assert_eq!(
                normalized(parsed.user(), parsed.host()),
                texts.tagged_text(&comparisons["mail"]["returned"])
            );
            if parsed.is_null() {
                assert_eq!(normalized(parsed.user(), parsed.host()), "@");
            }
            mail_ok += 1;
        } else {
            assert!(matches!(
                mail_kind.as_str(),
                "missing" | "null" | "undefined"
            ));
            assert_eq!(comparisons["mail"]["ok"], false);
        }
        let raw = texts.text(&extra["raw_from"]);
        assert_eq!(
            raw,
            texts.text(&case["actual_header_before"]["from"]["raw"])
        );
        let projected = &extra["actual_parsed_from"];
        if raw.is_empty() {
            assert_eq!(projected["attempted"], false);
            assert_eq!(projected["reason"], "falsy-raw-from");
            assert_eq!(comparisons["header"]["ok"], false);
            falsy += 1;
        } else {
            let parsed = parse_header(&raw, HeaderOptions::default(), HeaderLimits::default());
            if projected["ok"] == false {
                assert!(parsed.is_err(), "{}: source parse failed", case["name"]);
                assert_eq!(comparisons["header"]["ok"], false);
                parse_errors += 1;
            } else {
                let parsed = parsed.unwrap_or_else(|e| panic!("{}: {e:?}", case["name"]));
                let source = &projected["returned"];
                assert_eq!(source["kind"], "Array");
                let source_items = source["values"].as_array().unwrap();
                assert_eq!(parsed.len(), source_items.len());
                for (actual, source) in parsed.iter().zip(source_items) {
                    match actual {
                        HeaderItem::Mailbox(mailbox) => {
                            compare_mailbox(&texts, mailbox, source, None)
                        }
                        HeaderItem::Group(group) => {
                            assert_eq!(
                                group.phrase().as_utf16(),
                                texts.units(&texts.required(source, "phrase")["text"])
                            );
                            let members = texts.required(source, "addresses");
                            assert_eq!(members["kind"], "Array");
                            let source_members = members["values"].as_array().unwrap();
                            assert_eq!(group.members().len(), source_members.len());
                            for (actual, member) in group.members().iter().zip(source_members) {
                                compare_mailbox(
                                    &texts,
                                    actual,
                                    member,
                                    Some((
                                        group.phrase().as_utf16(),
                                        source["id"].as_u64().unwrap(),
                                    )),
                                );
                            }
                        }
                    }
                }
                match parsed.first() {
                    Some(HeaderItem::Mailbox(first)) => {
                        assert_eq!(comparisons["header"]["ok"], true);
                        assert_eq!(
                            normalized(first.user(), first.host()),
                            texts.tagged_text(&comparisons["header"]["returned"])
                        );
                        header_ok += 1;
                    }
                    Some(HeaderItem::Group(_)) => {
                        assert_eq!(comparisons["header"]["ok"], false);
                        assert_eq!(
                            texts.text(&comparisons["header"]["error"]["name"]),
                            "TypeError"
                        );
                        first_groups += 1;
                    }
                    None => {
                        assert_eq!(comparisons["header"]["ok"], false);
                    }
                }
                parsed_ok += 1;
            }
        }
        let results = texts.required(input, "results");
        let login = texts
            .property(results, "auth")
            .and_then(|auth| texts.property(auth, "user"));
        if let Some(login) = login {
            assert_eq!(login["kind"], "String");
            assert_eq!(comparisons["login"]["ok"], true);
            assert_eq!(
                javascript_lowercase(&texts.tagged_text(login)).unwrap(),
                texts.tagged_text(&comparisons["login"]["returned"])
            );
            login_ok += 1;
        } else {
            assert_eq!(comparisons["login"]["ok"], false);
        }
    }
    assert_eq!(
        (
            typed,
            falsy,
            parsed_ok,
            parse_errors,
            first_groups,
            mail_ok,
            header_ok,
            login_ok
        ),
        (92, 40, 49, 3, 2, 86, 47, 68)
    );
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use mailtron::header_decode::{
        HeaderDecodeFactory, HeaderDecodeLimits, HeaderDecodeSession, HeaderPlacement,
    };
    fn fields(texts: &Texts, value: &Value) -> Vec<(String, Vec<Vec<u16>>)> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|field| {
                (
                    texts.text(&field["key"]),
                    field["values"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| texts.units(v).to_vec())
                        .collect(),
                )
            })
            .collect()
    }
    fn compare(session: &HeaderDecodeSession, texts: &Texts, source: &Value) {
        let raw = session.raw_headers();
        assert_eq!(raw.header_list(), texts.strings(&source["header_list"]));
        assert_eq!(
            raw.fields()
                .map(|f| (
                    f.name().to_owned(),
                    f.values()
                        .iter()
                        .map(|v| v.encode_utf16().collect::<Vec<_>>())
                        .collect::<Vec<_>>()
                ))
                .collect::<Vec<_>>(),
            fields(texts, &source["headers"])
        );
        assert_eq!(
            session
                .decoded_fields()
                .map(|f| (
                    f.name().to_owned(),
                    f.values()
                        .iter()
                        .map(|v| v.as_utf16().to_vec())
                        .collect::<Vec<_>>()
                ))
                .collect::<Vec<_>>(),
            fields(texts, &source["headers_decoded"])
        );
        let invalid = source["invalid_headers"]["present"]
            .as_bool()
            .unwrap()
            .then(|| texts.strings(&source["invalid_headers"]["values"]));
        let orphan = source["orphan"]["present"]
            .as_bool()
            .unwrap()
            .then(|| texts.text(&source["orphan"]["value"]));
        assert_eq!(raw.invalid_headers(), invalid.as_deref());
        assert_eq!(raw.orphan_continuation(), orphan.as_deref());
        assert_eq!(raw.from_joined(), texts.text(&source["from"]["raw"]));
        assert_eq!(
            raw.from_values().unwrap_or_default(),
            texts.strings(&source["from"]["all"])
        );
        let mut joined: Vec<u16> = Vec::new();
        if let Some(from) = session.decoded_fields().find(|f| f.name() == "from") {
            for (index, value) in from.values().iter().enumerate() {
                if index > 0 {
                    joined.push(10);
                }
                joined.extend_from_slice(value.as_utf16());
            }
        }
        assert_eq!(joined, texts.units(&source["from"]["decoded"]));
    }
    #[tokio::test]
    async fn every_typed_actual_header_preparation_matches_concrete_native_header_storage() {
        let value = fixture();
        let texts = Texts::new(&value);
        let factory = HeaderDecodeFactory::new()
            .await
            .expect("concrete verified native primitive backend");
        let (mut cases, mut preparations, mut parses, mut mutations, mut diagnostics) =
            (0, 0, 0, 0, 0);
        for case in value["cases"].as_array().unwrap() {
            // Selection is only by predeclared input scope, never source outcome.
            if case["scope"] != "typed-caller-core" {
                diagnostics += 1;
                continue;
            }
            cases += 1;
            let mut session = factory
                .session(HeaderDecodeLimits::default())
                .await
                .unwrap();
            let input = &case["input"];
            let mut records = case["header_preparation"].as_array().unwrap().iter();
            let mut revision = 0;
            for call in texts.required(input, "header_calls")["values"]
                .as_array()
                .unwrap()
            {
                assert_eq!(call["kind"], "Array");
                let lines: Vec<_> = call["values"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| texts.tagged_text(v))
                    .collect();
                let refs: Vec<_> = lines.iter().map(String::as_str).collect();
                let record = records.next().unwrap();
                assert_eq!(record["method"], "parse");
                assert_eq!(record["outcome"]["ok"], true);
                session.parse_headers(&refs).await.unwrap();
                revision += 1;
                parses += 1;
                preparations += 1;
            }
            for mutation in texts.required(input, "header_mutations")["values"]
                .as_array()
                .unwrap()
            {
                let method = texts.tagged_text(texts.required(mutation, "method"));
                let key = texts.tagged_text(texts.required(mutation, "key"));
                let record = records.next().unwrap();
                assert_eq!(record["method"], method);
                assert_eq!(record["outcome"]["ok"], true);
                match method.as_str() {
                    "add" | "add_end" => {
                        let value = texts.tagged_text(texts.required(mutation, "value"));
                        let placement = if method == "add" {
                            HeaderPlacement::Prepend
                        } else {
                            HeaderPlacement::Append
                        };
                        session.add_header(&key, &value, placement).await.unwrap();
                    }
                    "remove" => {
                        session.remove_header(&key).unwrap();
                    }
                    _ => panic!("unsupported frozen Header preparation method"),
                }
                revision += 1;
                mutations += 1;
                preparations += 1;
            }
            assert!(records.next().is_none());
            compare(&session, &texts, &case["actual_header_before"]);
            compare(&session, &texts, &case["actual_header_after"]);
            assert_eq!(session.revision(), revision);
            assert_eq!(session.completion().is_some(), revision > 0);
            if let Some(proof) = session.completion() {
                assert_eq!(proof.revision(), revision);
                assert!(!proof.profile_epoch().is_empty());
            }
            session.close().await.unwrap();
        }
        factory.close().await.unwrap();
        assert_eq!(
            (cases, preparations, parses, mutations, diagnostics),
            (92, 71, 70, 1, 18)
        );
    }
}
