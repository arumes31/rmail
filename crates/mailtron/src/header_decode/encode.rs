//! Header.add value preparation adapted from haraka-email-message 1.4.4,
//! libmime 5.6.3 and its nested libqp 3.0.1 (MIT).
//! See LICENSES/{haraka-email-message-MIT,libmime-MIT,libqp3-MIT}.txt.
use super::{HeaderDecodeError, budget::DecodeBudget};
use crate::ecma_string;
use std::ops::Range;

const MAX_INPUT_UNITS: usize = 1_048_576;
const HEX: &[u8; 16] = b"0123456789ABCDEF";

pub(super) fn prepare_value(
    input: &[u16],
    budget: &mut DecodeBudget,
) -> Result<String, HeaderDecodeError> {
    if input.len() > MAX_INPUT_UNITS {
        return Err(HeaderDecodeError::LimitExceeded);
    }
    // Reserve the bounded scans/UTF8/Q passes before content work or allocation.
    budget.charge(128 * input.len() as u64 + 1024)?;
    let mut end = input.len();
    while end > 0 && input[end - 1] == 10 {
        end -= 1;
        if end > 0 && input[end - 1] == 13 {
            end -= 1;
        }
    }
    let input = &input[..end];
    // Neither the UTF8 roundtrip, Q encoding nor folding can shorten UTF16 here.
    budget.checked_value_len(0, input.len())?;
    let non_ascii = input.iter().any(|&unit| unit > 127);
    let span = non_ascii.then(|| word_span(input)).flatten();
    let mut units = 0;
    let mut bytes = 0usize;
    walk_value(input, span.as_ref(), non_ascii, |chr| {
        units = budget.checked_value_len(units, chr.len_utf16())?;
        bytes = bytes
            .checked_add(chr.len_utf8())
            .ok_or(HeaderDecodeError::LimitExceeded)?;
        Ok(())
    })?;
    budget.charge(8 * bytes as u64 + 64)?;
    let mut output = String::with_capacity(bytes);
    let mut emitted = 0usize;
    walk_value(input, span.as_ref(), non_ascii, |chr| {
        if emitted.is_multiple_of(1024) {
            budget.charge(0)?;
        }
        output.push(chr);
        emitted += 1;
        Ok(())
    })?;
    budget.charge(0)?;
    Ok(output)
}

fn whitespace(unit: u16) -> bool {
    ecma_string::is_whitespace(u32::from(unit))
}

// Exact /(?:^|\s)([^\s]*[\u0080-\uFFFF])/ followed by the source's
// first-non-whitespace lookup on the ENTIRE match, including its boundary.
fn first_span_start(input: &[u16]) -> Option<usize> {
    fn candidate(input: &[u16], boundary: usize, start: usize) -> Option<usize> {
        let mut end = start;
        while end < input.len() && !whitespace(input[end]) {
            end += 1;
        }
        let matched_end = if input.get(end).is_some_and(|&unit| unit > 127) {
            end + 1
        } else {
            start + input[start..end].iter().rposition(|&unit| unit > 127)? + 1
        };
        Some(
            boundary
                + input[boundary..matched_end]
                    .iter()
                    .position(|&unit| !whitespace(unit))
                    .unwrap_or(0),
        )
    }
    if let Some(start) = candidate(input, 0, 0) {
        return Some(start);
    }
    for (index, &unit) in input.iter().enumerate() {
        if whitespace(unit)
            && let Some(start) = candidate(input, index, index + 1)
        {
            return Some(start);
        }
    }
    None
}

fn word_span(input: &[u16]) -> Option<Range<usize>> {
    let start = first_span_start(input)?;
    let last = input.iter().rposition(|&unit| unit > 127)?;
    let after = last + 1;
    let end = input[after..]
        .iter()
        .position(|&unit| whitespace(unit))
        .map_or(input.len(), |offset| after + offset);
    Some(start..end)
}

fn walk_value(
    input: &[u16],
    span: Option<&Range<usize>>,
    roundtrip: bool,
    mut emit: impl FnMut(char) -> Result<(), HeaderDecodeError>,
) -> Result<(), HeaderDecodeError> {
    if let Some(span) = span {
        // Roundtripping only replaces lone surrogates with U+FFFD, preserving
        // codeunit positions and the regex's whitespace/non-ASCII classes.
        // The selected boundaries cannot divide a surrogate pair.
        fold(&input[..span.start], roundtrip, &mut emit)?;
        for chr in "=?UTF-8?Q?".chars() {
            emit(chr)?;
        }
        encode_q(&input[span.clone()], &mut emit)?;
        for chr in "?=".chars() {
            emit(chr)?;
        }
        // The Q word contains no line breaks and starts/ends with '=', so
        // folding each surrounding slice at that boundary is equivalent.
        fold(&input[span.end..], roundtrip, &mut emit)
    } else {
        fold(input, roundtrip, emit)
    }
}

fn fold(
    input: &[u16],
    roundtrip: bool,
    mut emit: impl FnMut(char) -> Result<(), HeaderDecodeError>,
) -> Result<(), HeaderDecodeError> {
    let mut chars = char::decode_utf16(input.iter().copied())
        .map(|result| match result {
            Ok(chr) => Ok(chr),
            Err(_) if roundtrip => Ok(char::REPLACEMENT_CHARACTER),
            Err(_) => Err(HeaderDecodeError::DecoderFailure),
        })
        .peekable();
    while let Some(chr) = chars.next() {
        match chr? {
            '\r' => {
                let pair = matches!(chars.peek(), Some(Ok('\n')));
                if pair {
                    let _ = chars.next();
                }
                let protected = matches!(chars.peek(), Some(Ok(' ' | '\t')));
                emit('\r')?;
                if pair || !protected {
                    emit('\n')?;
                }
                if !protected {
                    emit(' ')?;
                }
            }
            '\n' => {
                let protected = matches!(chars.peek(), Some(Ok(' ' | '\t')));
                if !protected {
                    emit('\r')?;
                }
                emit('\n')?;
                if !protected {
                    emit(' ')?;
                }
            }
            chr => emit(chr)?,
        }
    }
    Ok(())
}

// This byte iterator is the source's UTF16 -> UTF8 roundtrip, confined to
// Header.add's non-ASCII encoding path. No repaired decoder state is returned.
fn encode_q(
    input: &[u16],
    mut emit: impl FnMut(char) -> Result<(), HeaderDecodeError>,
) -> Result<(), HeaderDecodeError> {
    let mut bytes = char::decode_utf16(input.iter().copied())
        .flat_map(|result| {
            let chr = result.unwrap_or(char::REPLACEMENT_CHARACTER);
            let mut buffer = [0; 4];
            let length = chr.encode_utf8(&mut buffer).len();
            buffer.into_iter().take(length)
        })
        .peekable();
    let mut previous = None;
    while let Some(byte) = bytes.next() {
        let following = bytes.peek().copied();
        let literal = matches!(byte, 9 | 10 | 13 | 32..=126)
            && byte != b'='
            && !(matches!(byte, b' ' | b'\t') && matches!(following, None | Some(10 | 13)))
            && !(byte == b'-' && matches!(previous, None | Some(10 | 13)));
        let q_safe = byte.is_ascii_alphanumeric() || b"!*+-/=".contains(&byte);
        if literal && q_safe {
            emit(char::from(byte))?;
        } else if literal && byte == b' ' {
            emit('_')?;
        } else {
            // QP3 escapes already consist solely of characters Q preserves.
            emit('=')?;
            emit(char::from(HEX[usize::from(byte >> 4)]))?;
            emit(char::from(HEX[usize::from(byte & 15)]))?;
        }
        previous = Some(byte);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header_decode::{HeaderDecodeError, HeaderDecodeLimits, budget::DecodeBudget};

    fn budget(maximum: usize) -> DecodeBudget {
        DecodeBudget::new(HeaderDecodeLimits {
            max_value_units: maximum,
            ..HeaderDecodeLimits::default()
        })
        .expect("bounded encoder test limits")
    }

    fn prepared(input: &str, expected: &str) {
        let units: Vec<_> = input.encode_utf16().collect();
        assert_eq!(
            prepare_value(&units, &mut budget(262_144)),
            Ok(expected.to_owned()),
        );
    }

    #[test]
    fn ascii_is_not_mime_encoded_and_only_trailing_lf_or_crlf_is_trimmed() {
        for (input, expected) in [
            ("", ""),
            ("plain _?= text\t ", "plain _?= text\t "),
            ("=?UTF-8?Q?=C3=A9?=", "=?UTF-8?Q?=C3=A9?="),
            ("value\n\r\n\n", "value"),
            ("\n\r\n", ""),
            ("value\r", "value\r\n "),
            ("value\r \t", "value\r \t"),
            ("A\0B\u{7f}", "A\0B\u{7f}"),
        ] {
            prepared(input, expected);
        }
    }

    #[test]
    fn continuation_folding_preserves_only_the_sources_sp_or_tab_exceptions() {
        for (input, expected) in [
            ("a\nb", "a\r\n b"),
            ("a\rb", "a\r\n b"),
            ("a\r\nb", "a\r\n b"),
            ("a\n\nb", "a\r\n \r\n b"),
            ("a\n b", "a\n b"),
            ("a\n\tb", "a\n\tb"),
            ("a\r b", "a\r b"),
            ("a\r\tb", "a\r\tb"),
            ("a\r\n b", "a\r\n b"),
            ("a\r\n\tb", "a\r\n\tb"),
        ] {
            prepared(input, expected);
        }
    }

    #[test]
    fn one_q_word_spans_the_first_through_last_unicode_words() {
        prepared("pre café tail", "pre =?UTF-8?Q?caf=C3=A9?= tail");
        prepared(
            "prefix é middle Ω tail",
            "prefix =?UTF-8?Q?=C3=A9_middle_=CE=A9?= tail",
        );
        prepared("é.foo ascii", "=?UTF-8?Q?=C3=A9=2Efoo?= ascii");
        prepared("é\r\n", "=?UTF-8?Q?=C3=A9?=");
    }

    #[test]
    fn a_nonascii_whitespace_final_class_can_pull_preceding_ascii_space_into_span() {
        prepared("abc \u{a0}d", "abc=?UTF-8?Q?_=C2=A0d?=");
        prepared("abc\t\u{a0}d", "abc=?UTF-8?Q?=09=C2=A0d?=");
        prepared("abc \u{a0} d", "abc=?UTF-8?Q?_=C2=A0?= d");
        prepared(" \u{a0} ", "=?UTF-8?Q?_=C2=A0?= ");
        prepared("abc\u{2028}d", "=?UTF-8?Q?abc=E2=80=A8d?=");
        // U+0085 is not ECMAScript whitespace, unlike NBSP/LS/BOM.
        prepared("abc \u{85}d", "abc =?UTF-8?Q?=C2=85d?=");
    }

    #[test]
    fn initial_bom_and_nbsp_are_encoded_without_bom_stripping() {
        prepared("\u{feff}", "=?UTF-8?Q?=EF=BB=BF?=");
        prepared("\u{feff}abc", "=?UTF-8?Q?=EF=BB=BFabc?=");
        prepared(" \u{feff}d", "=?UTF-8?Q?_=EF=BB=BFd?=");
        prepared("\u{a0}abc", "=?UTF-8?Q?=C2=A0abc?=");
    }

    #[test]
    fn utf8_roundtrip_repairs_surrogates_only_on_this_nonascii_encoding_path() {
        for (units, expected) in [
            (vec![0xd800], "=?UTF-8?Q?=EF=BF=BD?="),
            (vec![0xdc00], "=?UTF-8?Q?=EF=BF=BD?="),
            (vec![0xd800, 0x61], "=?UTF-8?Q?=EF=BF=BDa?="),
            (vec![0x61, 0xdc00], "=?UTF-8?Q?a=EF=BF=BD?="),
            (vec![0xd83d, 0xde00], "=?UTF-8?Q?=F0=9F=98=80?="),
        ] {
            assert_eq!(
                prepare_value(&units, &mut budget(262_144)),
                Ok(expected.to_owned())
            );
        }
    }

    #[test]
    fn nested_qp3_and_q_filter_keep_distinct_line_and_punctuation_rules() {
        prepared("é _?=é", "=?UTF-8?Q?=C3=A9_=5F=3F=3D=C3=A9?=");
        prepared("-é", "=?UTF-8?Q?=2D=C3=A9?=");
        // The following Unicode word puts CR and '-' INSIDE the Q span.
        // Nested libqp3 encodes the hyphen after bare CR; direct libqp2 does not.
        prepared("é\r-xé", "=?UTF-8?Q?=C3=A9=0D=2Dx=C3=A9?=");
        prepared("é\n-xé", "=?UTF-8?Q?=C3=A9=0A=2Dx=C3=A9?=");
        prepared("é \ré", "=?UTF-8?Q?=C3=A9=20=0D=C3=A9?=");
        // With no later Unicode word, CR is outside the span and folds instead.
        prepared("é\r-x", "=?UTF-8?Q?=C3=A9?=\r\n -x");
    }

    #[test]
    fn default_zero_mime_maximum_does_not_wrap_a_long_encoded_word() {
        let input: Vec<_> = "é".repeat(40).encode_utf16().collect();
        let expected = format!("=?UTF-8?Q?{}?=", "=C3=A9".repeat(40));
        assert_eq!(expected.len(), 252);
        assert_eq!(prepare_value(&input, &mut budget(252)), Ok(expected));
        assert_eq!(
            prepare_value(&input, &mut budget(251)),
            Err(HeaderDecodeError::LimitExceeded)
        );
    }

    #[test]
    fn output_cap_applies_after_trimming_encoding_and_continuation_expansion() {
        let units = |text: &str| text.encode_utf16().collect::<Vec<_>>();
        assert_eq!(
            prepare_value(&units("abc\n\r\n"), &mut budget(3)),
            Ok("abc".to_owned())
        );
        assert_eq!(
            prepare_value(&units("abc"), &mut budget(2)),
            Err(HeaderDecodeError::LimitExceeded)
        );
        assert_eq!(
            prepare_value(&units("é"), &mut budget(18)),
            Ok("=?UTF-8?Q?=C3=A9?=".to_owned())
        );
        assert_eq!(
            prepare_value(&units("é"), &mut budget(17)),
            Err(HeaderDecodeError::LimitExceeded)
        );
        assert_eq!(
            prepare_value(&units("a\rb"), &mut budget(5)),
            Ok("a\r\n b".to_owned())
        );
        assert_eq!(
            prepare_value(&units("a\rb"), &mut budget(4)),
            Err(HeaderDecodeError::LimitExceeded)
        );
    }

    #[test]
    fn separate_input_hard_cap_and_work_budget_fail_without_a_partial_result() {
        let at_cap = vec![10; 1_048_576];
        assert_eq!(prepare_value(&at_cap, &mut budget(1)), Ok(String::new()));
        let beyond_cap = vec![10; 1_048_577];
        assert_eq!(
            prepare_value(&beyond_cap, &mut budget(1)),
            Err(HeaderDecodeError::LimitExceeded)
        );
        let mut exhausted = DecodeBudget::new(HeaderDecodeLimits {
            work_units: 1,
            ..HeaderDecodeLimits::default()
        })
        .expect("positive tiny work budget");
        assert_eq!(
            prepare_value(&[0xe9], &mut exhausted),
            Err(HeaderDecodeError::LimitExceeded)
        );
    }

    #[test]
    fn every_core_native_raw_insertion_matches_prepared_value_without_a_key_model() {
        use serde_json::Value;
        use sha2::{Digest, Sha256};
        use std::collections::{BTreeMap, BTreeSet, HashSet};
        use std::fmt::Write as _;

        type RawMap = BTreeMap<usize, Vec<usize>>;
        fn reference(value: &Value, table: &[Vec<u16>]) -> usize {
            assert_eq!(value.as_object().expect("text reference").len(), 1);
            let index = usize::try_from(value["text_ref"].as_u64().expect("unsigned text index"))
                .expect("bounded text index");
            assert!(
                index < table.len(),
                "reference stays inside exact text table"
            );
            index
        }
        fn raw_map(value: &Value, table: &[Vec<u16>]) -> RawMap {
            let mut result = RawMap::new();
            for field in value.as_array().expect("actual ordered raw fields") {
                assert_eq!(field.as_object().expect("raw field").len(), 2);
                let key = reference(&field["key"], table);
                assert!(
                    String::from_utf16(&table[key]).is_ok(),
                    "declared core keys are UTF8"
                );
                let values = field["values"]
                    .as_array()
                    .expect("raw value array")
                    .iter()
                    .map(|value| reference(value, table))
                    .collect();
                assert!(result.insert(key, values).is_none(), "distinct raw keys");
            }
            result
        }

        let bytes = include_bytes!("../../tests/fixtures/haraka144-header-mutators.json");
        assert_eq!(bytes.len(), 15_691_293);
        let mut hash = String::with_capacity(64);
        for byte in Sha256::digest(bytes) {
            write!(&mut hash, "{byte:02x}").expect("metadata hash");
        }
        assert_eq!(
            hash,
            "c97e63ab977dcef3cb542c87542b1dca643917e516bb1ad0219cd97d3bfefc4e"
        );
        let fixture: Value = serde_json::from_slice(bytes).expect("complete actual native fixture");
        assert_eq!(fixture["source"]["native_profile"], "native-present");
        let descriptors = fixture["text_table"]
            .as_array()
            .expect("lossless interned text table");
        assert_eq!(descriptors.len(), 2_126);
        let table: Vec<Vec<u16>> = descriptors
            .iter()
            .map(|descriptor| {
                assert_eq!(descriptor.as_object().expect("text descriptor").len(), 2);
                let units: Vec<_> = descriptor["utf16"]
                    .as_array()
                    .expect("unit array")
                    .iter()
                    .map(|unit| {
                        u16::try_from(unit.as_u64().expect("unsigned unit")).expect("u16 range")
                    })
                    .collect();
                match descriptor["utf8"].as_str() {
                    Some(text) => assert_eq!(text.encode_utf16().collect::<Vec<_>>(), units),
                    None => {
                        assert!(descriptor["utf8"].is_null());
                        assert!(
                            String::from_utf16(&units).is_err(),
                            "null only for illformed UTF16"
                        );
                    }
                }
                units
            })
            .collect();
        assert_eq!(
            table
                .iter()
                .map(Vec::as_slice)
                .collect::<HashSet<_>>()
                .len(),
            table.len(),
            "interned IDs denote distinct exact strings"
        );

        let mut core_sequences = 0;
        let mut core_operations = 0;
        let mut add_operations = 0;
        let mut raw_commits = 0;
        let mut source_noops = 0;
        let mut prepended = 0;
        let mut appended = 0;
        let mut illformed_value_inputs = 0;
        for case in fixture["cases"].as_array().expect("all captured sequences") {
            // Selection is exclusively the fixture's predeclared input scope.
            if case["scope"] != "core-utf8-keys" {
                continue;
            }
            core_sequences += 1;
            let operations = case["operations"].as_array().expect("all operations");
            let observations = case["observations"]
                .as_array()
                .expect("all actual snapshots");
            assert_eq!(operations.len(), observations.len());
            let mut before = RawMap::new();
            let mut previous: Option<&Value> = None;
            for (operation, observation) in operations.iter().zip(observations) {
                core_operations += 1;
                assert_eq!(
                    observation["ok"], true,
                    "retain every core operation's source outcome"
                );
                let method = operation["method"].as_str().expect("source method");
                assert!(
                    [
                        "parse",
                        "add",
                        "add_end",
                        "remove",
                        "get",
                        "get_all",
                        "get_decoded",
                        "lines",
                        "toString"
                    ]
                    .contains(&method)
                );
                let after = raw_map(&observation["headers"], &table);
                if matches!(method, "add" | "add_end") {
                    add_operations += 1;
                    assert_eq!(observation["result"]["kind"], "Undefined");
                    let arguments = operation["args"].as_array().expect("actual arguments");
                    assert_eq!(arguments.len(), 2);
                    for argument in arguments {
                        assert_eq!(argument["kind"], "String");
                        reference(&argument["text"], &table);
                    }
                    if before == after {
                        source_noops += 1;
                        // Source key guards return before value preparation.
                        // Do not invent a product key-normalization selector.
                        assert_eq!(before, after);
                        if let Some(old) = previous {
                            for name in [
                                "header_list",
                                "headers_decoded",
                                "invalid_headers",
                                "orphan",
                                "from",
                                "string",
                            ] {
                                assert_eq!(
                                    observation[name], old[name],
                                    "source no-op leaves data unchanged"
                                );
                            }
                        } else {
                            assert!(
                                observation["header_list"]
                                    .as_array()
                                    .expect("raw list")
                                    .is_empty()
                            );
                            assert!(
                                observation["headers_decoded"]
                                    .as_array()
                                    .expect("decoded fields")
                                    .is_empty()
                            );
                        }
                    } else {
                        let changed: Vec<_> = before
                            .keys()
                            .chain(after.keys())
                            .copied()
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .filter(|key| before.get(key) != after.get(key))
                            .collect();
                        assert_eq!(changed.len(), 1, "one raw map key changes per actual add");
                        let key = changed[0];
                        let old = before.get(&key).map(Vec::as_slice).unwrap_or(&[]);
                        let new = after.get(&key).expect("raw insertion retains its key");
                        assert_eq!(new.len(), old.len() + 1);
                        assert_eq!(
                            after.values().map(Vec::len).sum::<usize>(),
                            before.values().map(Vec::len).sum::<usize>() + 1
                        );
                        let inserted = if method == "add" {
                            prepended += 1;
                            assert_eq!(&new[1..], old);
                            new[0]
                        } else {
                            appended += 1;
                            assert_eq!(&new[..new.len() - 1], old);
                            new[new.len() - 1]
                        };
                        let input = reference(&arguments[1]["text"], &table);
                        if descriptors[input]["utf8"].is_null() {
                            illformed_value_inputs += 1;
                        }
                        let mut budget = DecodeBudget::new(HeaderDecodeLimits {
                            max_value_units: 1_048_576,
                            work_units: 68_719_476_736,
                            ..HeaderDecodeLimits::default()
                        })
                        .expect("explicit supported verification profile");
                        let actual = prepare_value(&table[input], &mut budget)
                            .expect("actual committed source value fits verification bounds");
                        assert_eq!(
                            actual.encode_utf16().collect::<Vec<_>>(),
                            table[inserted],
                            "prepared units must equal the actual inserted raw map value"
                        );
                        assert_eq!(
                            actual,
                            descriptors[inserted]["utf8"].as_str().expect(
                                "source add UTF8 roundtrip yields a wellformed prepared value"
                            )
                        );
                        raw_commits += 1;
                    }
                } else if matches!(
                    method,
                    "get" | "get_all" | "get_decoded" | "lines" | "toString"
                ) {
                    assert_eq!(before, after, "reader does not change raw map");
                }
                // Parse/remove/read operations are retained entrywise as the
                // source state for the next insertion; none are filtered out.
                before = after;
                previous = Some(observation);
            }
        }
        assert_eq!((core_sequences, core_operations), (382, 6_347));
        assert_eq!((add_operations, raw_commits, source_noops), (748, 734, 14));
        assert_eq!((prepended, appended), (361, 373));
        assert_eq!(illformed_value_inputs, 7);
    }
}
