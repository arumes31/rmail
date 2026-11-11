//! RFC2231 scanner/builder adapted from haraka-email-message 1.4.4 (MIT).
//! See LICENSES/haraka-email-message-MIT.txt. Source scanner SHA256:
//! 257526c5c46e33d2efdce4035abf37f2b678173d304ed48f76ab32f1bb911552;
//! builder header.js SHA256:
//! 982e04c4e67b8c0b9aeb34e2b704361cdd74c8cd85db6385baff8517f29e4479.
//! Plans preserve UTF16 and defer URI/charset operations to the session owner.

use super::{HeaderDecodeError, budget::DecodeBudget};
use crate::ecma_string;
use std::{collections::HashMap, ops::Range};

const MAX_PARTS: usize = 65_536;
// A raw context joins multiple values. It is not one decoded value. Bound it
// separately by the raw text hard ceiling plus every possible value separator.
pub(super) const MAX_CONTEXT_UNITS: usize = 8_388_608 + 131_072;
const ZERO_SECTION: &[u16] = &[b'0' as u16];

pub(super) struct Plan {
    pub(super) parameters: Vec<Parameter>,
    pub(super) charset: Vec<u16>,
}

pub(super) struct Parameter {
    pub(super) name: Vec<u16>,
    pub(super) merged: Vec<u16>,
}

struct Token {
    name: Range<usize>,
    section: Option<Range<usize>>,
    value: Range<usize>,
}

struct Attribute<'a> {
    name: &'a [u16],
    numeric: Option<u32>,
    insertion: usize,
    sections: HashMap<&'a [u16], Range<usize>>,
}

pub(super) fn plan(input: &[u16], budget: &mut DecodeBudget) -> Result<Plan, HeaderDecodeError> {
    preflight(input, budget)?;
    let mut attributes: Vec<Attribute<'_>> = Vec::new();
    let mut indices: HashMap<&[u16], usize> = HashMap::new();
    let mut section_count = 0usize;
    let mut current_key: &[u16] = &[];
    let mut current_charset: &[u16] = &[];
    let mut current_language: &[u16] = &[];
    let mut cursor = 0;

    // The source bypasses its tokenizer if either mandatory delimiter is absent.
    if input.contains(&(b'*' as u16)) && input.contains(&(b'=' as u16)) {
        while let Some(token) = next_token(input, &mut cursor) {
            let name = &input[token.name];
            let mut value = token.value;
            if let Some((charset, language, rest)) = language_parts(input, value.clone()) {
                let language = &input[language];
                if name == current_key && language != current_language {
                    continue;
                }
                current_charset = &input[charset];
                current_language = language;
                value = rest;
            } else if name != current_key {
                current_charset = &[];
                current_language = &[];
            }
            current_key = name;

            // Assigning a primitive string to Object.prototype's __proto__
            // setter creates no own enumerable key. Its state effects above
            // still apply. Its kv entries can never be emitted by this builder.
            if name.iter().copied().eq("__proto__".encode_utf16()) {
                continue;
            }
            let index = if let Some(&index) = indices.get(name) {
                index
            } else {
                if attributes.len() == MAX_PARTS {
                    return Err(HeaderDecodeError::LimitExceeded);
                }
                budget.charge(64 + name.len() as u64)?;
                attributes
                    .try_reserve(1)
                    .map_err(|_| HeaderDecodeError::LimitExceeded)?;
                indices
                    .try_reserve(1)
                    .map_err(|_| HeaderDecodeError::LimitExceeded)?;
                let index = attributes.len();
                indices.insert(name, index);
                attributes.push(Attribute {
                    name,
                    numeric: numeric_name(name),
                    insertion: index,
                    sections: HashMap::new(),
                });
                index
            };
            let section = token.section.map_or(ZERO_SECTION, |range| &input[range]);
            let sections = &mut attributes[index].sections;
            if !sections.contains_key(section) {
                if section_count == MAX_PARTS {
                    return Err(HeaderDecodeError::LimitExceeded);
                }
                budget.charge(64 + section.len() as u64)?;
                sections
                    .try_reserve(1)
                    .map_err(|_| HeaderDecodeError::LimitExceeded)?;
                section_count += 1;
            }
            sections.insert(section, value);
        }
    }
    drop(indices);
    let count = attributes.len();
    let bits = usize::BITS - count.leading_zeros();
    budget.charge(16 * count as u64 * u64::from(bits))?;
    attributes.sort_unstable_by_key(|entry| {
        (
            entry.numeric.is_none(),
            entry.numeric.unwrap_or(0),
            entry.insertion,
        )
    });

    budget.charge(64 * count as u64 + current_charset.len() as u64)?;
    let mut parameters = Vec::with_capacity(count);
    for attribute in attributes {
        let mut length = 0usize;
        let mut used = 0usize;
        let mut digits = [0u16; 20];
        while let Some(value) = attribute.sections.get(decimal_units(used, &mut digits)) {
            length = budget.checked_value_len(length, value.len())?;
            used += 1;
        }
        budget.charge(length as u64 + attribute.name.len() as u64 + used as u64)?;
        let mut merged = Vec::with_capacity(length);
        for index in 0..used {
            // The first pass found every canonical section up to this bound.
            if let Some(range) = attribute.sections.get(decimal_units(index, &mut digits)) {
                merged.extend_from_slice(&input[range.clone()]);
            }
        }
        parameters.push(Parameter {
            name: attribute.name.to_vec(),
            merged,
        });
    }
    Ok(Plan {
        parameters,
        charset: current_charset.to_vec(),
    })
}

fn preflight(input: &[u16], budget: &mut DecodeBudget) -> Result<(), HeaderDecodeError> {
    budget.checked_value_len(0, input.len())?;
    budget.charge(32 * input.len() as u64 + 32)
}

fn is_attribute(unit: u16) -> bool {
    matches!(unit, 0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a
        | 0x21 | 0x23 | 0x24 | 0x25 | 0x26 | 0x27 | 0x2b | 0x2d | 0x2e
        | 0x5e | 0x5f | 0x60 | 0x7b | 0x7c | 0x7d | 0x7e)
}

fn whitespace(unit: u16) -> bool {
    ecma_string::is_whitespace(u32::from(unit))
}

fn next_token(input: &[u16], cursor: &mut usize) -> Option<Token> {
    let n = input.len();
    while *cursor < n {
        let start = *cursor;
        while *cursor < n && is_attribute(input[*cursor]) {
            *cursor += 1;
        }
        if *cursor == start || input.get(*cursor) != Some(&(b'*' as u16)) {
            if *cursor == start {
                *cursor += 1;
            }
            continue;
        }
        let name = start..*cursor;
        *cursor += 1;
        let section_start = *cursor;
        while input
            .get(*cursor)
            .is_some_and(|unit| matches!(unit, 0x30..=0x39))
        {
            *cursor += 1;
        }
        let section = (*cursor > section_start).then_some(section_start..*cursor);
        if input.get(*cursor) == Some(&(b'*' as u16)) {
            *cursor += 1;
        }
        if input.get(*cursor) != Some(&(b'=' as u16)) {
            continue;
        }
        *cursor += 1;
        let value_start = *cursor;
        let mut j = *cursor;
        while j < n && whitespace(input[j]) {
            j += 1;
        }
        if input.get(j) == Some(&(b'"' as u16)) {
            let mut end = j + 1;
            while end < n {
                match input[end] {
                    0x5c => end += 2,
                    0x22 => {
                        *cursor = end + 1;
                        if input.get(*cursor) == Some(&(b';' as u16)) {
                            *cursor += 1;
                        }
                        return Some(Token {
                            name,
                            section,
                            value: j + 1..end,
                        });
                    }
                    _ => end += 1,
                }
            }
        }
        while *cursor < n && !whitespace(input[*cursor]) {
            *cursor += 1;
        }
        let mut end = *cursor;
        if end > value_start && input[end - 1] == b';' as u16 {
            end -= 1;
        }
        return Some(Token {
            name,
            section,
            value: value_start..end,
        });
    }
    None
}

fn line_terminator(unit: u16) -> bool {
    matches!(unit, 0x0a | 0x0d | 0x2028 | 0x2029)
}

fn language_parts(
    input: &[u16],
    value: Range<usize>,
) -> Option<(Range<usize>, Range<usize>, Range<usize>)> {
    let mut first = value.start;
    while first < value.end && input[first] != 0x27 {
        if line_terminator(input[first]) {
            return None;
        }
        first += 1;
    }
    if first == value.end {
        return None;
    }
    let mut second = first + 1;
    while second < value.end && input[second] != 0x27 {
        if line_terminator(input[second]) {
            return None;
        }
        second += 1;
    }
    if second == value.end {
        return None;
    }
    let mut end = second + 1;
    while end < value.end && !line_terminator(input[end]) {
        end += 1;
    }
    Some((value.start..first, first + 1..second, second + 1..end))
}

fn numeric_name(name: &[u16]) -> Option<u32> {
    if name.len() > 10 {
        return None;
    }
    let mut bytes = [0u8; 10];
    for (index, &unit) in name.iter().enumerate() {
        if !matches!(unit, 0x30..=0x39) {
            return None;
        }
        bytes[index] = unit as u8;
    }
    ecma_string::array_index(std::str::from_utf8(&bytes[..name.len()]).ok()?)
}

fn decimal_units(mut value: usize, digits: &mut [u16; 20]) -> &[u16] {
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' as u16 + (value % 10) as u16;
        value /= 10;
        if value == 0 {
            return &digits[start..];
        }
    }
}

/// The exact case-sensitive JS Raw Content-Type charset capture.
pub(super) fn content_charset(
    input: &[u16],
    budget: &mut DecodeBudget,
) -> Result<Option<Range<usize>>, HeaderDecodeError> {
    if input.len() > MAX_CONTEXT_UNITS {
        return Err(HeaderDecodeError::LimitExceeded);
    }
    budget.charge(32 * input.len() as u64 + 32)?;
    const CHARSET: &[u16] = &[0x63, 0x68, 0x61, 0x72, 0x73, 0x65, 0x74];
    for start in 0..input.len() {
        if start > 0 && ascii_word(input[start - 1]) {
            continue;
        }
        if !input[start..].starts_with(CHARSET) {
            continue;
        }
        let mut cursor = start + CHARSET.len();
        while input.get(cursor).is_some_and(|&unit| whitespace(unit)) {
            cursor += 1;
        }
        if input.get(cursor) != Some(&(b'=' as u16)) {
            continue;
        }
        cursor += 1;
        while input.get(cursor).is_some_and(|&unit| whitespace(unit)) {
            cursor += 1;
        }
        if input
            .get(cursor)
            .is_some_and(|&unit| matches!(unit, 0x22 | 0x27))
        {
            cursor += 1;
        }
        let first = cursor;
        while input
            .get(cursor)
            .is_some_and(|&unit| ascii_word(unit) || unit == 0x2d)
        {
            cursor += 1;
        }
        return Ok(Some(first..cursor));
    }
    Ok(None)
}

fn ascii_word(unit: u16) -> bool {
    matches!(unit, 0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a | 0x5f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header_decode::{HeaderDecodeError, HeaderDecodeLimits, budget::DecodeBudget};

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn budget() -> DecodeBudget {
        DecodeBudget::new(HeaderDecodeLimits::default()).expect("valid static scanner limits")
    }

    fn parameters(input: &str, charset: &str, expected: &[(&str, &str)]) {
        let result = plan(&units(input), &mut budget()).expect("bounded source scanner case");
        assert_eq!(result.charset, units(charset));
        assert_eq!(result.parameters.len(), expected.len());
        for (actual, &(name, merged)) in result.parameters.iter().zip(expected) {
            assert_eq!(actual.name, units(name));
            assert_eq!(actual.merged, units(merged));
        }
    }

    #[test]
    fn token_cursor_preserves_quoted_bare_and_incomplete_quote_rules() {
        for input in ["plain", "a=b", "a*", "*=x", "a*0x=x"] {
            parameters(input, "", &[]);
        }
        parameters("prefix a*=foo; suffix", "", &[("a", "foo")]);
        parameters("a*= \t\"foo\";", "", &[("a", "foo")]);
        parameters("a*= foo", "", &[("a", "")]);
        parameters(r#"a*="a\"b";"#, "", &[("a", r#"a\"b"#)]);
        parameters("a*=\"abc def", "", &[("a", "\"abc")]);
        parameters("a*=x;b*=y", "", &[("a", "x;b*=y")]);
        parameters("a*=\"x\";b*=y", "", &[("a", "x"), ("b", "y")]);
        parameters("a*=x;;", "", &[("a", "x;")]);
    }

    #[test]
    fn sections_are_strings_with_last_write_and_first_gap_semantics() {
        parameters("a*00=x", "", &[("a", "")]);
        parameters("a*0=ab a*2=lost", "", &[("a", "ab")]);
        parameters("a*0=ab a*2=ef a*1=cd a*0=xy", "", &[("a", "xycdef")]);
        parameters("a*0*=x a*1=y", "", &[("a", "xy")]);
        parameters("a*999999999999999999999999999999=x", "", &[("a", "")]);
        parameters(
            "A*=one a*=two A*=three",
            "",
            &[("A", "three"), ("a", "two")],
        );
    }

    #[test]
    fn language_skip_and_final_global_charset_follow_source_builder() {
        parameters(
            "a*=UTF8'en'ONE a*1*=latin1'de'TWO a*2=THREE",
            "UTF8",
            &[("a", "ONE")],
        );
        parameters(
            "a*=X'en'A b*=Y'en'B a*1*=Z'de'C",
            "Z",
            &[("a", "AC"), ("b", "B")],
        );
        parameters("a*=X'en'A b*=plain", "", &[("a", "A"), ("b", "plain")]);
        parameters("a*=X'en'A a*1=B", "X", &[("a", "AB")]);
        parameters("a*=\"UTF8'en'foo\rbar\"", "UTF8", &[("a", "foo")]);
        parameters("a*=\"UTF8'en'foo\u{2028}bar\"", "UTF8", &[("a", "foo")]);
        parameters("a*=\"UT\rF8'en'foo\"", "", &[("a", "UT\rF8'en'foo")]);
    }

    #[test]
    fn ordinary_object_keys_preserve_proto_exception_and_numeric_order() {
        parameters("a*=one __proto__*=X'en'two", "X", &[("a", "one")]);
        parameters("__proto__*=x", "", &[]);
        parameters(
            "constructor*=C prototype*=P toString*=T",
            "",
            &[("constructor", "C"), ("prototype", "P"), ("toString", "T")],
        );
        parameters(
            "z*=Z 10*=T 2*=B 00*=O 4294967295*=F 4294967294*=L 0*=A 1*=I",
            "",
            &[
                ("0", "A"),
                ("1", "I"),
                ("2", "B"),
                ("10", "T"),
                ("4294967294", "L"),
                ("z", "Z"),
                ("00", "O"),
                ("4294967295", "F"),
            ],
        );
    }

    #[test]
    fn scanner_keeps_utf16_payload_and_defers_uri_and_charset_codecs() {
        let mut input = units("a*=%41%E9");
        input.push(0xd800);
        let result = plan(&input, &mut budget()).expect("literal UTF16 is data");
        assert_eq!(result.parameters.len(), 1);
        let mut expected = units("%41%E9");
        expected.push(0xd800);
        assert_eq!(result.parameters[0].merged, expected);
        assert!(result.charset.is_empty());
        let mut charset_input = units("a*=X");
        charset_input.push(0xdc00);
        charset_input.extend(units("'en'A"));
        let result = plan(&charset_input, &mut budget()).expect("exact charset UTF16");
        assert_eq!(result.charset, vec![b'X' as u16, 0xdc00]);
        assert_eq!(result.parameters[0].merged, units("A"));
    }

    #[test]
    fn raw_content_type_charset_matcher_uses_js_boundary_case_and_empty_capture() {
        for (input, expected) in [
            ("text/plain; charset=utf-8", Some("utf-8")),
            ("text/plain; Charset=latin1", None),
            ("xcharset=latin1", None),
            ("écharset=latin1", Some("latin1")),
            ("charset=''", Some("")),
            ("charset=x charset=y", Some("x")),
            ("charset\u{feff}=\u{2028}\"latin1", Some("latin1")),
            ("charset=é", Some("")),
            ("charset\n=\n'ISO-2022-JP'", Some("ISO-2022-JP")),
        ] {
            let input = units(input);
            let actual = content_charset(&input, &mut budget()).expect("bounded charset scan");
            assert_eq!(
                actual.map(|range| input[range].to_vec()),
                expected.map(units)
            );
        }
    }

    #[test]
    fn exhausted_work_and_value_bound_fail_without_partial_success() {
        let limits = HeaderDecodeLimits {
            work_units: 1,
            ..HeaderDecodeLimits::default()
        };
        let mut limited = DecodeBudget::new(limits).expect("nonzero configured work");
        assert!(matches!(
            plan(&units("a*=secret"), &mut limited),
            Err(HeaderDecodeError::LimitExceeded)
        ));
        let limits = HeaderDecodeLimits {
            max_value_units: 3,
            ..HeaderDecodeLimits::default()
        };
        let mut limited = DecodeBudget::new(limits).expect("nonzero configured value bound");
        assert!(matches!(
            plan(&units("a*=x"), &mut limited),
            Err(HeaderDecodeError::LimitExceeded)
        ));
    }

    #[test]
    fn parameter_part_ceiling_fails_instead_of_returning_a_truncated_plan() {
        let limits = HeaderDecodeLimits {
            max_value_units: 1_048_576,
            ..HeaderDecodeLimits::default()
        };
        let mut limited = DecodeBudget::new(limits).expect("valid hard value ceiling");
        let mut input = String::new();
        for index in 0..=65_536 {
            use std::fmt::Write;
            write!(&mut input, "{index}*=x ").unwrap();
        }
        assert!(input.len() < 1_048_576);
        assert!(matches!(
            plan(&units(&input), &mut limited),
            Err(HeaderDecodeError::LimitExceeded)
        ));
    }
}
