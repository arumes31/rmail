//! Differential coverage for raw string operations, not an address parser.
//! Golden mappings/properties came from the copied Node v24.22.1 runtime.
//! Whole-string vectors and property-derived sigma contexts remain distinct.
#[path = "support/javascript_lowercase_reference.rs"]
mod reference;

use mailtron::sender_normalization::{NormalizationError, javascript_lowercase, punycode_to_ascii};
use serde_json::Value;
use std::collections::BTreeSet;

fn vectors() -> Value {
    serde_json::from_str(include_str!("fixtures/node24-normalization.json"))
        .expect("copied-runtime normalization vectors")
}

#[test]
fn whole_string_vectors_match_the_copied_runtime() {
    let fixture = vectors();
    assert_eq!(fixture["runtime"]["node"], "v24.22.1");
    assert_eq!(fixture["runtime"]["unicode"], "17.0");
    assert_eq!(fixture["runtime"]["icu"], "78.3");
    for (index, case) in fixture["login_lowercase"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let input = case["input"].as_str().unwrap();
        let expected = case["output"].as_str().unwrap();
        assert!(
            javascript_lowercase(input).as_deref() == Ok(expected),
            "copied-runtime whole-string lowercase vector {index}"
        );
    }
}

#[test]
fn every_valid_scalar_matches_the_pinned_javascript_mapping() {
    let metadata: Value =
        serde_json::from_str(include_str!("fixtures/node24-lowercase-metadata.json"))
            .expect("copied-runtime mapping metadata");
    assert_eq!(metadata["runtime"]["node"], "v24.22.1");
    assert_eq!(metadata["runtime"]["unicode"], "17.0");
    assert_eq!(metadata["covered_scalar_values"], 1_112_064);
    assert_eq!(reference::LOWERCASE_MAPPINGS.len(), 1_488);
    assert!(
        reference::LOWERCASE_MAPPINGS
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0),
        "reference mappings must be sorted and unique"
    );
    let mut mapped = 0usize;
    let mut covered = 0usize;
    let mut utf8 = [0u8; 4];
    for scalar in 0..=0x10FFFF {
        let Some(ch) = char::from_u32(scalar) else {
            continue;
        };
        let input: &str = ch.encode_utf8(&mut utf8);
        let expected = if reference::LOWERCASE_MAPPINGS
            .get(mapped)
            .is_some_and(|&(codepoint, _)| codepoint == scalar)
        {
            let lower = reference::LOWERCASE_MAPPINGS[mapped].1;
            mapped += 1;
            lower
        } else {
            input
        };
        assert!(
            javascript_lowercase(input).as_deref() == Ok(expected),
            "copied-runtime isolated mapping U+{scalar:04X}"
        );
        covered += 1;
    }
    assert_eq!(covered, 1_112_064);
    assert_eq!(mapped, reference::LOWERCASE_MAPPINGS.len());
}

fn has_property(ranges: &[(u32, u32)], scalar: u32) -> bool {
    ranges
        .iter()
        .any(|&(start, end)| start <= scalar && scalar <= end)
}

#[test]
fn sigma_context_uses_the_pinned_properties_with_ignorable_precedence() {
    // These expected conditions follow Unicode's final-sigma rule using
    // properties extracted from Node. They are not a second claim that every
    // context string below was captured by the Node whole-string oracle.
    let mut boundaries = BTreeSet::from([0x345, 0x301, 0x391, 0x3A3, 0x40, 0x2E]);
    for ranges in [reference::CASED_RANGES, reference::CASE_IGNORABLE_RANGES] {
        assert!(ranges.windows(2).all(|pair| pair[0].1 + 1 < pair[1].0));
        for &(start, end) in ranges {
            assert!(start <= end);
            boundaries.extend([start, end]);
            if start > 0 {
                boundaries.insert(start - 1);
            }
            if end < 0x10FFFF {
                boundaries.insert(end + 1);
            }
        }
    }
    for scalar in boundaries {
        let Some(ch) = char::from_u32(scalar) else {
            continue;
        };
        let ignorable = has_property(reference::CASE_IGNORABLE_RANGES, scalar);
        let cased = has_property(reference::CASED_RANGES, scalar);
        let preceding = javascript_lowercase(&format!("{ch}Σ")).unwrap();
        let expected = if !ignorable && cased { 'ς' } else { 'σ' };
        assert!(
            preceding.ends_with(expected),
            "sigma preceding property boundary U+{scalar:04X}"
        );
        let preceding_with_base = javascript_lowercase(&format!("A{ch}Σ")).unwrap();
        let expected = if ignorable || cased { 'ς' } else { 'σ' };
        assert!(
            preceding_with_base.ends_with(expected),
            "sigma preceding base/property boundary U+{scalar:04X}"
        );
        let following = javascript_lowercase(&format!("AΣ{ch}")).unwrap();
        let expected = if !ignorable && cased { 'σ' } else { 'ς' };
        assert_eq!(
            following.chars().nth(1),
            Some(expected),
            "sigma following property boundary U+{scalar:04X}"
        );
    }
}

#[test]
fn lowercase_is_a_raw_string_operation_with_a_byte_bound() {
    assert_eq!(javascript_lowercase(""), Ok(String::new()));
    let controls = " A\0B\rC\nD\t ";
    assert_eq!(javascript_lowercase(controls).unwrap(), " a\0b\rc\nd\t ");
    let ascii = "A".repeat(4_096);
    assert_eq!(javascript_lowercase(&ascii).unwrap(), "a".repeat(4_096));
    let expanding = "İ".repeat(2_048);
    assert_eq!(expanding.len(), 4_096);
    assert_eq!(
        javascript_lowercase(&expanding).unwrap(),
        "i\u{307}".repeat(2_048)
    );
    for input in ["A".repeat(4_097), "İ".repeat(2_049)] {
        assert_eq!(
            javascript_lowercase(&input),
            Err(NormalizationError::LimitExceeded)
        );
    }
}

#[test]
fn raw_punycode_vectors_match_without_url_mapping_or_lowercase() {
    let fixture = vectors();
    assert_eq!(fixture["runtime"]["punycode"], "2.1.0");
    for (index, case) in fixture["envelope_host"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let input = case["host"].as_str().unwrap();
        let expected = &case["punycode_ascii"];
        if expected["ok"] == true {
            let output = expected["value"]
                .as_str()
                .expect("successful oracle output");
            assert!(
                punycode_to_ascii(input).as_deref() == Ok(output),
                "copied-runtime raw Punycode vector {index}"
            );
        } else {
            assert_eq!(
                punycode_to_ascii(input),
                Err(NormalizationError::EncodingFailed),
                "copied-runtime encoding-error vector {index}"
            );
        }
    }
}

#[test]
fn punycode_bounds_do_not_add_dns_validation() {
    let ascii = "A".repeat(4_096);
    assert_eq!(punycode_to_ascii(&ascii).unwrap(), ascii);
    assert_eq!(
        punycode_to_ascii(&"A".repeat(4_097)),
        Err(NormalizationError::LimitExceeded)
    );
    let bounded_unicode_label = "é".repeat(1_024);
    let encoded = punycode_to_ascii(&bounded_unicode_label).unwrap();
    assert!(encoded.starts_with("xn--"));
    assert!(encoded.is_ascii());
    assert!(
        encoded.len() > 63,
        "raw helper must not invent a DNS label cap"
    );
    assert_eq!(
        punycode_to_ascii(&"é".repeat(1_025)),
        Err(NormalizationError::LimitExceeded)
    );
    // The non-ASCII scalar cap applies per encoded label, not to the whole
    // domain. Total bytes still obey the operation's separate input bound.
    let two_labels = format!("{}.{}", "é".repeat(1_023), "é".repeat(1_024));
    assert!(two_labels.len() <= 4_096);
    assert!(punycode_to_ascii(&two_labels).is_ok());
}
