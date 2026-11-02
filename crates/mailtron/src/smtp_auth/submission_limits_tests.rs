//! Pure Source-derived numeric/Redis decisions, not admission authority.
//! Actual database state and the same owner's committed RCPTs are separate
//! integration requirements; these fixtures do not mint policy readiness.

use super::{Gate, SubmissionLimitError, counter_number, guard_blocks, numeric_gate};
use serde_json::json;

#[test]
fn counter_missing_empty_and_nonnumeric_are_source_zero() {
    assert_eq!(counter_number(None).unwrap(), 0.0);
    for raw in [
        b"".as_slice(),
        b" \t\r\n",
        b"garbage",
        b"NaN",
        b"Infinity",
        b"+Infinity",
        b"-Infinity",
        b"+",
        b"-",
        b"0x",
        b"0",
        b"-0",
    ] {
        assert_eq!(counter_number(Some(raw)).unwrap(), 0.0);
    }
}

#[test]
fn counter_uses_ecmascript_space_sign_and_integer_prefix() {
    let cases: &[(&[u8], f64)] = &[
        (b"12junk", 12.0),
        (b"  +12.9tail", 12.0),
        (b"1e3", 1.0),
        (b"1.9", 1.0),
        (b"0b10", 0.0),
        (b"0o10", 0.0),
        (b"010", 10.0),
        (b"0x10", 16.0),
        (b"+0XfFrest", 255.0),
        (b"-0x10", -16.0),
        (b"0x20000000000001", 9_007_199_254_740_992.0),
        (b"0x20000000000003", 9_007_199_254_740_996.0),
        (b"0x40000000000003", 18_014_398_509_481_988.0),
        (b"-2", -2.0),
        (b"12 34", 12.0),
        (
            "\u{feff}\u{a0}\u{1680}\u{2003}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}-0x10tail"
                .as_bytes(),
            -16.0,
        ),
        // These are Unicode characters but not ECMAScript leading space.
        ("\u{85}12".as_bytes(), 0.0),
        ("\u{180e}12".as_bytes(), 0.0),
        ("\u{200b}12".as_bytes(), 0.0),
        ("１２".as_bytes(), 0.0),
    ];
    for &(raw, expected) in cases {
        assert_eq!(counter_number(Some(raw)).unwrap(), expected);
    }
}

#[test]
fn counter_retains_source_ieee_rounding_and_large_integer_infinity() {
    // parseInt returns a Number, not an exact arbitrary-sized integer.
    assert_eq!(
        counter_number(Some(b"9007199254740993")).unwrap(),
        9_007_199_254_740_992.0,
    );
    let large = "9".repeat(400);
    assert_eq!(
        counter_number(Some(large.as_bytes())).unwrap(),
        f64::INFINITY
    );
    let negative = format!("-{large}");
    assert_eq!(
        counter_number(Some(negative.as_bytes())).unwrap(),
        f64::NEG_INFINITY,
    );
    assert!(matches!(
        numeric_gate(Some(large.as_bytes()), Some(1), 2),
        Ok(Gate::EarlyReject)
    ));
    assert!(matches!(
        numeric_gate(Some(negative.as_bytes()), Some(0), 2),
        Ok(Gate::Pass)
    ));
}

#[test]
fn counter_profile_byte_cap_is_explicit_resource_failure() {
    // The 64KiB cap is the target profile's resource boundary, not a claim
    // that unchanged Source imposes this wire/storage limit.
    let at_limit = vec![b'9'; 65_536];
    assert_eq!(counter_number(Some(&at_limit)).unwrap(), f64::INFINITY,);
    let oversized = vec![b'9'; 65_537];
    assert!(matches!(
        counter_number(Some(&oversized)),
        Err(SubmissionLimitError::Resource)
    ));
    assert!(matches!(
        numeric_gate(Some(&oversized), Some(1), 1),
        Err(SubmissionLimitError::Resource)
    ));
}

#[test]
fn guard_reads_actual_redis_string_truthiness() {
    assert!(!guard_blocks(&json!({})).unwrap());
    assert!(!guard_blocks(&json!({"block": ""})).unwrap());
    for value in ["false", "0", "null", "true", " ", "anything"] {
        assert!(guard_blocks(&json!({"block": value})).unwrap());
    }
    assert!(guard_blocks(&json!({"block": "true", "hits": "7"})).unwrap());
}

#[test]
fn guard_rejects_nonredis_shapes_instead_of_silent_allow() {
    for value in [
        json!(null),
        json!(false),
        json!(0),
        json!("true"),
        json!([]),
        json!({"block": false}),
        json!({"block": true}),
        json!({"block": 0}),
        json!({"block": 1}),
        json!({"block": null}),
        json!({"block": []}),
        json!({"block": {}}),
    ] {
        assert!(matches!(
            guard_blocks(&value),
            Err(SubmissionLimitError::InvalidState)
        ));
    }
}

#[test]
fn numeric_gate_keeps_equality_and_multiple_recipient_early_rejection() {
    assert!(matches!(
        numeric_gate(Some(b"1"), Some(2), 1),
        Ok(Gate::Pass)
    ));
    assert!(matches!(numeric_gate(None, Some(2), 2), Ok(Gate::Pass)));
    assert!(matches!(
        numeric_gate(None, Some(1), 2),
        Ok(Gate::EarlyReject)
    ));
    assert!(matches!(
        numeric_gate(Some(b"1"), Some(1), 1),
        Ok(Gate::SingleReject)
    ));
    assert!(matches!(
        numeric_gate(Some(b"1e3"), Some(2), 1),
        Ok(Gate::Pass)
    ));
    assert!(matches!(
        numeric_gate(Some(b"garbage"), Some(1), 1),
        Ok(Gate::Pass)
    ));
}

#[test]
fn box_domain_zero_null_and_negative_numeric_limits_keep_source_relation() {
    // None is an existing row's SQL NULL dayLimit, not a missing policy row.
    for limit in [Some(0), None, Some(-1)] {
        assert!(matches!(
            numeric_gate(None, limit, 1),
            Ok(Gate::SingleReject)
        ));
        assert!(matches!(
            numeric_gate(None, limit, 2),
            Ok(Gate::EarlyReject)
        ));
    }
    assert!(matches!(
        numeric_gate(Some(b"-2"), Some(0), 2),
        Ok(Gate::Pass)
    ));
    assert!(matches!(
        numeric_gate(Some(b"-2"), Some(-1), 1),
        Ok(Gate::Pass)
    ));
    assert!(matches!(
        numeric_gate(Some(b"-2"), Some(-1), 2),
        Ok(Gate::EarlyReject)
    ));
}
