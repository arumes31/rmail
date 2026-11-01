//! Future Rust matcher against the bounded, synthetic SQLite source predicate.
//! This is not a live alias permission or a normalized email-address parser.
use mailtron::redirect_membership::{MatchError, MatchProfile, matches_redirect};
use rusqlite::{Connection, params};

fn sqlite_reference(db: &Connection, raw: Option<&str>, target: &str) -> bool {
    db.query_row(
        "SELECT coalesce(?1=?2 OR ?1 LIKE ?3 OR ?1 LIKE ?4 OR ?1 LIKE ?5,0)",
        params![
            raw,
            target,
            format!("{target},%"),
            format!("%,{target},%"),
            format!("%,{target}")
        ],
        |row| row.get(0),
    )
    .expect("synthetic SQLite membership predicate")
}

#[test]
fn legacy_profile_matches_sqlite_and_literal_profile_keeps_exact_members() {
    let db = Connection::open_in_memory().expect("synthetic SQLite oracle");
    let cases = [
        (None, "a@example.invalid"),
        (Some(""), "a@example.invalid"),
        (Some("a@example.invalid"), "a@example.invalid"),
        (Some("b@example.invalid"), "a@example.invalid"),
        (
            Some("a@example.invalid,b@example.invalid"),
            "a@example.invalid",
        ),
        (
            Some("x@example.invalid,a@example.invalid,b@example.invalid"),
            "a@example.invalid",
        ),
        (
            Some("x@example.invalid,a@example.invalid"),
            "a@example.invalid",
        ),
        (
            Some("za@example.invalid,b@example.invalid"),
            "a@example.invalid",
        ),
        (
            Some(" a@example.invalid,b@example.invalid"),
            "a@example.invalid",
        ),
        (
            Some("x@example.invalid, a@example.invalid"),
            "a@example.invalid",
        ),
        (
            Some("a@example.invalid ,b@example.invalid"),
            "a@example.invalid",
        ),
        (Some("A@example.invalid"), "a@example.invalid"),
        (
            Some("A@example.invalid,b@example.invalid"),
            "a@example.invalid",
        ),
        (
            Some("x@example.invalid,A@example.invalid,b@example.invalid"),
            "a@example.invalid",
        ),
        (
            Some("x@example.invalid,A@example.invalid"),
            "a@example.invalid",
        ),
        (
            Some("Ä@example.invalid,b@example.invalid"),
            "ä@example.invalid",
        ),
        (
            Some("ä@example.invalid,b@example.invalid"),
            "ä@example.invalid",
        ),
        (
            Some("alice@example.invalid,b@example.invalid"),
            "a%@example.invalid",
        ),
        (Some("alice@example.invalid"), "a%@example.invalid"),
        (
            Some("ab@example.invalid,b@example.invalid"),
            "a_@example.invalid",
        ),
        (
            Some("aé@example.invalid,b@example.invalid"),
            "a_@example.invalid",
        ),
        (
            Some("a\n@example.invalid,b@example.invalid"),
            "a_@example.invalid",
        ),
        (
            Some("a\\b@example.invalid,b@example.invalid"),
            "a\\b@example.invalid",
        ),
        (
            Some("a\\xyz@example.invalid,b@example.invalid"),
            "a\\%@example.invalid",
        ),
        (Some("x@example.invalid,a,b,y@example.invalid"), "a,b"),
        (Some("a,b"), "a,b"),
        (
            Some("a@example.invalid\0,b@example.invalid"),
            "a@example.invalid",
        ),
        (
            Some("a@example.invalid,b@example.invalid\0ignored"),
            "a@example.invalid",
        ),
        (
            Some("x@example.invalid\0,a@example.invalid"),
            "a@example.invalid",
        ),
        (
            Some("a@example.invalid\0,b@example.invalid"),
            "b@example.invalid",
        ),
        (
            Some("a@example.invalid,,b@example.invalid"),
            "b@example.invalid",
        ),
        (Some("*,a@example.invalid"), "*"),
        (Some("a@example.invalid"), "a@example.invalid "),
        (
            Some("\u{feff}a@example.invalid,b@example.invalid"),
            "a@example.invalid",
        ),
    ];
    for (index, (raw, target)) in cases.into_iter().enumerate() {
        assert_eq!(
            matches_redirect(raw, target, MatchProfile::LegacySqliteLike),
            Ok(sqlite_reference(&db, raw, target)),
            "legacy SQLite comparison case {index}",
        );
        let literal = raw.is_some_and(|value| value.split(',').any(|member| member == target));
        assert_eq!(
            matches_redirect(raw, target, MatchProfile::Literal),
            Ok(literal),
            "literal comparison case {index}",
        );
    }
}

#[test]
fn invalid_targets_fail_before_any_membership_result() {
    let overlong = "a".repeat(321);
    for target in [
        "",
        "a\0b",
        "a\rb",
        "a\nb",
        "a\tb",
        "a\u{7f}b",
        overlong.as_str(),
    ] {
        for profile in [MatchProfile::LegacySqliteLike, MatchProfile::Literal] {
            assert_eq!(
                matches_redirect(Some(target), target, profile),
                Err(MatchError::InvalidTarget)
            );
            assert_eq!(
                matches_redirect(None, target, profile),
                Err(MatchError::InvalidTarget)
            );
        }
    }
}

#[test]
fn target_bound_is_bytes_and_accepts_exactly_320() {
    let ascii = "a".repeat(320);
    let unicode = "é".repeat(160);
    let overlong_unicode = "é".repeat(161);
    for profile in [MatchProfile::LegacySqliteLike, MatchProfile::Literal] {
        assert_eq!(matches_redirect(Some(&ascii), &ascii, profile), Ok(true));
        assert_eq!(
            matches_redirect(Some(&unicode), &unicode, profile),
            Ok(true)
        );
        assert_eq!(
            matches_redirect(Some(&overlong_unicode), &overlong_unicode, profile),
            Err(MatchError::InvalidTarget)
        );
    }
}

#[test]
fn raw_bound_is_checked_before_exact_match_or_sqlite_nul_truncation() {
    let mut overlong = "a".repeat(65_537);
    overlong.replace_range(1..2, "\0");
    for profile in [MatchProfile::LegacySqliteLike, MatchProfile::Literal] {
        assert_eq!(
            matches_redirect(Some(&overlong), "a", profile),
            Err(MatchError::LimitExceeded)
        );
    }
    let bounded = format!("{},a", "x".repeat(65_534));
    assert_eq!(bounded.len(), 65_536);
    assert_eq!(
        matches_redirect(Some(&bounded), "a", MatchProfile::Literal),
        Ok(true)
    );
}

#[test]
fn legacy_shared_work_budget_limits_large_pattern_evaluation() {
    let raw = "x".repeat(65_536);
    // Either first or second pattern fits individually; their combined work
    // exceeds the one operation budget. Resetting it between predicates would
    // incorrectly return false instead of an explicit resource error.
    let short_target = "y".repeat(60);
    assert_eq!(
        matches_redirect(Some(&raw), &short_target, MatchProfile::LegacySqliteLike),
        Err(MatchError::LimitExceeded),
        "LIKE predicates must not each receive a fresh work budget",
    );
    let target = "y".repeat(320);
    assert_eq!(
        matches_redirect(Some(&raw), &target, MatchProfile::LegacySqliteLike),
        Err(MatchError::LimitExceeded),
        "three LIKE predicates must share their bounded matching work",
    );
    assert_eq!(
        matches_redirect(Some(&raw), &target, MatchProfile::Literal),
        Ok(false)
    );
}

#[test]
fn small_exhaustive_corpus_matches_the_sqlite_predicate() {
    // Every nonempty target of length <=2 over this alphabet is valid input.
    // Source strings additionally include NUL/newline to distinguish SQLite's
    // LIKE text handling from literal comma membership. The oracle executes
    // the installed four SQL predicates, not a second matching algorithm.
    let target_alphabet = ['a', 'A', '%', '_', 'é', '\\', ','];
    let raw_alphabet = ['a', 'A', '%', '_', 'é', '\\', ',', '\0', '\n'];
    let mut targets = Vec::new();
    for first in target_alphabet {
        targets.push(first.to_string());
        for second in target_alphabet {
            targets.push(format!("{first}{second}"));
        }
    }
    let mut sources = vec![None, Some(String::new())];
    for first in raw_alphabet {
        sources.push(Some(first.to_string()));
        for second in raw_alphabet {
            sources.push(Some(format!("{first}{second}")));
        }
    }
    assert_eq!(targets.len() * sources.len(), 5_152);
    let db = Connection::open_in_memory().expect("synthetic exhaustive SQLite oracle");
    let mut statement = db
        .prepare("SELECT coalesce(?1=?2 OR ?1 LIKE ?3 OR ?1 LIKE ?4 OR ?1 LIKE ?5,0)")
        .expect("prepare synthetic membership predicate");
    let mut index = 0usize;
    for target in targets {
        let first_pattern = format!("{target},%");
        let middle_pattern = format!("%,{target},%");
        let last_pattern = format!("%,{target}");
        for source in &sources {
            let raw = source.as_deref();
            let expected: bool = statement
                .query_row(
                    params![raw, &target, &first_pattern, &middle_pattern, &last_pattern],
                    |row| row.get(0),
                )
                .expect("synthetic exhaustive reference membership");
            assert_eq!(
                matches_redirect(raw, &target, MatchProfile::LegacySqliteLike),
                Ok(expected),
                "exhaustive legacy case {index}",
            );
            let literal = raw.is_some_and(|value| value.split(',').any(|member| member == target));
            assert_eq!(
                matches_redirect(raw, &target, MatchProfile::Literal),
                Ok(literal),
                "exhaustive literal case {index}",
            );
            index += 1;
        }
    }
}
