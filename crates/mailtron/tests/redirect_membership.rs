//! Synthetic oracle for the installed legacy.get_redirects_to SQL predicate.
//!
//! This runs bundled SQLite in memory, not the legacy server or a production database.
//! Literal comma membership is an explicit comparison, not an implementation of
//! the legacy SQL. Inputs are deliberately not trimmed or case-normalized.
use rusqlite::{Connection, params};

const ALIAS: &str = "alias@example.invalid";

fn database() -> Connection {
    let db = Connection::open_in_memory().expect("synthetic SQLite database");
    db.execute_batch("CREATE TABLE users(address TEXT COLLATE BINARY, redirectTo TEXT);")
        .expect("synthetic users table");
    db
}

fn reference_matches(db: &Connection, raw: Option<&str>, login: &str, alias: &str) -> bool {
    db.execute("DELETE FROM users", [])
        .expect("reset synthetic alias");
    db.execute(
        "INSERT INTO users(address,redirectTo) VALUES(?1,?2)",
        params![ALIAS, raw],
    )
    .expect("insert synthetic alias");
    // The address predicate mirrors strict_from's subsequent exact comparison.
    // The four redirect predicates and unescaped parameters are copied from the
    // installed source; the test does not invoke application code or callbacks.
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM users WHERE address=?1 AND (redirectTo=?2 OR redirectTo LIKE ?3 OR redirectTo LIKE ?4 OR redirectTo LIKE ?5))",
        params![alias, login, format!("{login},%"), format!("%,{login},%"), format!("%,{login}")],
        |row| row.get(0),
    )
    .expect("synthetic reference membership")
}

fn literal_matches(raw: Option<&str>, login: &str) -> bool {
    raw.is_some_and(|value| value.split(',').any(|member| member == login))
}

struct Case {
    name: &'static str,
    raw: Option<&'static str>,
    login: &'static str,
    reference: bool,
    literal: bool,
}

#[test]
fn installed_sql_membership_and_literal_membership_have_explicit_differences() {
    let db = database();
    let cases = [
        Case {
            name: "null",
            raw: None,
            login: "a@example.invalid",
            reference: false,
            literal: false,
        },
        Case {
            name: "empty-list-text",
            raw: Some(""),
            login: "a@example.invalid",
            reference: false,
            literal: false,
        },
        Case {
            name: "single-exact",
            raw: Some("a@example.invalid"),
            login: "a@example.invalid",
            reference: true,
            literal: true,
        },
        Case {
            name: "single-other",
            raw: Some("b@example.invalid"),
            login: "a@example.invalid",
            reference: false,
            literal: false,
        },
        Case {
            name: "first",
            raw: Some("a@example.invalid,b@example.invalid"),
            login: "a@example.invalid",
            reference: true,
            literal: true,
        },
        Case {
            name: "middle",
            raw: Some("x@example.invalid,a@example.invalid,b@example.invalid"),
            login: "a@example.invalid",
            reference: true,
            literal: true,
        },
        Case {
            name: "last",
            raw: Some("x@example.invalid,a@example.invalid"),
            login: "a@example.invalid",
            reference: true,
            literal: true,
        },
        Case {
            name: "substring-is-not-member",
            raw: Some("za@example.invalid,b@example.invalid"),
            login: "a@example.invalid",
            reference: false,
            literal: false,
        },
        Case {
            name: "leading-space-preserved",
            raw: Some(" a@example.invalid,b@example.invalid"),
            login: "a@example.invalid",
            reference: false,
            literal: false,
        },
        Case {
            name: "space-after-comma-preserved",
            raw: Some("x@example.invalid, a@example.invalid"),
            login: "a@example.invalid",
            reference: false,
            literal: false,
        },
        Case {
            name: "trailing-space-preserved",
            raw: Some("a@example.invalid ,b@example.invalid"),
            login: "a@example.invalid",
            reference: false,
            literal: false,
        },
        Case {
            name: "single-ascii-case-sensitive-equality",
            raw: Some("A@example.invalid"),
            login: "a@example.invalid",
            reference: false,
            literal: false,
        },
        Case {
            name: "first-ascii-like-folds-case",
            raw: Some("A@example.invalid,b@example.invalid"),
            login: "a@example.invalid",
            reference: true,
            literal: false,
        },
        Case {
            name: "middle-ascii-like-folds-case",
            raw: Some("x@example.invalid,A@example.invalid,b@example.invalid"),
            login: "a@example.invalid",
            reference: true,
            literal: false,
        },
        Case {
            name: "last-ascii-like-folds-case",
            raw: Some("x@example.invalid,A@example.invalid"),
            login: "a@example.invalid",
            reference: true,
            literal: false,
        },
        Case {
            name: "nonascii-like-does-not-fold-case",
            raw: Some("Ä@example.invalid,b@example.invalid"),
            login: "ä@example.invalid",
            reference: false,
            literal: false,
        },
        Case {
            name: "nonascii-exact-member",
            raw: Some("ä@example.invalid,b@example.invalid"),
            login: "ä@example.invalid",
            reference: true,
            literal: true,
        },
        Case {
            name: "percent-is-pattern-in-list",
            raw: Some("alice@example.invalid,b@example.invalid"),
            login: "a%@example.invalid",
            reference: true,
            literal: false,
        },
        Case {
            name: "percent-single-does-not-bypass-equality",
            raw: Some("alice@example.invalid"),
            login: "a%@example.invalid",
            reference: false,
            literal: false,
        },
        Case {
            name: "underscore-is-pattern-in-list",
            raw: Some("ab@example.invalid,b@example.invalid"),
            login: "a_@example.invalid",
            reference: true,
            literal: false,
        },
        Case {
            name: "underscore-matches-one-unicode-character",
            raw: Some("aé@example.invalid,b@example.invalid"),
            login: "a_@example.invalid",
            reference: true,
            literal: false,
        },
        Case {
            name: "underscore-matches-newline",
            raw: Some("a\n@example.invalid,b@example.invalid"),
            login: "a_@example.invalid",
            reference: true,
            literal: false,
        },
        Case {
            name: "backslash-is-literal-without-escape-clause",
            raw: Some("a\\b@example.invalid,b@example.invalid"),
            login: "a\\b@example.invalid",
            reference: true,
            literal: true,
        },
        Case {
            name: "backslash-does-not-escape-percent",
            raw: Some("a\\xyz@example.invalid,b@example.invalid"),
            login: "a\\%@example.invalid",
            reference: true,
            literal: false,
        },
        Case {
            name: "comma-in-login-crosses-members",
            raw: Some("x@example.invalid,a,b,y@example.invalid"),
            login: "a,b",
            reference: true,
            literal: false,
        },
        Case {
            name: "comma-in-login-whole-value",
            raw: Some("a,b"),
            login: "a,b",
            reference: true,
            literal: false,
        },
        Case {
            name: "empty-login-whole-value",
            raw: Some(""),
            login: "",
            reference: true,
            literal: true,
        },
        Case {
            name: "empty-login-middle-member",
            raw: Some("a@example.invalid,,b@example.invalid"),
            login: "",
            reference: true,
            literal: true,
        },
        Case {
            name: "empty-login-no-empty-member",
            raw: Some("a@example.invalid,b@example.invalid"),
            login: "",
            reference: false,
            literal: false,
        },
        Case {
            name: "newline-literal-member",
            raw: Some("a\n@example.invalid,b@example.invalid"),
            login: "a\n@example.invalid",
            reference: true,
            literal: true,
        },
        Case {
            name: "like-pattern-stops-at-nul",
            raw: Some("ab\0other@example.invalid,x@example.invalid"),
            login: "ab\0login@example.invalid",
            reference: true,
            literal: false,
        },
    ];
    for case in cases {
        assert_eq!(
            reference_matches(&db, case.raw, case.login, ALIAS),
            case.reference,
            "SQLite reference case {}",
            case.name,
        );
        assert_eq!(
            literal_matches(case.raw, case.login),
            case.literal,
            "literal comparison case {}",
            case.name,
        );
    }
}

#[test]
fn bundled_sqlite_default_like_profile_is_ascii_case_insensitive_only() {
    let db = database();
    let profile: (bool, bool, bool) = db
        .query_row(
            "SELECT 'a' LIKE 'A', 'ä' LIKE 'Ä', char(10) LIKE '_'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("synthetic LIKE profile");
    assert_eq!(profile, (true, false, true));
}

#[test]
fn final_alias_address_comparison_remains_exact() {
    let db = database();
    assert!(reference_matches(
        &db,
        Some("a@example.invalid"),
        "a@example.invalid",
        ALIAS
    ));
    assert!(!reference_matches(
        &db,
        Some("a@example.invalid"),
        "a@example.invalid",
        "Alias@example.invalid"
    ));
}
