//! Import/export coverage for legacy SpamAssassin configuration.
//!
//! These tests exercise parsing and round-tripping only. They do not start
//! SpamAssassin, compile rules, score messages or open a Bayes database.

use rmail::spamassassin::{
    AllowedSet, ConfigEntry, DnsAvailable, ParseErrorKind, ReportSafe, RewriteHeaderField,
    ScoreValue, SpamAssassinConfig,
};

#[test]
fn defaults_match_documented_spamassassin_values() {
    let config = SpamAssassinConfig::default();
    assert_eq!(config.required_score, 5.0);
    assert_eq!(config.report_safe, ReportSafe::AttachMessage);
    assert_eq!(config.report_safe.code(), 1);
    assert_eq!(config.ok_languages, AllowedSet::All);
    assert_eq!(config.ok_locales, AllowedSet::All);
    assert!(config.rewrite_headers.is_empty());
    assert!(config.whitelist_from.is_empty());
    assert!(config.blacklist_from.is_empty());
    assert!(config.score_rules.is_empty());
    assert_eq!(
        config.dns_available,
        DnsAvailable::Test { domains: vec![] },
        "legacy SpamAssassin defaulted dns_available to test"
    );
    assert_eq!(DnsAvailable::default(), config.dns_available);
    assert!(!config.skip_rbl_checks);
    assert!(config.use_bayes);
    assert!(config.test_toggles.is_empty());
    assert!(config.entries.is_empty());
    assert!(config.unknown.is_empty());
    assert!(config.bayes.auto_learn);
    assert_eq!(config.bayes.auto_learn_threshold_nonspam, 0.1);
    assert_eq!(config.bayes.auto_learn_threshold_spam, 12.0);
    assert_eq!(config.bayes.min_ham_num, 200);
    assert_eq!(config.bayes.min_spam_num, 200);
    assert_eq!(config.bayes.path, None);
    assert_eq!(config.bayes.file_mode, 0o700);
    assert!(config.bayes.ignore_headers.is_empty());
    assert!(config.bayes.other.is_empty());

    let parsed = SpamAssassinConfig::parse("").expect("empty local.cf");
    assert_eq!(parsed, SpamAssassinConfig::default());
}

#[test]
fn parses_every_required_legacy_directive() {
    let source = r#"# legacy local.cf
required_hits 6.5
rewrite_header Subject "*** SPAM ***"
rewrite_header From "[SPAM]"
rewrite_header To "SPAM"
report_safe 2
ok_languages en de fr
ok_locales en ja
whitelist_from friend@example.com *@trusted.example
welcomelist_from legacy@example.com
blacklist_from spammer@example.net
blocklist_from old@example.net
score MISSING_SUBJECT 1.5
score BAYES_99 0 0 3.5 4.0
score LOCAL_RULE (2.5)
bayes_auto_learn 0
bayes_auto_learn_threshold_nonspam 0.2
bayes_auto_learn_threshold_spam 11.5
bayes_min_ham_num 150
bayes_min_spam_num 175
bayes_path "/var/lib/spamassassin/bayes data"
bayes_file_mode 0750
bayes_ignore_header X-Spam-Flag
bayes_ignore_header X-Spam-Status X-Bogosity
bayes_ignore_from ignored@example.org
bayes_ignore_to list@example.org
bayes_sql_dsn "dbi:Pg:dbname=sa"
dns_available test: dns1.example dns2.example
skip_rbl_checks yes
use_bayes no
tests BAYES_99 off
tests LOCAL_RULE on
custom_key word one
"#;
    let config = SpamAssassinConfig::parse(source).expect("legacy local.cf");

    assert_eq!(config.required_score, 6.5);
    assert_eq!(config.report_safe, ReportSafe::AttachText);
    assert_eq!(
        config.ok_languages,
        AllowedSet::Listed(vec!["en".into(), "de".into(), "fr".into()])
    );
    assert_eq!(
        config.ok_locales,
        AllowedSet::Listed(vec!["en".into(), "ja".into()])
    );
    assert!(config.ok_languages.allows("EN"));
    assert!(!config.ok_locales.allows("de"));

    assert_eq!(
        config
            .rewrite_headers
            .iter()
            .map(|rewrite| (rewrite.field, rewrite.value.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (RewriteHeaderField::Subject, "*** SPAM ***"),
            (RewriteHeaderField::From, "[SPAM]"),
            (RewriteHeaderField::To, "SPAM"),
        ]
    );
    assert_eq!(
        config.rewrite_header(RewriteHeaderField::Subject),
        Some("*** SPAM ***")
    );

    assert_eq!(
        config.whitelist_from,
        vec![
            "friend@example.com".to_string(),
            "*@trusted.example".to_string(),
            "legacy@example.com".to_string(),
        ]
    );
    assert_eq!(
        config.blacklist_from,
        vec![
            "spammer@example.net".to_string(),
            "old@example.net".to_string(),
        ]
    );

    let single = config.score_for("MISSING_SUBJECT").expect("single score");
    assert_eq!(single.scores, vec![ScoreValue::Absolute(1.5)]);
    let bayes = config.score_for("BAYES_99").expect("four scores");
    assert_eq!(
        bayes.scores,
        vec![
            ScoreValue::Absolute(0.0),
            ScoreValue::Absolute(0.0),
            ScoreValue::Absolute(3.5),
            ScoreValue::Absolute(4.0),
        ]
    );
    let relative = config.score_for("LOCAL_RULE").expect("relative score");
    assert_eq!(relative.scores, vec![ScoreValue::Relative(2.5)]);
    assert!(relative.scores[0].is_relative());
    assert_eq!(relative.scores[0].points(), 2.5);

    assert!(!config.bayes.auto_learn);
    assert_eq!(config.bayes.auto_learn_threshold_nonspam, 0.2);
    assert_eq!(config.bayes.auto_learn_threshold_spam, 11.5);
    assert_eq!(config.bayes.min_ham_num, 150);
    assert_eq!(config.bayes.min_spam_num, 175);
    assert_eq!(
        config.bayes.path.as_deref(),
        Some("/var/lib/spamassassin/bayes data")
    );
    assert_eq!(config.bayes.file_mode, 0o750);
    assert_eq!(
        config.bayes.ignore_headers,
        vec!["X-Spam-Flag", "X-Spam-Status", "X-Bogosity"]
    );
    assert!(config.bayes.ignores_header("x-spam-status"));
    assert_eq!(config.bayes.ignore_from, vec!["ignored@example.org"]);
    assert_eq!(config.bayes.ignore_to, vec!["list@example.org"]);
    assert_eq!(config.bayes.other.len(), 1);
    assert_eq!(config.bayes.other[0].key, "bayes_sql_dsn");
    assert_eq!(config.bayes.other[0].value, "\"dbi:Pg:dbname=sa\"");
    assert_eq!(config.bayes.other[0].line, 27);

    assert_eq!(
        config.dns_available,
        DnsAvailable::Test {
            domains: vec!["dns1.example".into(), "dns2.example".into()],
        }
    );
    assert!(config.skip_rbl_checks);
    assert!(!config.use_bayes);
    assert_eq!(config.test_enabled("BAYES_99"), Some(false));
    assert_eq!(config.test_enabled("LOCAL_RULE"), Some(true));
    assert_eq!(config.test_enabled("UNKNOWN_RULE"), None);

    assert_eq!(config.unknown.len(), 1);
    assert_eq!(config.unknown[0].key, "custom_key");
    assert_eq!(config.unknown[0].value, "word one");
    assert_eq!(config.unknown[0].line, 33);
    assert_eq!(config.entries.len(), source.lines().count());
    assert_eq!(config.export(), source);
}

#[test]
fn preserves_comments_blank_lines_order_and_escaped_hashes() {
    let source = r#"# top-level comment
  # indented comment

required_score 5.5   # trailing comment
rewrite_header Subject \#SPAM\#
whitelist_from "quoted@example.com"
bayes_path "/tmp/bayes dir"
  # final comment
"#;
    let config = SpamAssassinConfig::parse(source).expect("commented local.cf");

    assert_eq!(config.required_score, 5.5);
    assert_eq!(
        config.rewrite_header(RewriteHeaderField::Subject),
        Some("#SPAM#")
    );
    assert_eq!(config.whitelist_from, vec!["quoted@example.com"]);
    assert_eq!(config.bayes.path.as_deref(), Some("/tmp/bayes dir"));

    assert!(matches!(
        config.entries[0],
        ConfigEntry::Comment { line: 1, .. }
    ));
    assert!(matches!(
        config.entries[1],
        ConfigEntry::Comment { line: 2, .. }
    ));
    assert!(matches!(
        config.entries[2],
        ConfigEntry::Blank { line: 3, .. }
    ));
    assert_eq!(config.entries[1].raw(), "  # indented comment");
    assert_eq!(config.entries[2].raw(), "");
    assert_eq!(
        config.entries[3]
            .directive()
            .map(|directive| directive.raw.as_str()),
        Some("required_score 5.5   # trailing comment")
    );
    assert_eq!(config.export(), source);
}

#[test]
fn preserves_unknown_directives_in_source_order() {
    let source = "zzz first\naaa second value\nflag\nzzz third\n";
    let config = SpamAssassinConfig::parse(source).expect("unknown directives");

    assert_eq!(
        config
            .unknown
            .iter()
            .map(|directive| (directive.key.as_str(), directive.value.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("zzz", "first"),
            ("aaa", "second value"),
            ("flag", ""),
            ("zzz", "third"),
        ]
    );
    assert_eq!(
        config
            .unknown
            .iter()
            .map(|directive| directive.line)
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4]
    );
    assert_eq!(config.export(), source);
}

#[test]
fn duplicate_keys_follow_last_wins_and_append_rules() {
    let source = "\
required_score 5
required_score 7
ok_languages en
ok_languages de fr
whitelist_from a@example.com
whitelist_from b@example.com c@example.com
score RULE 1.0
score RULE 2.0
rewrite_header Subject first
rewrite_header Subject second
tests RULE on
tests RULE off
";
    let config = SpamAssassinConfig::parse(source).expect("duplicate keys");

    assert_eq!(config.required_score, 7.0);
    assert_eq!(
        config.ok_languages,
        AllowedSet::Listed(vec!["de".into(), "fr".into()])
    );
    assert_eq!(
        config.whitelist_from,
        vec![
            "a@example.com".to_string(),
            "b@example.com".to_string(),
            "c@example.com".to_string(),
        ]
    );
    assert_eq!(config.score_rules.len(), 2);
    assert_eq!(
        config.score_for("RULE").expect("last score").scores,
        vec![ScoreValue::Absolute(2.0)]
    );
    assert_eq!(
        config.rewrite_header(RewriteHeaderField::Subject),
        Some("second")
    );
    assert_eq!(config.test_enabled("RULE"), Some(false));
    assert_eq!(config.export(), source);
}

#[test]
fn quoted_values_can_contain_spaces_and_escaped_quotes() {
    let source = "rewrite_header Subject \"hello \\\"world\\\"\"\nbayes_path \"a b c\"\n";
    let config = SpamAssassinConfig::parse(source).expect("quoted values");

    assert_eq!(
        config.rewrite_header(RewriteHeaderField::Subject),
        Some("hello \"world\"")
    );
    assert_eq!(config.bayes.path.as_deref(), Some("a b c"));
    assert_eq!(config.export(), source);
}

#[test]
fn malformed_input_reports_typed_errors_with_line_numbers() {
    let cases = [
        ("required_score", "missing value"),
        ("required_score nope", "invalid number"),
        ("required_score 101", "outside supported range"),
        ("required_score -1", "outside supported range"),
        ("use_bayes maybe", "invalid boolean"),
        ("report_safe 3", "invalid report_safe"),
        ("dns_available perhaps", "invalid dns_available"),
        ("score ONLY_NAME", "found 0"),
        ("score RULE 1 2", "found 2"),
        ("score 1BAD 1.0", "invalid test name"),
        ("bayes_file_mode 999", "invalid file mode"),
        ("bayes_min_ham_num -1", "invalid unsigned integer"),
        ("rewrite_header X-Spam yes", "invalid rewrite_header field"),
        ("rewrite_header Subject", "missing value"),
        (
            "rewrite_header Subject \"unterminated",
            "unterminated quoted value",
        ),
        ("ok_languages all en", "invalid language/locale list"),
        ("tests RULE maybe", "invalid tests toggle"),
        ("bayes_path \"\"", "empty value"),
        ("score RULE (1.0", "invalid number"),
        ("score RULE 1.0 2.0 3.0 4.0 5.0", "found 5"),
        ("bayes_path \"unterminated", "unterminated quoted value"),
        ("unknown_key \u{1}", "control character"),
    ];
    for (source, fragment) in cases {
        let error = SpamAssassinConfig::parse(source).expect_err(source);
        assert_eq!(error.line(), 1, "{source}");
        assert!(
            error.to_string().contains(fragment),
            "{source}: {error} did not contain {fragment}"
        );
        assert!(!error.directive().is_empty());
    }

    let error =
        SpamAssassinConfig::parse("# header\n\nrequired_score nope\n").expect_err("line number");
    assert_eq!(error.line(), 3);
    assert_eq!(error.directive(), "required_score");
    assert!(matches!(
        error.kind(),
        ParseErrorKind::InvalidNumber { value } if value == "nope"
    ));
    assert!(error.to_string().starts_with("line 3: required_score:"));

    let error = SpamAssassinConfig::parse("score RULE 1 2").expect_err("score count");
    assert!(matches!(
        error.kind(),
        ParseErrorKind::InvalidScoreCount { count: 2 }
    ));

    let error = SpamAssassinConfig::parse("bayes_path \"\"").expect_err("empty value");
    assert!(matches!(error.kind(), ParseErrorKind::EmptyValue));

    let error = SpamAssassinConfig::parse("required_score 101").expect_err("range");
    assert!(matches!(
        error.kind(),
        ParseErrorKind::NumberOutOfRange { .. }
    ));
}

#[test]
fn accepts_legacy_numeric_and_boolean_spellings() {
    assert_eq!(
        SpamAssassinConfig::parse("required_score +5.\n")
            .expect("plus and trailing dot")
            .required_score,
        5.0
    );
    assert!(
        SpamAssassinConfig::parse("skip_rbl_checks YES\n")
            .expect("uppercase yes")
            .skip_rbl_checks
    );
    assert!(
        !SpamAssassinConfig::parse("use_bayes 0\n")
            .expect("numeric false")
            .use_bayes
    );
    assert_eq!(
        SpamAssassinConfig::parse("report_safe 0\n")
            .expect("report_safe zero")
            .report_safe,
        ReportSafe::HeadersOnly
    );
    assert_eq!(
        SpamAssassinConfig::parse("dns_available no\n")
            .expect("dns no")
            .dns_available,
        DnsAvailable::No
    );
    assert_eq!(
        SpamAssassinConfig::parse("dns_available test\n")
            .expect("dns test")
            .dns_available,
        DnsAvailable::Test { domains: vec![] }
    );
    assert_eq!(
        SpamAssassinConfig::parse("bayes_file_mode 700\n")
            .expect("three-digit mode")
            .bayes
            .file_mode,
        0o700
    );
}

#[test]
fn is_case_insensitive_for_directive_names_and_dashes() {
    let source = "Required-Score 4.5\nUSE-BAYES no\n";
    let config = SpamAssassinConfig::parse(source).expect("normalized keys");

    assert_eq!(config.required_score, 4.5);
    assert!(!config.use_bayes);
    assert!(config.unknown.is_empty());
    assert_eq!(config.export(), source);
}

#[test]
fn export_round_trips_after_line_ending_normalization() {
    let source = "# comment\r\n\r\nrequired_score 5.5 # inline\r\ncustom_key \"value\"\r\n";
    let config = SpamAssassinConfig::parse(source).expect("CRLF input");
    let exported = config.export();

    assert_eq!(
        exported,
        "# comment\n\nrequired_score 5.5 # inline\ncustom_key \"value\"\n"
    );
    let reparsed = SpamAssassinConfig::parse(&exported).expect("exported input");
    assert_eq!(reparsed, config);
    assert_eq!(reparsed.export(), exported);
}

#[test]
fn export_preserves_bom_and_adds_a_missing_final_newline() {
    let with_bom = "\u{feff}required_score 5.5\n";
    let config = SpamAssassinConfig::parse(with_bom).expect("BOM input");
    assert_eq!(config.required_score, 5.5);
    assert_eq!(config.export(), with_bom);

    let without_newline = SpamAssassinConfig::parse("required_score 5").expect("no final LF");
    assert_eq!(without_newline.export(), "required_score 5\n");
}

#[test]
fn tolerates_empty_and_comment_only_documents_without_panicking() {
    for source in [
        "",
        "\n",
        "\r\n",
        "# only\n",
        "   \t  \n",
        "\u{feff}",
        "#\n#\n",
    ] {
        let config = SpamAssassinConfig::parse(source).expect(source);
        let exported = config.export();
        let reparsed = SpamAssassinConfig::parse(&exported).expect("reparse");
        assert_eq!(reparsed, config, "{source:?}");
    }
}
