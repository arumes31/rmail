//! Integration tests for the bounded Sieve parser and validator.
//!
//! Every test drives the validator with in-memory octets, as a ManageSieve
//! `PUTSCRIPT`/`CHECKSCRIPT` implementation would. No script is executed.

use rmail::managesieve::ScriptValidator as _;
use rmail::sieve::{
    AddressPart, BodyTransform, Command, Comparator, ConfigError, DatePart, Error, ErrorKind,
    IncludeLocation, Limits, ManageSieveValidator, MatchType, RelationKind, RelationOp, Script,
    SetModifier, Test, Validator, ZoneSpec, validate,
};

fn parse(script: &str) -> Script {
    validate(script.as_bytes()).unwrap_or_else(|error| panic!("expected valid script: {error}"))
}

fn reject(script: &str) -> Error {
    validate(script.as_bytes()).expect_err("expected the script to be rejected")
}

fn last_command(script: &str) -> Command {
    parse(script)
        .commands()
        .last()
        .cloned()
        .expect("script has a command")
}

fn first_test(script: &str) -> Test {
    let parsed = parse(script);
    parsed
        .commands()
        .iter()
        .find_map(|command| match command {
            Command::If { arms, .. } => Some(arms[0].test.clone()),
            _ => None,
        })
        .expect("script contains an if command")
}

fn assert_position(script: &str, line: u32, column: u32) {
    let error = reject(script);
    assert_eq!(
        (error.line(), error.column()),
        (line, column),
        "script {script:?} reported {error}"
    );
}

#[test]
fn minimal_scripts_are_accepted() {
    let script = parse("keep;");
    assert!(matches!(&script.commands()[0], Command::Keep { .. }));
    assert!(script.required_extensions().is_empty());

    assert!(matches!(&last_command("stop;"), Command::Stop { .. }));
    assert!(matches!(&last_command("discard;"), Command::Discard { .. }));
    assert!(matches!(
        &last_command("if true { keep; }"),
        Command::If { .. }
    ));
    assert!(matches!(
        &last_command("# hash comment\n/* bracketed\ncomment */\nstop;"),
        Command::Stop { .. }
    ));
}

#[test]
fn empty_and_comment_only_scripts_are_rejected() {
    assert!(matches!(reject("").kind(), ErrorKind::EmptyScript));
    assert!(matches!(
        reject("# only a comment\n").kind(),
        ErrorKind::EmptyScript
    ));
    assert!(matches!(
        reject("/* only a comment */").kind(),
        ErrorKind::EmptyScript
    ));
}

#[test]
fn require_is_tracked_in_order() {
    let script = parse("require [\"reject\", \"fileinto\"];\nif true { keep; }");
    let names: Vec<&str> = script
        .required_extensions()
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(names, ["reject", "fileinto"]);
    assert!(script.uses_extension("fileinto"));
    assert!(!script.uses_extension("vacation"));

    let script = parse("require \"fileinto\";\nrequire \"vacation\";");
    let names: Vec<&str> = script
        .required_extensions()
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(names, ["fileinto", "vacation"]);
    assert_eq!(script.commands().len(), 2);
}

#[test]
fn require_must_precede_other_commands() {
    let error = reject("keep;\nrequire \"fileinto\";");
    assert!(matches!(error.kind(), ErrorKind::RequireAfterCommand));
    assert_eq!((error.line(), error.column()), (2, 1));

    // A require nested in a block is still after a non-require command.
    let error = reject("if true { require \"fileinto\"; }");
    assert!(matches!(error.kind(), ErrorKind::RequireAfterCommand));
    assert_eq!((error.line(), error.column()), (1, 11));
}

#[test]
fn duplicate_require_is_rejected() {
    let error = reject("require [\"fileinto\", \"fileinto\"];");
    assert!(matches!(
        error.kind(),
        ErrorKind::DuplicateExtension(name) if name == "fileinto"
    ));
    assert_eq!((error.line(), error.column()), (1, 22));

    let error = reject("require \"fileinto\";\nrequire \"fileinto\";");
    assert!(matches!(
        error.kind(),
        ErrorKind::DuplicateExtension(name) if name == "fileinto"
    ));
    assert_eq!((error.line(), error.column()), (2, 9));
}

#[test]
fn unknown_extension_is_rejected_at_its_own_position() {
    let error = reject("require [\n  \"fileinto\",\n  \"bogus\"\n];");
    assert!(matches!(
        error.kind(),
        ErrorKind::UnknownExtension(name) if name == "bogus"
    ));
    assert_eq!((error.line(), error.column()), (3, 3));
}

#[test]
fn every_supported_extension_can_be_required() {
    let script = parse(
        "require [\"body\", \"copy\", \"date\", \"editheader\", \"envelope\", \"fileinto\", \
         \"foreverypart\", \"imap4flags\", \"include\", \"index\", \"regex\", \"relational\", \
         \"reject\", \"variables\", \"vacation\"];",
    );
    assert_eq!(script.required_extensions().len(), 15);
}

#[test]
fn capability_names_are_case_sensitive_but_commands_are_not() {
    assert!(matches!(
        reject("require \"FileInto\";").kind(),
        ErrorKind::UnknownExtension(name) if name == "FileInto"
    ));
    let script = parse("REQUIRE \"fileinto\";\nIF TRUE { FILEINTO \"INBOX\"; }");
    assert!(matches!(
        &script.commands()[1],
        Command::If { arms, .. } if matches!(&arms[0].test, Test::True { .. })
    ));
}

#[test]
fn unknown_commands_tests_and_tags_are_typed() {
    let error = reject("bogus;");
    assert!(matches!(error.kind(), ErrorKind::UnknownCommand(name) if name == "bogus"));
    assert_eq!((error.line(), error.column()), (1, 1));

    let error = reject("if bogus { keep; }");
    assert!(matches!(error.kind(), ErrorKind::UnknownTest(name) if name == "bogus"));
    assert_eq!((error.line(), error.column()), (1, 4));

    let error = reject("require \"fileinto\";\nfileinto :bogus \"INBOX\";");
    assert!(matches!(
        error.kind(),
        ErrorKind::UnknownTag { command, tag } if *command == "fileinto" && tag == "bogus"
    ));
    assert_eq!((error.line(), error.column()), (2, 10));

    let error = reject("keep :bogus;");
    assert!(matches!(
        error.kind(),
        ErrorKind::UnknownTag { command, tag } if *command == "keep" && tag == "bogus"
    ));

    let error = reject("if header :bogus \"X\" \"y\" { keep; }");
    assert!(matches!(
        error.kind(),
        ErrorKind::UnknownTag { command, tag } if *command == "header" && tag == "bogus"
    ));

    let error = reject("if exists :mime \"X\" { keep; }");
    assert!(matches!(
        error.kind(),
        ErrorKind::UnknownTag { command, tag } if *command == "exists" && tag == "mime"
    ));
}

#[test]
fn multiline_strings_keep_content_and_unstuff_dots() {
    let script = parse("require \"fileinto\";\nfileinto text:\nline one\n..dot\n.\n;\n");
    match &script.commands()[1] {
        Command::FileInto { mailbox, .. } => assert_eq!(mailbox, "line one\n.dot\n"),
        other => panic!("unexpected command: {other:?}"),
    }

    let script = parse("require \"fileinto\";\nfileinto text:\n..\n.foo\n.\n;\n");
    match &script.commands()[1] {
        Command::FileInto { mailbox, .. } => assert_eq!(mailbox, ".\n.foo\n"),
        other => panic!("unexpected command: {other:?}"),
    }

    let script = parse("require \"fileinto\";\nfileinto text: # reason here\nbody\n.\n;\n");
    match &script.commands()[1] {
        Command::FileInto { mailbox, .. } => assert_eq!(mailbox, "body\n"),
        other => panic!("unexpected command: {other:?}"),
    }

    let script = parse("require \"fileinto\";\r\nfileinto text:\r\nline\r\n.\r\n;\r\n");
    match &script.commands()[1] {
        Command::FileInto { mailbox, .. } => assert_eq!(mailbox, "line\r\n"),
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn multiline_string_errors_are_typed() {
    let error = reject("redirect text:x\n.\n;");
    assert!(matches!(error.kind(), ErrorKind::InvalidMultilineStart));

    let error = reject("redirect text:\nbody\n;");
    assert!(matches!(
        error.kind(),
        ErrorKind::UnterminatedMultilineString
    ));

    let error = reject("redirect text:\nbody");
    assert!(matches!(
        error.kind(),
        ErrorKind::UnterminatedMultilineString
    ));
}

#[test]
fn quoted_strings_decode_escapes() {
    let script = parse(r#"require "fileinto"; fileinto "a\"b\\c\q";"#);
    match &script.commands()[1] {
        Command::FileInto { mailbox, .. } => assert_eq!(mailbox, r#"a"b\cq"#),
        other => panic!("unexpected command: {other:?}"),
    }
    // An undefined escape is the escaped octet alone (RFC 5228 section 2.4.2).
    let script = parse(r#"redirect "\n\t";"#);
    match &script.commands()[0] {
        Command::Redirect { address, .. } => assert_eq!(address, "nt"),
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn quoted_strings_may_span_lines() {
    let script = parse("require \"fileinto\";\nfileinto \"one\ntwo\";");
    match &script.commands()[1] {
        Command::FileInto { mailbox, .. } => assert_eq!(mailbox, "one\ntwo"),
        other => panic!("unexpected command: {other:?}"),
    }
    // The line counter keeps running through the string.
    assert_position(
        "require \"fileinto\";\nfileinto \"one\ntwo\";\nbogus;",
        4,
        1,
    );
}

#[test]
fn every_action_is_parsed() {
    assert!(matches!(&last_command("stop;"), Command::Stop { .. }));
    assert!(matches!(&last_command("keep;"), Command::Keep { .. }));
    assert!(matches!(&last_command("discard;"), Command::Discard { .. }));

    match last_command("require \"fileinto\";\nfileinto \"INBOX\";") {
        Command::FileInto { copy, mailbox, .. } => {
            assert!(!copy);
            assert_eq!(mailbox, "INBOX");
        }
        other => panic!("unexpected command: {other:?}"),
    }
    match last_command("require [\"fileinto\", \"copy\"];\nfileinto :copy \"INBOX\";") {
        Command::FileInto { copy, mailbox, .. } => {
            assert!(copy);
            assert_eq!(mailbox, "INBOX");
        }
        other => panic!("unexpected command: {other:?}"),
    }
    match last_command("redirect \"a@example.org\";") {
        Command::Redirect { copy, address, .. } => {
            assert!(!copy);
            assert_eq!(address, "a@example.org");
        }
        other => panic!("unexpected command: {other:?}"),
    }
    match last_command("require \"copy\";\nredirect :copy \"a@example.org\";") {
        Command::Redirect { copy, .. } => assert!(copy),
        other => panic!("unexpected command: {other:?}"),
    }
    match last_command("require \"reject\";\nreject \"no thanks\";") {
        Command::Reject { reason, .. } => assert_eq!(reason, "no thanks"),
        other => panic!("unexpected command: {other:?}"),
    }
    match last_command("require \"include\";\nreturn;") {
        Command::Return { .. } => {}
        other => panic!("unexpected command: {other:?}"),
    }
    match last_command("require \"include\";\ninclude :global :once :optional \"other\";") {
        Command::Include(include) => {
            assert_eq!(include.location, IncludeLocation::Global);
            assert!(include.once);
            assert!(include.optional);
            assert_eq!(include.script, "other");
        }
        other => panic!("unexpected command: {other:?}"),
    }
    match last_command("require \"include\";\ninclude \"personal-script\";") {
        Command::Include(include) => assert_eq!(include.location, IncludeLocation::Personal),
        other => panic!("unexpected command: {other:?}"),
    }
    match last_command("require \"foreverypart\";\nbreak :name \"outer\";") {
        Command::Break { name, .. } => assert_eq!(name.as_deref(), Some("outer")),
        other => panic!("unexpected command: {other:?}"),
    }
    match last_command("require \"foreverypart\";\nif true { break; }") {
        Command::If { arms, .. } => {
            assert!(matches!(
                &arms[0].block[0],
                Command::Break { name: None, .. }
            ));
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn vacation_fields_are_parsed() {
    let script = parse(
        "require \"vacation\";\nvacation :days 3 :subject \"Away\" :from \"me@example.org\" \
         :addresses [\"a@example.org\", \"b@example.org\"] :mime :handle \"h\" text:\n\
         I am away.\n.\n;\n",
    );
    match &script.commands()[1] {
        Command::Vacation(vacation) => {
            assert_eq!(vacation.days, Some(3));
            assert_eq!(vacation.subject.as_deref(), Some("Away"));
            assert_eq!(vacation.from.as_deref(), Some("me@example.org"));
            assert_eq!(
                vacation.addresses,
                Some(vec!["a@example.org".to_owned(), "b@example.org".to_owned()])
            );
            assert!(vacation.mime);
            assert_eq!(vacation.handle.as_deref(), Some("h"));
            assert_eq!(vacation.reason, "I am away.\n");
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn set_modifiers_and_names_are_validated() {
    match last_command("require \"variables\";\nset :lower :upperfirst \"name\" \"${value}\";") {
        Command::Set {
            modifiers,
            name,
            value,
            ..
        } => {
            assert_eq!(modifiers, [SetModifier::Lower, SetModifier::UpperFirst]);
            assert_eq!(name, "name");
            assert_eq!(value, "${value}");
        }
        other => panic!("unexpected command: {other:?}"),
    }
    assert_eq!(
        parse("require \"variables\";\nset \"1\" \"x\";")
            .commands()
            .len(),
        2
    );
    let error = reject("require \"variables\";\nset :lower :upper \"name\" \"x\";");
    assert!(matches!(
        error.kind(),
        ErrorKind::ConflictingTags { command, .. } if *command == "set"
    ));

    let error = reject("require \"variables\";\nset \"bad name\" \"x\";");
    assert!(matches!(
        error.kind(),
        ErrorKind::InvalidVariableName(name) if name == "bad name"
    ));

    let error = reject("require \"variables\";\nset \"${name}\" \"x\";");
    assert!(matches!(
        error.kind(),
        ErrorKind::InvalidVariableName(name) if name == "${name}"
    ));
}

#[test]
fn editheader_fields_are_validated() {
    match last_command("require \"editheader\";\naddheader :last \"X-Test\" \"value\";") {
        Command::AddHeader {
            last, field, value, ..
        } => {
            assert!(last);
            assert_eq!(field, "X-Test");
            assert_eq!(value, "value");
        }
        other => panic!("unexpected command: {other:?}"),
    }

    match last_command(
        "require \"editheader\";\ndeleteheader :index 2 :last :contains \"Received\" \"example.org\";",
    ) {
        Command::DeleteHeader(delete) => {
            assert_eq!(delete.index, Some(2));
            assert!(delete.last);
            assert_eq!(delete.options.match_type, MatchType::Contains);
            assert_eq!(delete.field, "Received");
            assert_eq!(delete.value_patterns, Some(vec!["example.org".to_owned()]));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let error = reject("require \"editheader\";\naddheader \"Bad Name\" \"value\";");
    assert!(matches!(
        error.kind(),
        ErrorKind::InvalidHeaderName(name) if name == "Bad Name"
    ));

    let error = reject("require \"editheader\";\ndeleteheader \"X:Y\";");
    assert!(matches!(
        error.kind(),
        ErrorKind::InvalidHeaderName(name) if name == "X:Y"
    ));
}

#[test]
fn if_chains_are_grouped() {
    let script = parse("if true { keep; } elsif false { discard; } else { stop; }");
    let Command::If {
        arms, otherwise, ..
    } = &script.commands()[0]
    else {
        panic!("expected an if command");
    };
    assert_eq!(arms.len(), 2);
    assert!(matches!(&arms[1].test, Test::False { .. }));
    assert_eq!(otherwise.as_ref().map(Vec::len), Some(1));

    // The second `else` is no longer part of the chain.
    let error = reject("if true { keep; } else { discard; } else { stop; }");
    assert!(matches!(error.kind(), ErrorKind::ElseWithoutIf));
}

#[test]
fn every_test_is_parsed() {
    assert!(matches!(
        &first_test("if true { keep; }"),
        Test::True { .. }
    ));
    assert!(matches!(
        &first_test("if false { keep; }"),
        Test::False { .. }
    ));

    match first_test("if allof (true, false) { keep; }") {
        Test::AllOf { tests, .. } => assert_eq!(tests.len(), 2),
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test("if anyof (true, anyof (false, true)) { keep; }") {
        Test::AnyOf { tests, .. } => assert_eq!(tests.len(), 2),
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test("if not true { keep; }") {
        Test::Not { test, .. } => assert!(matches!(*test, Test::True { .. })),
        other => panic!("unexpected test: {other:?}"),
    }
    // A parenthesized test list used as a condition is an implicit allof.
    match first_test("if (true, false) { keep; }") {
        Test::AllOf { tests, .. } => assert_eq!(tests.len(), 2),
        other => panic!("unexpected test: {other:?}"),
    }

    match first_test("if exists [\"From\", \"Date\"] { keep; }") {
        Test::Exists { headers, .. } => assert_eq!(headers, ["From", "Date"]),
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test("if exists \"From\" { keep; }") {
        Test::Exists { headers, .. } => assert_eq!(headers, ["From"]),
        other => panic!("unexpected test: {other:?}"),
    }

    match first_test("if header :is \"Subject\" \"hello\" { keep; }") {
        Test::Header {
            options,
            headers,
            keys,
            ..
        } => {
            assert_eq!(options.match_type, MatchType::Is);
            assert_eq!(options.comparator, Comparator::AsciiCasemap);
            assert_eq!(headers, ["Subject"]);
            assert_eq!(keys, ["hello"]);
        }
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test("if header :contains :comparator \"i;octet\" \"Subject\" \"x\" { keep; }") {
        Test::Header { options, .. } => {
            assert_eq!(options.match_type, MatchType::Contains);
            assert_eq!(options.comparator, Comparator::Octet);
        }
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test("if header :matches \"Subject\" \"*x*\" { keep; }") {
        Test::Header { options, .. } => assert_eq!(options.match_type, MatchType::Matches),
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test("require \"regex\";\nif header :regex \"Subject\" \"a.*b\" { keep; }") {
        Test::Header { options, .. } => assert_eq!(options.match_type, MatchType::Regex),
        other => panic!("unexpected test: {other:?}"),
    }

    match first_test("if address :is :all \"From\" \"a@b\" { keep; }") {
        Test::Address { options, .. } => assert_eq!(options.address_part, AddressPart::All),
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test("if address :localpart :is \"From\" \"a\" { keep; }") {
        Test::Address { options, .. } => assert_eq!(options.address_part, AddressPart::LocalPart),
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test("if address :domain :is \"From\" \"b\" { keep; }") {
        Test::Address { options, .. } => assert_eq!(options.address_part, AddressPart::Domain),
        other => panic!("unexpected test: {other:?}"),
    }
    // The default address part is :all.
    match first_test("if address \"From\" \"a@b\" { keep; }") {
        Test::Address { options, .. } => assert_eq!(options.address_part, AddressPart::All),
        other => panic!("unexpected test: {other:?}"),
    }

    match first_test("require \"envelope\";\nif envelope :all :is \"from\" \"a@b\" { keep; }") {
        Test::Envelope { parts, keys, .. } => {
            assert_eq!(parts, ["from"]);
            assert_eq!(keys, ["a@b"]);
        }
        other => panic!("unexpected test: {other:?}"),
    }

    match first_test("if size :over 100K { keep; }") {
        Test::Size { over, limit, .. } => {
            assert!(over);
            assert_eq!(limit, 102_400);
        }
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test("if size :under 2g { keep; }") {
        Test::Size { over, limit, .. } => {
            assert!(!over);
            assert_eq!(limit, 2 * 1_073_741_824);
        }
        other => panic!("unexpected test: {other:?}"),
    }

    match first_test("require \"body\";\nif body :text :contains \"x\" { keep; }") {
        Test::Body { transform, .. } => assert_eq!(transform, BodyTransform::Text),
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test("require \"body\";\nif body :raw \"x\" { keep; }") {
        Test::Body { transform, .. } => assert_eq!(transform, BodyTransform::Raw),
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test(
        "require \"body\";\nif body :content [\"text/plain\", \"text/html\"] :contains \"x\" { keep; }",
    ) {
        Test::Body { transform, .. } => {
            assert_eq!(
                transform,
                BodyTransform::Content(vec!["text/plain".to_owned(), "text/html".to_owned()])
            );
        }
        other => panic!("unexpected test: {other:?}"),
    }

    match first_test("require \"imap4flags\";\nif hasflag :contains \"\\\\Seen\" { keep; }") {
        Test::HasFlag {
            variables, flags, ..
        } => {
            assert!(variables.is_none());
            assert_eq!(flags, [r"\Seen"]);
        }
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test("require \"imap4flags\";\nif hasflag :is \"MyFlags\" \"Junk\" { keep; }") {
        Test::HasFlag {
            variables, flags, ..
        } => {
            assert_eq!(variables, Some(vec!["MyFlags".to_owned()]));
            assert_eq!(flags, ["Junk"]);
        }
        other => panic!("unexpected test: {other:?}"),
    }

    match first_test(
        "require \"variables\";\nif string :matches \" ${state} \" \"* pending *\" { keep; }",
    ) {
        Test::StringMatch { sources, keys, .. } => {
            assert_eq!(sources, [" ${state} "]);
            assert_eq!(keys, ["* pending *"]);
        }
        other => panic!("unexpected test: {other:?}"),
    }

    match first_test("require \"date\";\nif currentdate :is \"weekday\" \"0\" { keep; }") {
        Test::CurrentDate { part, keys, .. } => {
            assert_eq!(part, DatePart::Weekday);
            assert_eq!(keys, ["0"]);
        }
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test(
        "require [\"date\", \"index\"];\nif date :index 2 :last :originalzone :is \"Date\" \"year\" \"2024\" { keep; }",
    ) {
        Test::Date {
            options,
            zone,
            header,
            part,
            keys,
            ..
        } => {
            assert_eq!(options.index, Some(2));
            assert!(options.last);
            assert_eq!(zone, ZoneSpec::Original);
            assert_eq!(header, "Date");
            assert_eq!(part, DatePart::Year);
            assert_eq!(keys, ["2024"]);
        }
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test(
        "require [\"date\", \"relational\"];\nif currentdate :zone \"+0130\" :value \"ge\" \"date\" \"2024-01-01\" { keep; }",
    ) {
        Test::CurrentDate { options, zone, .. } => {
            assert_eq!(zone, ZoneSpec::Fixed { offset_minutes: 90 });
            assert_eq!(
                options.relation,
                Some(rmail::sieve::Relation {
                    kind: RelationKind::Value,
                    op: RelationOp::Ge,
                })
            );
        }
        other => panic!("unexpected test: {other:?}"),
    }
}

#[test]
fn relational_and_index_options_are_parsed() {
    match first_test("require \"relational\";\nif header :count \"ge\" \"X-Spam\" \"5\" { keep; }")
    {
        Test::Header { options, .. } => {
            assert_eq!(
                options.relation,
                Some(rmail::sieve::Relation {
                    kind: RelationKind::Count,
                    op: RelationOp::Ge,
                })
            );
        }
        other => panic!("unexpected test: {other:?}"),
    }
    match first_test("require \"relational\";\nif size :over 1 { keep; }") {
        Test::Size { .. } => {}
        other => panic!("unexpected test: {other:?}"),
    }
    let error = reject("require \"relational\";\nif header :count \"up\" \"X\" \"1\" { keep; }");
    assert!(matches!(
        error.kind(),
        ErrorKind::InvalidRelation(value) if value == "up"
    ));

    let error = reject("require \"index\";\nif header :index 0 \"X\" \"y\" { keep; }");
    assert!(matches!(error.kind(), ErrorKind::InvalidIndex));

    let error = reject("if header :last \"X\" \"y\" { keep; }");
    assert!(matches!(error.kind(), ErrorKind::LastWithoutIndex));

    let error = reject("require \"index\";\nif header :last \"X\" \"y\" { keep; }");
    assert!(matches!(error.kind(), ErrorKind::LastWithoutIndex));
}

#[test]
fn comparators_and_zones_are_validated() {
    let error = reject("if header :comparator \"i;bogus\" \"X\" \"y\" { keep; }");
    assert!(matches!(
        error.kind(),
        ErrorKind::InvalidComparator(name) if name == "i;bogus"
    ));

    let error =
        reject("require \"date\";\nif currentdate :zone \"0100\" \"year\" \"2024\" { keep; }");
    assert!(matches!(
        error.kind(),
        ErrorKind::InvalidTimeZone(name) if name == "0100"
    ));
    let error =
        reject("require \"date\";\nif date :zone \"+0160\" \"Date\" \"year\" \"2024\" { keep; }");
    assert!(matches!(error.kind(), ErrorKind::InvalidTimeZone(_)));
}

#[test]
fn envelope_parts_and_date_parts_are_validated() {
    let error = reject("require \"envelope\";\nif envelope :is \"cc\" \"a@b\" { keep; }");
    assert!(matches!(
        error.kind(),
        ErrorKind::InvalidEnvelopePart(name) if name == "cc"
    ));

    let error = reject("require \"date\";\nif currentdate \"fortnight\" \"0\" { keep; }");
    assert!(matches!(
        error.kind(),
        ErrorKind::InvalidDatePart(name) if name == "fortnight"
    ));

    let error = reject("require \"date\";\nif date \"Date\" \"fortnight\" \"0\" { keep; }");
    assert!(matches!(
        error.kind(),
        ErrorKind::InvalidDatePart(name) if name == "fortnight"
    ));
}

#[test]
fn non_constant_include_names_are_rejected() {
    let error = reject("require \"include\";\ninclude \"${name}\";");
    assert!(matches!(
        error.kind(),
        ErrorKind::NonConstantString { context } if *context == "include"
    ));
}

#[test]
fn extension_gating_covers_every_optional_construct() {
    let cases: &[(&str, &str)] = &[
        ("fileinto \"INBOX\";", "fileinto"),
        ("require \"fileinto\";\nfileinto :copy \"INBOX\";", "copy"),
        ("reject \"no\";", "reject"),
        ("vacation \"away\";", "vacation"),
        ("set \"name\" \"value\";", "variables"),
        ("addheader \"X-Test\" \"value\";", "editheader"),
        ("deleteheader \"X-Test\";", "editheader"),
        ("include \"other\";", "include"),
        ("return;", "include"),
        ("break;", "foreverypart"),
        ("if envelope :is \"from\" \"a@b\" { keep; }", "envelope"),
        ("if body :text \"x\" { keep; }", "body"),
        ("if hasflag \"x\" { keep; }", "imap4flags"),
        ("if string \"a\" \"b\" { keep; }", "variables"),
        ("if currentdate \"year\" \"2024\" { keep; }", "date"),
        ("if date \"Date\" \"year\" \"2024\" { keep; }", "date"),
        ("if header :index 1 \"X\" \"y\" { keep; }", "index"),
        ("if header :regex \"X\" \"y\" { keep; }", "regex"),
        (
            "if header :count \"ge\" \"X\" \"1\" { keep; }",
            "relational",
        ),
    ];
    for &(script, extension) in cases {
        let error = reject(script);
        assert!(
            matches!(error.kind(), ErrorKind::MissingExtension(name) if *name == extension),
            "script {script:?} yielded {:?}",
            error.kind()
        );
    }
}

#[test]
fn duplicate_and_conflicting_tags_are_rejected() {
    let error = reject("if size :over :under 10 { keep; }");
    assert!(matches!(
        error.kind(),
        ErrorKind::DuplicateTag { command, tag } if *command == "size" && *tag == ":under"
    ));

    let error = reject("if header :is :contains \"X\" \"y\" { keep; }");
    assert!(matches!(
        error.kind(),
        ErrorKind::ConflictingTags { command, .. } if *command == "header"
    ));

    let error = reject("require \"body\";\nif body :raw :text \"x\" { keep; }");
    assert!(matches!(
        error.kind(),
        ErrorKind::ConflictingTags { command, .. } if *command == "body"
    ));

    let error = reject(
        "require \"date\";\nif date :zone \"+0100\" :originalzone \"Date\" \"year\" \"2024\" { keep; }",
    );
    assert!(matches!(
        error.kind(),
        ErrorKind::ConflictingTags { command, .. } if *command == "date"
    ));

    let error = reject("require \"vacation\";\nvacation :days 1 :days 2 \"away\";");
    assert!(matches!(
        error.kind(),
        ErrorKind::DuplicateTag { command, tag } if *command == "vacation" && *tag == ":days"
    ));

    let error = reject("require \"include\";\ninclude :personal :global \"x\";");
    assert!(matches!(
        error.kind(),
        ErrorKind::DuplicateTag { command, .. } if *command == "include"
    ));
}

#[test]
fn malformed_syntax_is_rejected() {
    assert!(matches!(
        reject("keep").kind(),
        ErrorKind::UnexpectedEndOfScript { .. }
    ));
    assert!(matches!(
        reject("if true keep;").kind(),
        ErrorKind::UnexpectedToken { expected } if *expected == "\"{\""
    ));
    assert!(matches!(
        reject("if true { keep;").kind(),
        ErrorKind::UnclosedBlock
    ));
    assert!(matches!(
        reject("}").kind(),
        ErrorKind::UnexpectedClosingBrace
    ));
    assert!(matches!(
        reject("else { keep; }").kind(),
        ErrorKind::ElseWithoutIf
    ));
    assert!(matches!(
        reject("elsif true { keep; }").kind(),
        ErrorKind::ElsifWithoutIf
    ));
    assert!(matches!(
        reject("require [];").kind(),
        ErrorKind::EmptyStringList
    ));
    assert!(matches!(
        reject("if () { keep; }").kind(),
        ErrorKind::EmptyTestList
    ));
    assert!(matches!(
        reject("if anyof () { keep; }").kind(),
        ErrorKind::EmptyTestList
    ));
    assert!(matches!(
        reject("if not (true, false) { keep; }").kind(),
        ErrorKind::UnexpectedToken { .. }
    ));
    assert!(matches!(
        reject("if size :over { keep; }").kind(),
        ErrorKind::UnexpectedToken { expected } if *expected == "a number"
    ));
    assert!(matches!(
        reject("if size 10 { keep; }").kind(),
        ErrorKind::MissingTag { command, .. } if *command == "size"
    ));
    assert!(matches!(
        reject("require \"fileinto\";\nif true { fileinto \"a\" \"b\"; }").kind(),
        ErrorKind::UnexpectedToken { expected } if *expected == "\";\""
    ));
    assert!(matches!(
        reject("require \"fileinto\";\nif true { fileinto; }").kind(),
        ErrorKind::UnexpectedToken { expected } if *expected == "a string"
    ));
    assert!(matches!(
        reject("require [\"fileinto\", \"copy\"];\nfileinto \"a\" :copy;").kind(),
        ErrorKind::TagAfterArgument { command } if *command == "fileinto"
    ));
    assert!(matches!(
        reject("require \"fileinto\" \"copy\";").kind(),
        ErrorKind::UnexpectedToken { expected } if *expected == "\";\""
    ));
    assert!(matches!(
        reject("redirect text:)").kind(),
        ErrorKind::InvalidMultilineStart
    ));
    assert!(matches!(
        reject("redirect \"unterminated").kind(),
        ErrorKind::UnterminatedString
    ));
    assert!(matches!(
        reject("/* unterminated").kind(),
        ErrorKind::UnterminatedComment
    ));
}

#[test]
fn numbers_use_binary_suffixes_and_are_bounded() {
    let Test::Size { limit, .. } = first_test("if size :over 1K { keep; }") else {
        panic!("expected a size test");
    };
    assert_eq!(limit, 1_024);
    let Test::Size { limit, .. } = first_test("if size :over 1M { keep; }") else {
        panic!("expected a size test");
    };
    assert_eq!(limit, 1_048_576);
    let Test::Size { limit, .. } = first_test("if size :over 0 { keep; }") else {
        panic!("expected a size test");
    };
    assert_eq!(limit, 0);

    let error = reject("if size :over 18446744073709551616 { keep; }");
    assert!(matches!(error.kind(), ErrorKind::InvalidNumber));
    let error = reject("if size :over 18446744073709551615K { keep; }");
    assert!(matches!(error.kind(), ErrorKind::InvalidNumber));
    let error = reject("if size :over 10x { keep; }");
    assert!(matches!(error.kind(), ErrorKind::InvalidNumber));
}

#[test]
fn block_nesting_is_bounded() {
    let script = format!("{}keep;{}", "if true { ".repeat(16), " }".repeat(16));
    assert!(validate(script.as_bytes()).is_ok());

    let script = format!("{}keep;{}", "if true { ".repeat(17), " }".repeat(17));
    let error = validate(script.as_bytes()).expect_err("17 levels must be rejected");
    assert!(matches!(
        error.kind(),
        ErrorKind::NestingTooDeep { limit: 16 }
    ));

    let script = format!(
        "if {}true{} {{ keep; }}",
        "allof (".repeat(16),
        ")".repeat(16)
    );
    assert!(validate(script.as_bytes()).is_ok());

    let script = format!(
        "if {}true{} {{ keep; }}",
        "allof (".repeat(17),
        ")".repeat(17)
    );
    let error = validate(script.as_bytes()).expect_err("17 test lists must be rejected");
    assert!(matches!(
        error.kind(),
        ErrorKind::NestingTooDeep { limit: 16 }
    ));

    let script = format!("if {}true {{ keep; }}", "not ".repeat(17));
    let error = validate(script.as_bytes()).expect_err("17 nested not tests must be rejected");
    assert!(matches!(
        error.kind(),
        ErrorKind::NestingTooDeep { limit: 16 }
    ));
}

#[test]
fn default_size_limits_are_enforced() {
    let mut script = String::from("keep;\n");
    script.push_str(&"# padding\n".repeat(7_000));
    let error = validate(script.as_bytes()).expect_err("oversized script must be rejected");
    assert!(matches!(
        error.kind(),
        ErrorKind::ScriptTooLarge { limit: 65_536, .. }
    ));

    // Semicolons are one token and one octet each, so the token bound is
    // reached before the byte bound.
    let error = validate(&b";".repeat(33_000)).expect_err("too many tokens must be rejected");
    assert!(matches!(
        error.kind(),
        ErrorKind::TooManyTokens { limit: 32_768 }
    ));
}

#[test]
fn explicit_limits_are_enforced() {
    let limits = |max: usize| Limits {
        max_script_bytes: max,
        ..Limits::default()
    };
    let validator = Validator::new(limits(16)).expect("valid limits");
    let error = validator
        .validate(b"keep; keep; keep; stop;")
        .expect_err("script exceeds byte limit");
    assert!(matches!(
        error.kind(),
        ErrorKind::ScriptTooLarge { bytes, limit } if *bytes > *limit
    ));

    let validator = Validator::new(Limits {
        max_tokens: 4,
        ..Limits::default()
    })
    .expect("valid limits");
    let error = validator
        .validate(b"keep; keep; stop;")
        .expect_err("script exceeds token limit");
    assert!(matches!(
        error.kind(),
        ErrorKind::TooManyTokens { limit: 4 }
    ));

    let validator = Validator::new(Limits {
        max_string_bytes: 4,
        ..Limits::default()
    })
    .expect("valid limits");
    let error = validator
        .validate(b"redirect \"abcdef\";")
        .expect_err("string exceeds limit");
    assert!(matches!(
        error.kind(),
        ErrorKind::StringTooLong { limit: 4, .. }
    ));

    let validator = Validator::new(Limits {
        max_string_list_items: 2,
        ..Limits::default()
    })
    .expect("valid limits");
    let error = validator
        .validate(b"require [\"fileinto\", \"reject\", \"vacation\"];")
        .expect_err("string list exceeds limit");
    assert!(matches!(
        error.kind(),
        ErrorKind::StringListTooLong { limit: 2, .. }
    ));

    let validator = Validator::new(Limits {
        max_command_arguments: 2,
        ..Limits::default()
    })
    .expect("valid limits");
    let error = validator
        .validate(b"if header :is \"X\" \"y\" { keep; }")
        .expect_err("command exceeds argument limit");
    assert!(matches!(
        error.kind(),
        ErrorKind::TooManyArguments { limit: 2, .. }
    ));

    let validator = Validator::new(Limits {
        max_total_comment_bytes: 8,
        ..Limits::default()
    })
    .expect("valid limits");
    let error = validator
        .validate(b"/* 123456789 */ keep;")
        .expect_err("comment exceeds limit");
    assert!(matches!(
        error.kind(),
        ErrorKind::CommentsTooLarge { limit: 8, .. }
    ));

    let validator = Validator::new(Limits {
        max_nesting: 2,
        ..Limits::default()
    })
    .expect("valid limits");
    let error = validator
        .validate(b"if true { if true { if true { keep; } } }")
        .expect_err("nesting exceeds limit");
    assert!(matches!(
        error.kind(),
        ErrorKind::NestingTooDeep { limit: 2 }
    ));
}

#[test]
fn invalid_limits_are_rejected() {
    let invalid = Limits {
        max_script_bytes: 0,
        ..Limits::default()
    };
    assert_eq!(invalid.validate(), Err(ConfigError::InvalidLimits));
    assert!(matches!(
        Validator::new(invalid),
        Err(ConfigError::InvalidLimits)
    ));
    assert!(matches!(
        ManageSieveValidator::new(invalid),
        Err(ConfigError::InvalidLimits)
    ));

    let invalid = Limits {
        max_nesting: 0,
        ..Limits::default()
    };
    assert_eq!(invalid.validate(), Err(ConfigError::InvalidLimits));

    let invalid = Limits {
        max_total_comment_bytes: 8_388_609,
        ..Limits::default()
    };
    assert_eq!(invalid.validate(), Err(ConfigError::InvalidLimits));
}

#[test]
fn line_and_column_positions_are_accurate() {
    assert_position(
        "require \"fileinto\";\r\nfileinto \"INBOX\";\r\nbogus;\r\n",
        3,
        1,
    );
    assert_position("require \"fileinto\";\nfileinto \"INBOX\";\nbogus;\n", 3, 1);

    assert_position(
        "require \"fileinto\";\nfileinto text:\nx\ny\n.\n;\nbogus;\n",
        7,
        1,
    );
    assert_position("/* a\nb */ bogus;", 2, 6);
    // A multi-byte character counts as one column.
    assert_position("/* \u{e4} */ bogus;", 1, 9);
    assert_position("# comment\nbogus;", 2, 1);
    assert_position("keep", 1, 5);
    assert_position("require \"fileinto\";\nfileinto \"INBOX\" :copy;", 2, 18);
}

#[test]
fn nul_and_non_utf8_octets_are_rejected() {
    let error = validate(b"keep;\0").expect_err("NUL must be rejected");
    assert!(matches!(error.kind(), ErrorKind::NulByte));
    assert_eq!((error.line(), error.column()), (1, 6));

    let error = validate(b"keep;\xff").expect_err("invalid UTF-8 must be rejected");
    assert!(matches!(error.kind(), ErrorKind::InvalidUtf8));
    assert_eq!((error.line(), error.column()), (1, 6));
}

#[test]
fn manage_sieve_adapter_reports_position() {
    let adapter = ManageSieveValidator::default();
    assert!(adapter.validate(b"keep;").is_ok());
    assert!(adapter.check(b"keep;").is_ok());

    let error = adapter
        .validate(b"bogus;")
        .expect_err("invalid script must be reported");
    assert!(error.contains("line 1, column 1"), "message was {error:?}");
    assert!(error.contains("unknown command"), "message was {error:?}");

    let configured = ManageSieveValidator::new(Limits {
        max_script_bytes: 8,
        ..Limits::default()
    })
    .expect("valid limits");
    assert_eq!(configured.limits().max_script_bytes, 8);
    assert!(configured.validate(b"keep; keep;").is_err());
}

#[test]
fn comments_do_not_nest() {
    let script = parse("/* outer /* inner */ keep;");
    assert!(matches!(&script.commands()[0], Command::Keep { .. }));

    // The trailing `*/` is a syntax error, proving the comment ended early.
    let error = reject("/* outer /* inner */ */ keep;");
    assert!(matches!(error.kind(), ErrorKind::UnexpectedCharacter('*')));
}

#[test]
fn tags_must_precede_positional_arguments() {
    let error = reject("require \"fileinto\";\nfileinto \"INBOX\" :copy;");
    assert!(matches!(
        error.kind(),
        ErrorKind::TagAfterArgument { command } if *command == "fileinto"
    ));
    assert_eq!((error.line(), error.column()), (2, 18));
}
