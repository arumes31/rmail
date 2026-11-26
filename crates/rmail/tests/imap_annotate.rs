//! ANNOTATE-EXPERIMENT-1 (RFC 5257) over the in-memory backend: SELECT
//! (ANNOTATE) and the ANNOTATIONS code, STORE/FETCH ANNOTATION with private
//! and shared values, limits, SEARCH and SORT ANNOTATION (also updating),
//! COPY/MOVE, APPEND with annotations and NOTIFY AnnotationChange syntax.
//! The PostgreSQL store is covered by `imap_annotate_pg.rs`.

use rmail::imap::{ImapLimits, ImapSession, InMemoryAuthenticator, InMemoryMailbox};

type Session = ImapSession<InMemoryMailbox, InMemoryAuthenticator>;

const DATE: &str = "07-Feb-2024 12:00:00 +0000";

fn message(subject: &str) -> Vec<u8> {
    format!("Subject: {subject}\r\n\r\nbody\r\n").into_bytes()
}

fn session() -> Session {
    let mut mailbox = InMemoryMailbox::new();
    assert!(mailbox.add_mailbox("INBOX"));
    assert!(mailbox.add_mailbox("Archive"));
    for subject in ["one", "two", "three"] {
        mailbox.add_message("INBOX", &[], DATE, message(subject));
    }
    let mut authenticator = InMemoryAuthenticator::new();
    assert!(authenticator.add_user("ann", b"secret".to_vec()));
    let mut session = ImapSession::new(mailbox, authenticator, ImapLimits::default()).unwrap();
    assert!(reply(&mut session, "a0 LOGIN ann secret\r\n").contains("a0 OK"));
    session
}

fn reply(session: &mut Session, input: &str) -> String {
    session
        .receive(input.as_bytes())
        .into_iter()
        .map(|unit| String::from_utf8_lossy(&unit).into_owned())
        .collect()
}

#[test]
fn select_reports_the_annotation_level() {
    let mut s = session();
    let caps = reply(&mut s, "c1 CAPABILITY\r\n");
    assert!(caps.contains(" ANNOTATE-EXPERIMENT-1"), "{caps}");
    let select = reply(&mut s, "s1 SELECT INBOX (ANNOTATE)\r\n");
    assert!(select.contains("* OK [ANNOTATIONS 65536]"), "{select}");
    let examine = reply(&mut s, "s2 EXAMINE INBOX\r\n");
    assert!(
        examine.contains("* OK [ANNOTATIONS READ-ONLY]"),
        "{examine}"
    );
    let store = reply(
        &mut s,
        "a1 STORE 1 ANNOTATION (/comment (value.priv \"x\"))\r\n",
    );
    assert!(store.contains("a1 NO [READ-ONLY]"), "{store}");
    assert!(reply(&mut s, "s3 SELECT INBOX (FOO)\r\n").contains("s3 BAD"));
}

#[test]
fn store_and_fetch_private_and_shared_values() {
    let mut s = session();
    reply(&mut s, "s1 SELECT INBOX\r\n");
    // STORE is implicitly silent.
    let stored = reply(
        &mut s,
        "a1 STORE 1 ANNOTATION (/comment (value.priv \"My comment\"))\r\n",
    );
    assert!(
        stored.contains("a1 OK") && !stored.contains("FETCH"),
        "{stored}"
    );
    let fetched = reply(&mut s, "a2 FETCH 1 (ANNOTATION (/comment value))\r\n");
    assert!(
        fetched.contains(
            "* 1 FETCH (ANNOTATION (/comment (value.priv \"My comment\" value.shared NIL)))\r\n"
        ),
        "{fetched}"
    );
    let sizes = reply(
        &mut s,
        "a3 UID FETCH 1 (ANNOTATION (/comment (value.shared size.priv size.shared)))\r\n",
    );
    assert!(
        sizes.contains(
            "ANNOTATION (/comment (value.shared NIL size.priv \"10\" size.shared \"0\"))"
        ),
        "{sizes}"
    );
    // A shared value with a line break goes out as a literal.
    let stored = reply(
        &mut s,
        "a4 STORE 1:2 ANNOTATION (/altsubject (value.shared {5+}\r\nHi\r\nX))\r\n",
    );
    assert!(stored.contains("a4 OK"), "{stored}");
    let wild = reply(&mut s, "a5 FETCH 2 (ANNOTATION (/* value.shared))\r\n");
    assert!(
        wild.contains("* 2 FETCH (ANNOTATION (/altsubject (value.shared {5}\r\nHi\r\nX)))\r\n"),
        "{wild}"
    );
    // `%` stays on one level; listed entries are the ones with values.
    let level = reply(&mut s, "a6 FETCH 1 (ANNOTATION (/% value))\r\n");
    assert!(
        level.contains("/altsubject (value.priv NIL value.shared {5}")
            && level.contains("/comment (value.priv \"My comment\" value.shared NIL)"),
        "{level}"
    );
    // Entry names are case-sensitive.
    let other = reply(&mut s, "a7 FETCH 1 (ANNOTATION (/Comment value.priv))\r\n");
    assert!(
        other.contains("ANNOTATION (/Comment (value.priv NIL))"),
        "{other}"
    );
    // NIL removes (a quoted "NIL" would be stored).
    reply(
        &mut s,
        "a8 STORE 1 ANNOTATION (/comment (value.priv NIL))\r\n",
    );
    let gone = reply(&mut s, "a9 FETCH 1 (ANNOTATION (/comment value.priv))\r\n");
    assert!(gone.contains("(/comment (value.priv NIL))"), "{gone}");
    // `$` (SEARCHRES) names the targets too.
    reply(&mut s, "r1 SEARCH RETURN (SAVE) 3\r\n");
    reply(
        &mut s,
        "r2 UID STORE $ ANNOTATION (/comment (value.shared \"saved\"))\r\n",
    );
    let saved = reply(
        &mut s,
        "r3 FETCH 3 (ANNOTATION (/comment value.shared))\r\n",
    );
    assert!(saved.contains("\"saved\""), "{saved}");

    for bad in [
        "b1 STORE 1 ANNOTATION (/comment (value \"x\"))",
        "b2 STORE 1 ANNOTATION (/comment (size.priv \"1\"))",
        "b3 STORE 1 ANNOTATION (/flags/seen (value.priv \"x\"))",
        "b4 STORE 1 ANNOTATION (comment (value.priv \"x\"))",
        "b5 FETCH 1 (ANNOTATION (/comment flavor))",
        "b6 STORE 1 (UNCHANGEDSINCE 5) ANNOTATION (/comment (value.priv \"x\"))",
        // Names go out as atoms: no parentheses or braces.
        "b7 STORE 1 ANNOTATION (\"/a)b\" (value.shared \"x\"))",
        "b8 FETCH 1 (ANNOTATION (\"/{1}\" value))",
    ] {
        let tag = &bad[..2];
        let answer = reply(&mut s, &format!("{bad}\r\n"));
        assert!(answer.contains(&format!("{tag} BAD")), "{bad}: {answer}");
    }
}

#[test]
fn values_and_annotations_per_message_are_bounded() {
    let mut s = session();
    reply(&mut s, "s1 SELECT INBOX\r\n");
    let big = "x".repeat(65_537);
    let answer = reply(
        &mut s,
        &format!("a1 STORE 1 ANNOTATION (/comment (value.shared {{65537+}}\r\n{big}))\r\n"),
    );
    assert!(answer.contains("a1 NO [ANNOTATE TOOBIG]"), "{answer}");
    let mut full = String::from("a2 STORE 3 ANNOTATION (");
    for index in 0..32 {
        full.push_str(&format!("/e{index} (value.priv \"p\" value.shared \"s\") "));
    }
    full.push_str(")\r\n");
    assert!(reply(&mut s, &full).contains("a2 OK"));
    let more = reply(
        &mut s,
        "a3 STORE 3 ANNOTATION (/one (value.shared \"z\"))\r\n",
    );
    assert!(more.contains("a3 NO [ANNOTATE TOOMANY]"), "{more}");
    // Replacing a value is no new annotation.
    let replaced = reply(
        &mut s,
        "a4 STORE 3 ANNOTATION (/e0 (value.shared \"t\"))\r\n",
    );
    assert!(replaced.contains("a4 OK"), "{replaced}");
}

#[test]
fn search_and_sort_by_annotation_also_updating() {
    let mut s = session();
    reply(&mut s, "s1 SELECT INBOX\r\n");
    reply(
        &mut s,
        "a1 STORE 1 ANNOTATION (/comment (value.priv \"Hello IMAP4 world\"))\r\n",
    );
    reply(
        &mut s,
        "a2 STORE 2 ANNOTATION (/comment (value.shared \"nothing\"))\r\n",
    );
    let found = reply(&mut s, "f1 SEARCH ANNOTATION /comment value \"imap4\"\r\n");
    assert!(found.contains("* SEARCH 1\r\n"), "{found}");
    let shared = reply(&mut s, "f2 SEARCH ANNOTATION * value.shared nothing\r\n");
    assert!(shared.contains("* SEARCH 2\r\n"), "{shared}");
    let not = reply(
        &mut s,
        "f3 SEARCH NOT ANNOTATION /comment value.priv imap4\r\n",
    );
    assert!(not.contains("* SEARCH 2 3\r\n"), "{not}");
    assert!(reply(&mut s, "f4 SEARCH ANNOTATION /comment size x\r\n").contains("f4 BAD"));

    reply(
        &mut s,
        "a3 STORE 1 ANNOTATION (/altsubject (value.shared \"b\"))\r\n",
    );
    reply(
        &mut s,
        "a4 STORE 3 ANNOTATION (/altsubject (value.shared \"A\"))\r\n",
    );
    // No value sorts first; values compare case-insensitively.
    let sorted = reply(
        &mut s,
        "o1 SORT (ANNOTATION /altsubject value.shared) UTF-8 ALL\r\n",
    );
    assert!(sorted.contains("* SORT 2 3 1\r\n"), "{sorted}");
    let reverse = reply(
        &mut s,
        "o2 SORT (REVERSE ANNOTATION /altsubject value.shared) UTF-8 ALL\r\n",
    );
    assert!(reverse.contains("* SORT 1 3 2\r\n"), "{reverse}");
    assert!(
        reply(
            &mut s,
            "o3 SORT (ANNOTATION /altsubject value) UTF-8 ALL\r\n"
        )
        .contains("o3 BAD")
    );
    assert!(reply(&mut s, "o4 SORT (ANNOTATION /* value.shared) UTF-8 ALL\r\n").contains("o4 BAD"));

    // Updating contexts follow the client's own annotation changes.
    reply(
        &mut s,
        "u1 UID SORT RETURN (UPDATE) (ANNOTATION /altsubject value.shared) UTF-8 ALL\r\n",
    );
    reply(
        &mut s,
        "u2 SEARCH RETURN (UPDATE) ANNOTATION /comment value todo\r\n",
    );
    let moved = reply(
        &mut s,
        "a5 STORE 2 ANNOTATION (/altsubject (value.shared \"c\"))\r\n",
    );
    assert!(
        moved.contains("* ESEARCH (TAG \"u1\") UID REMOVEFROM (1 2)\r\n")
            && moved.contains("* ESEARCH (TAG \"u1\") UID ADDTO (3 2)\r\n"),
        "{moved}"
    );
    assert!(!moved.contains("\"u2\""), "{moved}");
    let added = reply(
        &mut s,
        "a6 STORE 3 ANNOTATION (/comment (value.priv \"todo later\"))\r\n",
    );
    assert!(
        added.contains("* ESEARCH (TAG \"u2\") ADDTO (0 3)\r\n"),
        "{added}"
    );
}

#[test]
fn copy_move_and_append_carry_annotations() {
    let mut s = session();
    reply(&mut s, "s1 SELECT INBOX\r\n");
    reply(
        &mut s,
        "a1 STORE 1:2 ANNOTATION (/comment (value.priv \"keep\"))\r\n",
    );
    assert!(reply(&mut s, "c1 COPY 1 Archive\r\n").contains("c1 OK"));
    assert!(reply(&mut s, "c2 MOVE 2 Archive\r\n").contains("c2 OK"));
    reply(&mut s, "s2 SELECT Archive\r\n");
    let copied = reply(
        &mut s,
        "f1 FETCH 1:2 (ANNOTATION (/comment value.priv))\r\n",
    );
    assert!(
        copied.contains("* 1 FETCH (ANNOTATION (/comment (value.priv \"keep\")))")
            && copied.contains("* 2 FETCH (ANNOTATION (/comment (value.priv \"keep\")))"),
        "{copied}"
    );

    // APPEND over the limit is refused before anything is stored (the
    // in-memory backend has no APPEND; the stored case is in the PG test).
    let raw = message("draft");
    let big = "x".repeat(65_537);
    let refused = reply(
        &mut s,
        &format!(
            "p2 APPEND Archive ANNOTATION (/comment (value.priv {{65537+}}\r\n{big})) {{{}+}}\r\n{}\r\n",
            raw.len(),
            String::from_utf8_lossy(&raw)
        ),
    );
    assert!(refused.contains("p2 NO [ANNOTATE TOOBIG]"), "{refused}");
    let status = reply(&mut s, "t1 STATUS Archive (MESSAGES)\r\n");
    assert!(status.contains("(MESSAGES 2)"), "{status}");
}

#[test]
fn notify_accepts_annotation_change_with_message_events() {
    let mut s = session();
    reply(&mut s, "s1 SELECT INBOX\r\n");
    assert!(reply(&mut s, "n1 NOTIFY SET (selected (AnnotationChange))\r\n").contains("n1 BAD"));
    let set = reply(
        &mut s,
        "n2 NOTIFY SET (selected (MessageNew MessageExpunge AnnotationChange)) (personal (MessageNew MessageExpunge FlagChange AnnotationChange))\r\n",
    );
    assert!(set.contains("n2 OK"), "{set}");
    // The client's own change is not reported back to it.
    reply(
        &mut s,
        "a1 STORE 1 ANNOTATION (/comment (value.priv \"x\"))\r\n",
    );
    let noop = reply(&mut s, "n3 NOOP\r\n");
    assert!(!noop.contains("ANNOTATION"), "{noop}");
}

#[test]
fn an_annotation_write_raises_the_message_modseq() {
    let mut s = session();
    let select = reply(&mut s, "s1 SELECT INBOX (CONDSTORE)\r\n");
    let highest = |text: &str| -> u64 {
        let start = text.find("HIGHESTMODSEQ ").expect("HIGHESTMODSEQ") + 14;
        text[start..]
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    let before = highest(&select);
    // Under CONDSTORE the STORE reports the new mod-sequence (RFC 5257 4.5).
    let stored = reply(
        &mut s,
        "a1 STORE 2 ANNOTATION (/comment (value.shared \"x\"))\r\n",
    );
    let line = format!("* 2 FETCH (UID 2 FLAGS () MODSEQ ({}))", before + 1);
    assert!(
        stored.contains(&line) && stored.contains("a1 OK"),
        "{stored}"
    );
    let status = reply(&mut s, "t1 STATUS INBOX (HIGHESTMODSEQ)\r\n");
    assert!(
        status.contains(&format!("HIGHESTMODSEQ {}", before + 1)),
        "{status}"
    );
    let changed = reply(
        &mut s,
        &format!("f1 FETCH 1:* (FLAGS) (CHANGEDSINCE {before})\r\n"),
    );
    assert!(
        changed.contains("* 2 FETCH") && !changed.contains("* 1 FETCH"),
        "{changed}"
    );
    let found = reply(&mut s, &format!("f2 SEARCH MODSEQ {}\r\n", before + 1));
    assert!(found.contains("* SEARCH 2 (MODSEQ"), "{found}");
}
