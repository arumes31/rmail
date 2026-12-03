//! IMAP extensions over a real Maildir: APPEND/UIDPLUS, ENVELOPE,
//! BODYSTRUCTURE, numbered body parts, RFC822 items, IDLE with updates,
//! NAMESPACE/ID and SPECIAL-USE folder attributes.

use rmail::imap::{
    AuthenticatedUser, DeferredLoginResult, FlagUpdate, ImapLimits, ImapSession,
    InMemoryAuthenticator, Mailbox, StoreMode,
};
use rmail::maildir::{Maildir, MaildirLimits};
use rmail::maildir_mailbox::{MaildirMailbox, MaildirMailboxLimits};
use rmail::user_mailbox::UserMailbox;

const MIXED: &str = "From: \"Ann B\" <ann@example.test>\r\nTo: bob@example.org\r\nSubject: Report\r\nMessage-ID: <r1@example.test>\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSee attached.\r\n--b1\r\nContent-Type: application/pdf; name=r.pdf\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nUERG\r\n--b1--\r\n";

fn reply(session: &mut ImapSession<UserMailbox, InMemoryAuthenticator>, input: &str) -> String {
    session
        .receive(input.as_bytes())
        .into_iter()
        .map(|unit| String::from_utf8_lossy(&unit).into_owned())
        .collect()
}

#[test]
fn append_fetch_structure_idle_and_folder_roles() {
    let root = tempfile::tempdir().unwrap();
    let inbox = Maildir::create(root.path().join("example.test/ann/Maildir")).unwrap();
    Maildir::create(root.path().join("example.test/ann/Maildir/.Sent")).unwrap();
    inbox
        .deliver(MIXED.as_bytes(), MaildirLimits::default())
        .unwrap();

    let mailbox = UserMailbox::new(root.path(), MaildirMailboxLimits::default()).unwrap();
    let mut session =
        ImapSession::new(mailbox, InMemoryAuthenticator::new(), ImapLimits::default())
            .unwrap()
            .with_tls_policy(true, true)
            .with_deferred_auth(true);
    reply(&mut session, "a1 LOGIN ann secret\r\n");
    let login = session.take_deferred_login().expect("deferred login");
    let done: String = session
        .complete_deferred_login(
            login,
            DeferredLoginResult::Approved(AuthenticatedUser {
                username: "ann".into(),
                domain: Some("example.test".into()),
            }),
        )
        .into_iter()
        .map(|unit| String::from_utf8_lossy(&unit).into_owned())
        .collect();
    assert!(done.contains("a1 OK"), "{done}");

    let caps = reply(&mut session, "c1 CAPABILITY\r\n");
    assert!(
        caps.contains("IDLE") && caps.contains("UIDPLUS") && caps.contains("SPECIAL-USE"),
        "{caps}"
    );
    let list = reply(&mut session, "l1 LIST \"\" \"*\"\r\n");
    assert!(
        list.contains("* LIST (\\Sent \\HasNoChildren) \".\" \"Sent\""),
        "{list}"
    );
    let ns = reply(&mut session, "n1 NAMESPACE\r\n");
    assert!(ns.contains("* NAMESPACE ((\"\" \".\")) NIL NIL"), "{ns}");
    // Subfolders use the Maildir++ separator, as Dovecot does.
    assert!(reply(&mut session, "h1 CREATE Work.2026\r\n").contains("h1 OK"));
    let nested = reply(&mut session, "h2 LIST \"\" \"Work.%\"\r\n");
    assert!(
        nested.contains("\".\" \"Work.2026\"") || nested.contains("\".\" Work.2026"),
        "{nested}"
    );
    // `/` is a plain character with the `.` delimiter (Outlook "Krank/Corona").
    assert!(reply(&mut session, "h3 CREATE A/B\r\n").contains("h3 OK"));
    assert!(reply(&mut session, "h4 CREATE A..B\r\n").contains("h4 NO [CANNOT]"));
    assert!(reply(&mut session, "i1 ID (\"name\" \"test\")\r\n").contains("i1 OK"));

    assert!(reply(&mut session, "s1 SELECT INBOX\r\n").contains("* 1 EXISTS"));
    let fetched = reply(
        &mut session,
        "f1 FETCH 1 (ENVELOPE BODYSTRUCTURE BODY.PEEK[1] BODY.PEEK[2.MIME] RFC822.HEADER)\r\n",
    );
    assert!(
        fetched.contains("ENVELOPE (NIL \"Report\" ((\"Ann B\" NIL \"ann\" \"example.test\"))"),
        "{fetched}"
    );
    assert!(
        fetched.contains("BODYSTRUCTURE ((\"TEXT\" \"PLAIN\""),
        "{fetched}"
    );
    assert!(fetched.contains("\"APPLICATION\" \"PDF\""), "{fetched}");
    assert!(
        fetched.contains("BODY[1] {13}\r\nSee attached."),
        "{fetched}"
    );
    assert!(fetched.contains("BODY[2.MIME] {"), "{fetched}");
    assert!(
        fetched.contains("Content-Disposition: attachment"),
        "{fetched}"
    );
    assert!(fetched.contains("RFC822.HEADER {"), "{fetched}");
    assert!(fetched.contains("f1 OK"), "{fetched}");
    // Peeking does not mark the message read.
    assert!(!reply(&mut session, "f2 FETCH 1 (FLAGS)\r\n").contains("\\Seen"));

    // APPEND with a synchronizing literal; UIDPLUS answers with the UID.
    let message = "Subject: Sent copy\r\n\r\nhello\r\n";
    let started = reply(
        &mut session,
        &format!("p1 APPEND Sent (\\Seen) {{{}}}\r\n", message.len()),
    );
    assert!(started.starts_with("+ "), "{started}");
    let appended = reply(&mut session, &format!("{message}\r\n"));
    assert!(appended.contains("p1 OK [APPENDUID "), "{appended}");
    assert!(reply(&mut session, "t1 STATUS Sent (MESSAGES)\r\n").contains("MESSAGES 1"));
    let missing = reply(&mut session, "p2 APPEND Nowhere {5}\r\n");
    let missing = missing + &reply(&mut session, "hello\r\n");
    assert!(missing.contains("p2 NO [TRYCREATE]"), "{missing}");
    // An APPEND date-time becomes the message's INTERNALDATE.
    let started = reply(
        &mut session,
        &format!(
            "p3 APPEND Sent \" 7-Feb-2024 13:00:00 +0100\" {{{}}}\r\n",
            message.len()
        ),
    );
    assert!(started.starts_with("+ "), "{started}");
    assert!(reply(&mut session, &format!("{message}\r\n")).contains("p3 OK"));
    let dated = reply(&mut session, "p4 EXAMINE Sent\r\n");
    assert!(dated.contains("* 2 EXISTS"), "{dated}");
    let dated = reply(&mut session, "p5 FETCH 2 (INTERNALDATE)\r\n");
    assert!(
        dated.contains("INTERNALDATE \"07-Feb-2024 12:00:00 +0000\""),
        "{dated}"
    );
    let bad = reply(
        &mut session,
        "p6 APPEND Sent \"31-Foo-2024 00:00:00 +0000\" {5}\r\n",
    );
    let bad = bad + &reply(&mut session, "hello\r\n");
    assert!(bad.contains("p6 BAD"), "{bad}");
    assert!(reply(&mut session, "p7 SELECT INBOX\r\n").contains("p7 OK"));

    // IDLE reports new mail; DONE ends it.
    let idle = reply(&mut session, "d1 IDLE\r\n");
    assert!(idle.contains("+ idling"), "{idle}");
    assert!(session.is_idling());
    inbox
        .deliver(
            b"Subject: new\r\n\r\nnew mail\r\n",
            MaildirLimits::default(),
        )
        .unwrap();
    let update: String = session
        .idle_poll()
        .into_iter()
        .map(|unit| String::from_utf8_lossy(&unit).into_owned())
        .collect();
    assert!(update.contains("* 2 EXISTS"), "{update}");
    let ended = reply(&mut session, "DONE\r\n");
    assert!(ended.contains("d1 OK IDLE terminated"), "{ended}");
    assert!(!session.is_idling());
    // Flag changes elsewhere show up on NOOP.
    reply(&mut session, "st1 STORE 1 +FLAGS (\\Flagged)\r\n");
    let noop = reply(&mut session, "o1 NOOP\r\n");
    assert!(noop.contains("o1 OK"), "{noop}");
    let whole = reply(&mut session, "f3 FETCH 2 (RFC822)\r\n");
    assert!(
        whole.contains("RFC822 {") && whole.contains("new mail"),
        "{whole}"
    );
}

type MaildirSession = ImapSession<MaildirMailbox, InMemoryAuthenticator>;

fn maildir_session(root: &std::path::Path) -> MaildirSession {
    let mailbox = MaildirMailbox::open(root, MaildirMailboxLimits::default()).unwrap();
    let mut authenticator = InMemoryAuthenticator::new();
    assert!(authenticator.add_user("ann", b"secret".to_vec()));
    let mut session = ImapSession::new(mailbox, authenticator, ImapLimits::default()).unwrap();
    assert!(reply_to(&mut session, "a1 LOGIN ann secret\r\n").contains("a1 OK"));
    session
}

fn reply_to(session: &mut MaildirSession, input: &str) -> String {
    session
        .receive(input.as_bytes())
        .into_iter()
        .map(|unit| String::from_utf8_lossy(&unit).into_owned())
        .collect()
}

#[test]
fn concurrent_expunge_is_reported_once_and_sequence_numbers_stay_stable() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("Maildir");
    let maildir = Maildir::create(&path).unwrap();
    for subject in ["one", "two", "three"] {
        maildir
            .deliver(
                format!("Subject: {subject}\r\n\r\n{subject}\r\n").as_bytes(),
                MaildirLimits::default(),
            )
            .unwrap();
    }
    let mut a = maildir_session(&path);
    let mut b = maildir_session(&path);
    assert!(reply_to(&mut a, "s1 SELECT INBOX\r\n").contains("* 3 EXISTS"));
    assert!(reply_to(&mut b, "s1 SELECT INBOX\r\n").contains("* 3 EXISTS"));

    // Session B removes message 2.
    reply_to(&mut b, "b1 STORE 2 +FLAGS.SILENT (\\Deleted)\r\n");
    let expunged = reply_to(&mut b, "b2 EXPUNGE\r\n");
    assert!(expunged.contains("* 2 EXPUNGE\r\n"), "{expunged}");
    // B already reported it: its NOOP must not repeat the EXPUNGE.
    let noop = reply_to(&mut b, "b3 NOOP\r\n");
    assert!(!noop.contains("EXPUNGE"), "{noop}");

    // A was not told yet: its sequence 3 is still message "three".
    let stored = reply_to(&mut a, "a2 STORE 3 +FLAGS (\\Flagged)\r\n");
    assert!(
        stored.contains("* 3 FETCH (FLAGS (\\Flagged))\r\n"),
        "{stored}"
    );
    assert!(!stored.contains("EXPUNGE"), "{stored}");
    let fetched = reply_to(
        &mut b,
        "b4 FETCH 2 (FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)])\r\n",
    );
    assert!(
        fetched.contains("\\Flagged") && fetched.contains("Subject: three"),
        "{fetched}"
    );

    // Exactly one EXPUNGE per removed message, then nothing more.
    let noop = reply_to(&mut a, "a3 NOOP\r\n");
    assert_eq!(noop.matches("EXPUNGE").count(), 1, "{noop}");
    assert!(noop.contains("* 2 EXPUNGE\r\n"), "{noop}");
    // The flag change A made itself is not echoed again.
    assert!(!noop.contains("FETCH"), "{noop}");
    let noop = reply_to(&mut a, "a4 NOOP\r\n");
    assert!(!noop.contains("EXPUNGE"), "{noop}");
    let fetched = reply_to(
        &mut a,
        "a5 FETCH 2 (BODY.PEEK[HEADER.FIELDS (SUBJECT)])\r\n",
    );
    assert!(fetched.contains("Subject: three"), "{fetched}");
}

#[test]
fn search_subject_matches_encoded_words_case_insensitively() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("Maildir");
    let maildir = Maildir::create(&path).unwrap();
    for raw in [
        "Subject: =?UTF-8?Q?Gr=C3=BC=C3=9Fe?= aus Wien\r\n\r\nx\r\n",
        "Subject: Hello\r\n\r\ny\r\n",
    ] {
        maildir
            .deliver(raw.as_bytes(), MaildirLimits::default())
            .unwrap();
    }
    let mut session = maildir_session(&path);
    assert!(reply_to(&mut session, "s1 SELECT INBOX\r\n").contains("* 2 EXISTS"));
    // "grÜße" as a UTF-8 literal: 7 bytes.
    let started = reply_to(&mut session, "q1 SEARCH CHARSET UTF-8 SUBJECT {7}\r\n");
    assert!(started.starts_with("+ "), "{started}");
    let found = reply_to(&mut session, "grÜße\r\n");
    assert!(found.contains("* SEARCH 1\r\n"), "{found}");
    let found = reply_to(&mut session, "q2 SEARCH SUBJECT WIEN\r\n");
    assert!(found.contains("* SEARCH 1\r\n"), "{found}");
    let found = reply_to(&mut session, "q3 SEARCH SUBJECT hello\r\n");
    assert!(found.contains("* SEARCH 2\r\n"), "{found}");
}

#[test]
fn a_cached_listing_still_reports_new_mail_and_flag_changes() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("Maildir");
    let maildir = Maildir::create(&path).unwrap();
    for subject in ["one", "two"] {
        maildir
            .deliver(
                format!("Subject: {subject}\r\n\r\n{subject}\r\n").as_bytes(),
                MaildirLimits::default(),
            )
            .unwrap();
    }
    let mut session = maildir_session(&path);
    assert!(reply_to(&mut session, "s1 SELECT INBOX\r\n").contains("* 2 EXISTS"));
    // Age the folder so its change token is trusted and the listing cached.
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    for entry in ["new", "cur", "dovecot-uidlist", "rmail-modseq"] {
        std::fs::File::open(path.join(entry))
            .unwrap()
            .set_modified(old)
            .unwrap();
    }
    let quiet = reply_to(&mut session, "n1 NOOP\r\n");
    assert!(!quiet.contains("EXISTS"), "{quiet}");
    assert!(reply_to(&mut session, "f1 FETCH 1:* (FLAGS)\r\n").contains("f1 OK"));
    // Another client delivers: the cached listing must not hide it.
    maildir
        .deliver(b"Subject: three\r\n\r\nthree\r\n", MaildirLimits::default())
        .unwrap();
    let noop = reply_to(&mut session, "n2 NOOP\r\n");
    assert!(noop.contains("* 3 EXISTS"), "{noop}");
}

#[test]
fn store_keeps_unnamed_dovecot_keyword_letters_and_permanentflags_allows_keywords() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("Maildir");
    Maildir::create(&path).unwrap();
    // Migrated from Dovecot: keyword letters a, b beside system flags, but
    // no `dovecot-keywords` naming them, so they stay hidden and are kept.
    let unique = "1700000000.M1P1.old";
    std::fs::write(
        path.join("cur").join(format!("{unique}:2,FRSab")),
        b"Subject: kw\r\n\r\nbody\r\n",
    )
    .unwrap();
    let mut session = maildir_session(&path);
    let selected = reply_to(&mut session, "s1 SELECT INBOX\r\n");
    assert!(
        selected.contains(
            "* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] Permanent flags"
        ),
        "{selected}"
    );
    let stored = reply_to(&mut session, "d1 STORE 1 +FLAGS (\\Deleted)\r\n");
    assert!(stored.contains("d1 OK"), "{stored}");
    assert!(
        path.join("cur")
            .join(format!("{unique}:2,FRSTab"))
            .is_file(),
        "keywords lost: {stored}"
    );
    let replaced = reply_to(&mut session, "d2 STORE 1 FLAGS (\\Seen)\r\n");
    assert!(replaced.contains("d2 OK"), "{replaced}");
    assert!(
        path.join("cur").join(format!("{unique}:2,Sab")).is_file(),
        "keywords lost on replace: {replaced}"
    );
}

#[test]
fn keywords_are_stored_in_dovecot_format_and_listed_on_select() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("Maildir");
    Maildir::create(&path).unwrap();
    // Dovecot named letter a; c stays unnamed (hidden, but kept).
    std::fs::write(path.join("dovecot-keywords"), "0 $Forwarded\n").unwrap();
    let unique = "1700000000.M1P1.kw";
    std::fs::write(
        path.join("cur").join(format!("{unique}:2,Sac")),
        b"Subject: kw\r\n\r\nbody\r\n",
    )
    .unwrap();
    let mut session = maildir_session(&path);
    let selected = reply_to(&mut session, "s1 SELECT INBOX\r\n");
    assert!(
        selected.contains("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft $Forwarded)"),
        "{selected}"
    );
    let stored = reply_to(&mut session, "k1 STORE 1 +FLAGS (Work)\r\n");
    assert!(
        stored.contains("* 1 FETCH (FLAGS ($Forwarded Work \\Seen))"),
        "{stored}"
    );
    assert_eq!(
        std::fs::read_to_string(path.join("dovecot-keywords")).unwrap(),
        "0 $Forwarded\n1 Work\n"
    );
    assert!(path.join("cur").join(format!("{unique}:2,Sabc")).is_file());
    let removed = reply_to(&mut session, "k2 STORE 1 -FLAGS (work $forwarded)\r\n");
    assert!(removed.contains("* 1 FETCH (FLAGS (\\Seen))"), "{removed}");
    assert!(path.join("cur").join(format!("{unique}:2,Sc")).is_file());
}

#[test]
fn list_reports_children_and_rename_moves_subfolders() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("Maildir");
    Maildir::create(&path).unwrap();
    let mut session = maildir_session(&path);
    assert!(reply_to(&mut session, "c1 CREATE Work\r\n").contains("c1 OK"));
    assert!(reply_to(&mut session, "c2 CREATE Work.2025\r\n").contains("c2 OK"));
    let list = reply_to(&mut session, "l1 LIST \"\" \"*\"\r\n");
    assert!(
        list.contains("(\\HasChildren) \".\" \"Work\"\r\n"),
        "{list}"
    );
    assert!(
        list.contains("(\\HasNoChildren) \".\" \"Work.2025\"\r\n"),
        "{list}"
    );

    assert!(reply_to(&mut session, "r1 RENAME Work Archive\r\n").contains("r1 OK"));
    assert!(path.join(".Archive.2025").is_dir());
    assert!(!path.join(".Work.2025").exists());
    let list = reply_to(&mut session, "l2 LIST \"\" \"*\"\r\n");
    assert!(
        list.contains("(\\Archive \\HasChildren) \".\" \"Archive\"\r\n"),
        "{list}"
    );
    assert!(list.contains("Archive.2025"), "{list}");
    assert!(!list.contains("Work"), "{list}");
    let lsub = reply_to(&mut session, "l3 LSUB \"\" \"*\"\r\n");
    assert!(
        lsub.contains("Archive.2025") && !lsub.contains("Work"),
        "{lsub}"
    );

    // A child whose new name already exists refuses the whole rename.
    assert!(reply_to(&mut session, "c3 CREATE Old\r\n").contains("c3 OK"));
    assert!(reply_to(&mut session, "c4 CREATE Old.2025\r\n").contains("c4 OK"));
    assert!(reply_to(&mut session, "c5 CREATE New.2025\r\n").contains("c5 OK"));
    assert!(reply_to(&mut session, "r2 RENAME Old New\r\n").contains("r2 NO"));
    assert!(path.join(".Old").is_dir() && path.join(".Old.2025").is_dir());
}

#[test]
fn sort_and_thread_read_headers_from_the_maildir() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("Maildir");
    let maildir = Maildir::create(&path).unwrap();
    for message in [
        "Message-ID: <a@x>\r\nSubject: Lunch\r\nDate: Mon, 3 Feb 2025 10:00:00 +0000\r\nFrom: zoe@x\r\n\r\nhi\r\n",
        "Message-ID: <b@x>\r\nReferences: <a@x>\r\nSubject: Re: Lunch\r\nDate: Mon, 3 Feb 2025 11:00:00 +0000\r\nFrom: adam@x\r\n\r\nok\r\n",
        "Message-ID: <c@x>\r\nSubject: Agenda\r\nDate: Sun, 2 Feb 2025 09:00:00 +0000\r\nFrom: mia@x\r\n\r\nlist\r\n",
    ] {
        maildir
            .deliver(message.as_bytes(), MaildirLimits::default())
            .unwrap();
    }
    let mut session = maildir_session(&path);
    assert!(reply_to(&mut session, "s1 SELECT INBOX\r\n").contains("* 3 EXISTS"));
    let sorted = reply_to(&mut session, "o1 SORT (DATE) UTF-8 ALL\r\n");
    assert!(sorted.contains("* SORT 3 1 2\r\n"), "{sorted}");
    let sorted = reply_to(&mut session, "o2 UID SORT (FROM) UTF-8 ALL\r\n");
    assert!(sorted.contains("* SORT 2 3 1\r\n"), "{sorted}");
    let threads = reply_to(&mut session, "t1 THREAD REFERENCES UTF-8 ALL\r\n");
    assert!(threads.contains("* THREAD (3)(1 2)\r\n"), "{threads}");
}

/// The number after `key` in `text` (e.g. `HIGHESTMODSEQ `).
fn number_after(text: &str, key: &str) -> u64 {
    let at = text.find(key).unwrap_or_else(|| panic!("{key} in {text}")) + key.len();
    text[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap()
}

#[test]
fn condstore_and_qresync_see_changes_made_by_any_writer() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("Maildir");
    let maildir = Maildir::create(&path).unwrap();
    for subject in ["one", "two", "three"] {
        maildir
            .deliver(
                format!("Subject: {subject}\r\n\r\n{subject}\r\n").as_bytes(),
                MaildirLimits::default(),
            )
            .unwrap();
    }
    let mut session = maildir_session(&path);
    let caps = reply_to(&mut session, "c1 CAPABILITY\r\n");
    assert!(caps.contains(" CONDSTORE QRESYNC"), "{caps}");
    let selected = reply_to(&mut session, "s1 SELECT INBOX (CONDSTORE)\r\n");
    let start = number_after(&selected, "HIGHESTMODSEQ ");
    let validity = number_after(&selected, "UIDVALIDITY ");

    // Another writer (webmail, ActiveSync) flags message 2 by renaming it.
    let mut other = MaildirMailbox::open(&path, MaildirMailboxLimits::default()).unwrap();
    let flag = |flag: &str| FlagUpdate {
        mode: StoreMode::Add,
        flags: vec![flag.to_owned()],
    };
    other.store_flags("INBOX", 2, &flag("\\Flagged")).unwrap();
    let changed = reply_to(
        &mut session,
        &format!("f1 UID FETCH 1:* (FLAGS) (CHANGEDSINCE {start})\r\n"),
    );
    assert!(
        changed.contains("UID 2") && changed.contains("\\Flagged"),
        "{changed}"
    );
    assert!(
        !changed.contains("UID 1 ") && !changed.contains("UID 3 "),
        "{changed}"
    );
    let flagged_at = number_after(&changed, "MODSEQ (");
    assert!(flagged_at > start, "{changed}");
    // NOOP reports the external change with its MODSEQ only once.
    other.store_flags("INBOX", 3, &flag("$Work")).unwrap();
    let noop = reply_to(&mut session, "n1 NOOP\r\n");
    assert!(noop.contains("UID 3 MODSEQ ("), "{noop}");

    // Conditional STORE: message 1 is unchanged since `start`, 2 is not.
    let stored = reply_to(
        &mut session,
        &format!("t1 UID STORE 1:2 (UNCHANGEDSINCE {start}) +FLAGS.SILENT (\\Seen)\r\n"),
    );
    assert!(
        stored.contains("FETCH (UID 1 FLAGS (\\Seen) MODSEQ ("),
        "{stored}"
    );
    assert!(stored.contains("t1 OK [MODIFIED 2]"), "{stored}");
    let search = reply_to(
        &mut session,
        &format!("q1 UID SEARCH MODSEQ {flagged_at}\r\n"),
    );
    assert!(search.contains("* SEARCH 1 2 3 (MODSEQ "), "{search}");
    let status = reply_to(&mut session, "q2 STATUS INBOX (HIGHESTMODSEQ)\r\n");
    let highest = number_after(&status, "HIGHESTMODSEQ ");
    assert!(highest > flagged_at, "{status}");

    // Another writer expunges message 3.
    other.store_flags("INBOX", 3, &flag("\\Deleted")).unwrap();
    other.expunge("INBOX", &[3]).unwrap();

    // A phone reconnects with QRESYNC and its cached state.
    let mut phone = maildir_session(&path);
    assert!(reply_to(&mut phone, "e1 ENABLE QRESYNC\r\n").contains("* ENABLED QRESYNC"));
    let resync = reply_to(
        &mut phone,
        &format!("s2 SELECT INBOX (QRESYNC ({validity} {start} 1:3))\r\n"),
    );
    assert!(resync.contains("* VANISHED (EARLIER) 3\r\n"), "{resync}");
    assert!(
        resync.contains("FETCH (UID 1 FLAGS (\\Seen) MODSEQ"),
        "{resync}"
    );
    assert!(
        resync.contains("FETCH (UID 2 FLAGS (\\Flagged) MODSEQ"),
        "{resync}"
    );
    let now = number_after(&resync, "HIGHESTMODSEQ ");
    assert!(now > highest, "{resync}");
    // Up to date: nothing to report.
    let quiet = reply_to(
        &mut phone,
        &format!("s3 SELECT INBOX (QRESYNC ({validity} {now} 1:3))\r\n"),
    );
    assert!(quiet.contains("* OK [CLOSED]"), "{quiet}");
    assert!(
        !quiet.contains("VANISHED") && !quiet.contains("FETCH"),
        "{quiet}"
    );
    let vanished = reply_to(
        &mut phone,
        &format!("f2 UID FETCH 1:3 (FLAGS) (CHANGEDSINCE {start} VANISHED)\r\n"),
    );
    assert!(
        vanished.contains("* VANISHED (EARLIER) 3\r\n"),
        "{vanished}"
    );
    // VANISHED replaces EXPUNGE once QRESYNC is on.
    reply_to(&mut phone, "t2 UID STORE 2 +FLAGS.SILENT (\\Deleted)\r\n");
    let expunged = reply_to(&mut phone, "x1 EXPUNGE\r\n");
    assert!(expunged.contains("* VANISHED 2\r\n"), "{expunged}");
    assert!(expunged.contains("x1 OK [HIGHESTMODSEQ "), "{expunged}");
    assert!(!expunged.contains(" EXPUNGE\r\n"), "{expunged}");
    // Malformed or out-of-order use is BAD.
    for bad in [
        "b1 FETCH 1 (FLAGS) (CHANGEDSINCE 1 VANISHED)\r\n",
        "b2 UID FETCH 1 (FLAGS) (VANISHED)\r\n",
        "b3 STORE 1 (UNCHANGEDSINCE x) +FLAGS (\\Seen)\r\n",
        "b4 SELECT INBOX (QRESYNC (0 1))\r\n",
        "b5 FETCH 1 (FLAGS) (CHANGEDSINCE 0)\r\n",
    ] {
        assert!(reply_to(&mut phone, bad).contains(" BAD "), "{bad}");
    }
    let mut plain = maildir_session(&path);
    let refused = reply_to(
        &mut plain,
        &format!("s4 SELECT INBOX (QRESYNC ({validity} 1))\r\n"),
    );
    assert!(refused.contains("s4 BAD"), "{refused}");
}

#[test]
fn metadata_is_stored_in_the_folder_and_follows_a_rename() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("Maildir");
    Maildir::create(&path).unwrap();
    let mut session = maildir_session(&path);
    let caps = reply_to(&mut session, "c1 CAPABILITY\r\n");
    assert!(caps.contains(" METADATA"), "{caps}");
    assert!(reply_to(&mut session, "c2 CREATE Work\r\n").contains("c2 OK"));
    let status = reply_to(&mut session, "h1 STATUS Work (HIGHESTMODSEQ)\r\n");
    let before = number_after(&status, "HIGHESTMODSEQ ");
    let set = reply_to(
        &mut session,
        "m1 SETMETADATA Work (/private/comment {5+}\r\nhello /shared/vendor/x/a \"1\" /shared/vendor/x/a/b \"2\")\r\n",
    );
    assert!(set.contains("m1 OK"), "{set}");
    let after = number_after(
        &reply_to(&mut session, "h2 STATUS Work (HIGHESTMODSEQ)\r\n"),
        "HIGHESTMODSEQ ",
    );
    assert!(after > before);
    assert!(
        reply_to(
            &mut session,
            "m2 SETMETADATA \"\" (/private/vendor/s \"srv\")\r\n"
        )
        .contains("m2 OK")
    );
    assert!(reply_to(&mut session, "r1 RENAME Work Projects\r\n").contains("r1 OK"));
    // A fresh session (a restart) still finds them under the new name.
    let mut later = maildir_session(&path);
    let got = reply_to(&mut later, "g1 GETMETADATA Projects /private/comment\r\n");
    assert!(
        got.contains("* METADATA \"Projects\" (\"/private/comment\" {5}\r\nhello)\r\n"),
        "{got}"
    );
    let depth = reply_to(
        &mut later,
        "g2 GETMETADATA (DEPTH 1) Projects (/shared/vendor/x)\r\n",
    );
    assert!(
        depth.contains("/shared/vendor/x/a\"") && !depth.contains("x/a/b"),
        "{depth}"
    );
    let all = reply_to(
        &mut later,
        "g3 GETMETADATA (DEPTH infinity MAXSIZE 1) Projects (/shared/vendor /private/comment)\r\n",
    );
    assert!(all.contains("x/a/b") && !all.contains("hello"), "{all}");
    assert!(all.contains("g3 OK [METADATA LONGENTRIES 5]"), "{all}");
    let server = reply_to(&mut later, "g4 GETMETADATA \"\" /private/vendor/s\r\n");
    assert!(server.contains("srv"), "{server}");
    // NIL removes; a missing entry is simply not returned.
    assert!(
        reply_to(
            &mut later,
            "m3 SETMETADATA Projects (/private/comment NIL)\r\n"
        )
        .contains("m3 OK")
    );
    let gone = reply_to(&mut later, "g5 GETMETADATA Projects /private/comment\r\n");
    assert!(
        !gone.contains("* METADATA") && gone.contains("g5 OK"),
        "{gone}"
    );
    let big = "x".repeat(70_000);
    let refused = reply_to(
        &mut later,
        &format!(
            "m4 SETMETADATA Projects (/private/big {{{}+}}\r\n{big})\r\n",
            big.len()
        ),
    );
    assert!(
        refused.contains("m4 NO [METADATA MAXSIZE 65536]"),
        "{refused}"
    );
    for bad in [
        "b1 SETMETADATA Projects (/other/x \"1\")\r\n",
        "b2 GETMETADATA Projects (/private/a*)\r\n",
        "b3 SETMETADATA Projects ()\r\n",
    ] {
        assert!(reply_to(&mut later, bad).contains(" BAD "), "{bad}");
    }
    assert!(reply_to(&mut later, "b4 GETMETADATA Nope /private/x\r\n").contains("b4 NO"));
}

/// A signed-in `UserMailbox` session for `ann@example.test` below `root`.
fn user_session(root: &std::path::Path) -> ImapSession<UserMailbox, InMemoryAuthenticator> {
    shared_session(root, Vec::new())
}

/// [`user_session`] with mailboxes an admin shared with ann.
fn shared_session(
    root: &std::path::Path,
    shared: Vec<String>,
) -> ImapSession<UserMailbox, InMemoryAuthenticator> {
    let mailbox = UserMailbox::new(root, MaildirMailboxLimits::default()).unwrap();
    let mut session =
        ImapSession::new(mailbox, InMemoryAuthenticator::new(), ImapLimits::default())
            .unwrap()
            .with_deferred_auth(true);
    reply(&mut session, "a1 LOGIN ann secret\r\n");
    let login = session.take_deferred_login().expect("deferred login");
    session.set_shared_mailboxes(shared);
    let done: String = session
        .complete_deferred_login(
            login,
            DeferredLoginResult::Approved(AuthenticatedUser {
                username: "ann".into(),
                domain: Some("example.test".into()),
            }),
        )
        .into_iter()
        .map(|unit| String::from_utf8_lossy(&unit).into_owned())
        .collect();
    assert!(done.contains("a1 OK"), "{done}");
    session
}

#[test]
fn shared_mailboxes_are_listed_read_only_with_acl_rights() {
    let root = tempfile::tempdir().unwrap();
    let boss = Maildir::create(root.path().join("example.test/boss/Maildir")).unwrap();
    Maildir::create(root.path().join("example.test/boss/Maildir/.Sent")).unwrap();
    boss.deliver(
        b"Subject: memo\r\n\r\nsecret plan\r\n",
        MaildirLimits::default(),
    )
    .unwrap();
    // ann's own folders named like the old namespace stay hers.
    Maildir::create(root.path().join("example.test/ann/Maildir/.Shared")).unwrap();
    Maildir::create(
        root.path()
            .join("example.test/ann/Maildir/.Shared.Projects"),
    )
    .unwrap();
    let mut session = shared_session(root.path(), vec!["boss@example.test".into()]);
    let own = reply(&mut session, "o1 SELECT Shared\r\n");
    assert!(own.contains("o1 OK [READ-WRITE]"), "{own}");
    let own = reply(&mut session, "o2 RENAME Shared.Projects Shared.Old\r\n");
    assert!(own.contains("o2 OK"), "{own}");
    let listed = reply(&mut session, "o3 LIST \"\" \"Shared*\"\r\n");
    assert_eq!(listed.matches("\"Shared\"\r\n").count(), 1, "{listed}");
    assert!(listed.contains("\"Shared.Old\""), "{listed}");
    let reserved = reply(&mut session, "o4 RENAME Shared.Old #shared.x\r\n");
    assert!(reserved.contains("o4 NO"), "{reserved}");
    // An unknown name inside the namespace is not a share.
    let unknown = reply(&mut session, "o5 SELECT #shared.nobody@x.INBOX\r\n");
    assert!(unknown.contains("o5 NO [NONEXISTENT]"), "{unknown}");
    let caps = reply(&mut session, "c1 CAPABILITY\r\n");
    assert!(
        caps.contains(" ACL RIGHTS=texk") && caps.contains("LIST-EXTENDED"),
        "{caps}"
    );
    let namespace = reply(&mut session, "n1 NAMESPACE\r\n");
    assert!(
        namespace.contains("* NAMESPACE ((\"\" \".\")) ((\"#shared.\" \".\")) NIL"),
        "{namespace}"
    );
    let list = reply(&mut session, "l1 LIST \"\" \"#shared*\"\r\n");
    assert!(
        list.contains("(\\Noselect \\HasChildren) \".\" \"#shared\""),
        "{list}"
    );
    assert!(
        list.contains("\"#shared.boss@example_test.INBOX\""),
        "{list}"
    );
    assert!(
        list.contains("\"#shared.boss@example_test.Sent\""),
        "{list}"
    );
    let inbox = "#shared.boss@example_test.INBOX";
    let selected = reply(&mut session, &format!("s1 SELECT {inbox}\r\n"));
    assert!(
        selected.contains("* 1 EXISTS") && selected.contains("s1 OK [READ-ONLY]"),
        "{selected}"
    );
    // Reading does not mark the boss's mail \Seen.
    let body = reply(&mut session, "f1 FETCH 1 (BODY[] FLAGS)\r\n");
    assert!(
        body.contains("secret plan") && !body.contains("\\Seen"),
        "{body}"
    );
    assert!(reply(&mut session, "f2 FETCH 1 (FLAGS)\r\n").contains("FLAGS ()"));
    for (command, refused) in [
        ("t1 STORE 1 +FLAGS (\\Flagged)\r\n", "t1 NO"),
        ("m1 MOVE 1 INBOX\r\n", "m1 NO"),
        ("x1 EXPUNGE\r\n", "x1 NO"),
        ("c2 CREATE #shared.mine\r\n", "c2 NO"),
        ("d1 DELETE #shared.boss@example_test.Sent\r\n", "d1 NO"),
        ("r1 RENAME #shared.boss@example_test.Sent Mine\r\n", "r1 NO"),
        (
            "p1 APPEND #shared.boss@example_test.Sent {3+}\r\nx\r\n\r\n",
            "p1 NO",
        ),
        (
            "m2 SETMETADATA #shared.boss@example_test.Sent (/private/x \"1\")\r\n",
            "m2 NO",
        ),
        ("a2 SETACL INBOX bob lr\r\n", "a2 NO [NOPERM]"),
        (
            "a3 GETACL #shared.boss@example_test.Sent\r\n",
            "a3 NO [NOPERM]",
        ),
    ] {
        let response = reply(&mut session, command);
        assert!(response.contains(refused), "{command}: {response}");
    }
    // Copying out is reading: the copy lands in ann's own INBOX.
    assert!(reply(&mut session, "y1 COPY 1 INBOX\r\n").contains("y1 OK"));
    let own = reply(&mut session, "y2 STATUS INBOX (MESSAGES)\r\n");
    assert!(own.contains("MESSAGES 1"), "{own}");
    let boss_files: Vec<_> = std::fs::read_dir(root.path().join("example.test/boss/Maildir/new"))
        .unwrap()
        .chain(std::fs::read_dir(root.path().join("example.test/boss/Maildir/cur")).unwrap())
        .collect();
    assert_eq!(boss_files.len(), 1);

    let rights = reply(&mut session, &format!("a4 MYRIGHTS {inbox}\r\n"));
    assert!(
        rights.contains(&format!("* MYRIGHTS \"{inbox}\" lr\r\n")),
        "{rights}"
    );
    let rights = reply(&mut session, "a5 MYRIGHTS INBOX\r\n");
    assert!(
        rights.contains("* MYRIGHTS \"INBOX\" lrswipkxtecda"),
        "{rights}"
    );
    let acl = reply(&mut session, "a6 GETACL INBOX\r\n");
    assert!(
        acl.contains("* ACL \"INBOX\" \"ann\" lrswipkxtecda"),
        "{acl}"
    );
    let list_rights = reply(&mut session, "a7 LISTRIGHTS INBOX bob\r\n");
    assert!(
        list_rights.contains("* LISTRIGHTS \"INBOX\" \"bob\" \"\""),
        "{list_rights}"
    );
    assert!(reply(&mut session, "a8 MYRIGHTS Nope\r\n").contains("a8 NO [NONEXISTENT]"));

    // LIST-EXTENDED with LIST-STATUS.
    reply(&mut session, "w0 CREATE Work\r\n");
    reply(&mut session, "w1 CREATE Work.Sub\r\n");
    reply(&mut session, "w1b UNSUBSCRIBE Work\r\n");
    reply(&mut session, "w2 SUBSCRIBE Work.Sub\r\n");
    reply(&mut session, "w3 SUBSCRIBE Gone\r\n");
    let extended = reply(
        &mut session,
        "w4 LIST (SUBSCRIBED RECURSIVEMATCH) \"\" (\"*\") RETURN (STATUS (MESSAGES))\r\n",
    );
    assert!(
        extended.contains("(\\NonExistent \\Subscribed) \".\" \"Gone\""),
        "{extended}"
    );
    assert!(
        extended.contains("\"Work\" (\"CHILDINFO\" (\"SUBSCRIBED\"))"),
        "{extended}"
    );
    assert!(
        extended.contains("\\Subscribed \\HasNoChildren) \".\" \"Work.Sub\""),
        "{extended}"
    );
    assert!(
        extended.contains("* STATUS \"Work.Sub\" (MESSAGES 0)"),
        "{extended}"
    );
    assert!(!extended.contains("STATUS \"Gone\""), "{extended}");
    let marked = reply(
        &mut session,
        "w5 LIST \"\" \"Work*\" RETURN (SUBSCRIBED)\r\n",
    );
    assert!(marked.contains("\\Subscribed"), "{marked}");
    assert!(reply(&mut session, "w6 LIST (RECURSIVEMATCH) \"\" \"*\"\r\n").contains("w6 BAD"));
    // The owner's private annotations stay private; quota is the owner's.
    let mut owner = MaildirMailbox::open(
        root.path().join("example.test/boss/Maildir"),
        MaildirMailboxLimits::default(),
    )
    .unwrap();
    owner
        .set_metadata(
            Some("INBOX"),
            &[
                ("/private/comment".into(), Some(b"mine".to_vec())),
                ("/shared/comment".into(), Some(b"team".to_vec())),
            ],
        )
        .unwrap();
    let notes = reply(
        &mut session,
        &format!("g1 GETMETADATA {inbox} (/private/comment /shared/comment)\r\n"),
    );
    assert!(notes.contains("team") && !notes.contains("mine"), "{notes}");
    let quota = reply(&mut session, &format!("q1 GETQUOTAROOT {inbox}\r\n"));
    assert!(
        quota.contains(&format!("* QUOTAROOT \"{inbox}\"\r\n")),
        "{quota}"
    );
    // RFC 6154 with LIST-EXTENDED: role folders only (ann has none yet).
    reply(&mut session, "w8 CREATE Sent\r\n");
    let roles = reply(
        &mut session,
        "w7 LIST (SPECIAL-USE) \"\" \"*\" RETURN (SPECIAL-USE)\r\n",
    );
    assert!(
        roles.contains("(\\Sent \\HasNoChildren) \".\" \"Sent\""),
        "{roles}"
    );
    assert!(
        !roles.contains("\"INBOX\"") && !roles.contains("Work"),
        "{roles}"
    );
}

#[test]
fn quota_reports_the_operator_limits_and_status_sizes() {
    let root = tempfile::tempdir().unwrap();
    rmail::maildir_sink::install_store_quota(
        root.path(),
        std::sync::Arc::new(rmail::quota_report::QuotaConfig {
            users: vec![("ann@example.test".into(), 10 * 1024 * 1024)],
            domains: vec![("example.test".into(), 100 * 1024 * 1024)],
            ..Default::default()
        }),
    );
    let mut session = user_session(root.path());
    let caps = reply(&mut session, "c1 CAPABILITY\r\n");
    assert!(
        caps.contains(" QUOTA QUOTA=RES-STORAGE") && !caps.contains("QUOTASET"),
        "{caps}"
    );
    let message = format!("Subject: big\r\n\r\n{}\r\n", "x".repeat(4000));
    let appended = reply(
        &mut session,
        &format!(
            "p1 APPEND INBOX (\\Deleted) {{{}+}}\r\n{message}\r\n",
            message.len()
        ),
    );
    assert!(appended.contains("p1 OK"), "{appended}");
    let roots = reply(&mut session, "q1 GETQUOTAROOT INBOX\r\n");
    assert!(
        roots.contains("* QUOTAROOT \"INBOX\" \"User quota\" \"Domain quota\"\r\n"),
        "{roots}"
    );
    assert!(
        roots.contains("* QUOTA \"User quota\" (STORAGE 4 10240)\r\n"),
        "{roots}"
    );
    assert!(roots.contains("(STORAGE 4 102400)"), "{roots}");
    let one = reply(&mut session, "q2 GETQUOTA \"Domain quota\"\r\n");
    assert!(one.contains("* QUOTA \"Domain quota\""), "{one}");
    assert!(reply(&mut session, "q3 GETQUOTA nope\r\n").contains("q3 NO"));
    let set = reply(&mut session, "q4 SETQUOTA \"User quota\" (STORAGE 1)\r\n");
    assert!(set.contains("q4 NO [NOPERM]"), "{set}");
    assert!(reply(&mut session, "q5 GETQUOTAROOT\r\n").contains("q5 BAD"));
    let status = reply(
        &mut session,
        "s1 STATUS INBOX (MESSAGES SIZE DELETED DELETED-STORAGE)\r\n",
    );
    assert!(
        status.contains(&format!(
            "MESSAGES 1 SIZE {} DELETED 1 DELETED-STORAGE 4",
            message.len()
        )),
        "{status}"
    );
}
