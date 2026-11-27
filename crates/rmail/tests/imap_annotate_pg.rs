//! Fresh-PostgreSQL contract for IMAP message annotations (RFC 5257) kept
//! in `rmail.imap_annotations` by the served backend (Maildir + store):
//! STORE/FETCH/SEARCH, the per-message cap, COPY/MOVE carrying values,
//! EXPUNGE/RENAME/DELETE following the folder, APPEND with annotations, and
//! another session hearing the change (SELECT (ANNOTATE), NOTIFY
//! AnnotationChange).
//!
//! Runs only with the isolated lab roles `RMAIL_TEST_MIGRATOR_URL` and
//! `RMAIL_TEST_APP_URL`.

use rmail::imap::Mailbox;
use rmail::imap::{
    AuthenticatedUser, DeferredLoginResult, ImapLimits, ImapSession, InMemoryAuthenticator,
};
use rmail::imap_annotate::{AnnotationStore, AnnotationWrite};
use rmail::maildir_mailbox::MaildirMailboxLimits;
use rmail::user_mailbox::UserMailbox;
use sqlx::postgres::PgPoolOptions;

type Session = ImapSession<UserMailbox, InMemoryAuthenticator>;

fn session(root: &std::path::Path, store: &AnnotationStore) -> Session {
    session_as(root, store, "ann", Vec::new())
}

fn session_as(
    root: &std::path::Path,
    store: &AnnotationStore,
    name: &str,
    shared: Vec<String>,
) -> Session {
    let mailbox = UserMailbox::new(root, MaildirMailboxLimits::default())
        .unwrap()
        .with_annotations(store.clone());
    let mut session =
        ImapSession::new(mailbox, InMemoryAuthenticator::new(), ImapLimits::default())
            .unwrap()
            .with_tls_policy(true, false)
            .with_deferred_auth(true);
    assert_eq!(
        reply(&mut session, &format!("l1 LOGIN {name} secret\r\n")),
        ""
    );
    let login = session.take_deferred_login().expect("deferred login");
    session.set_shared_mailboxes(shared);
    let done = session.complete_deferred_login(
        login,
        DeferredLoginResult::Approved(AuthenticatedUser {
            username: name.into(),
            domain: Some("example.test".into()),
        }),
    );
    assert!(String::from_utf8_lossy(&done.concat()).contains("l1 OK"));
    session
}

fn reply(session: &mut Session, input: &str) -> String {
    text(session.receive(input.as_bytes()))
}

fn text(units: Vec<Vec<u8>>) -> String {
    units
        .into_iter()
        .map(|unit| String::from_utf8_lossy(&unit).into_owned())
        .collect()
}

fn append(session: &mut Session, mailbox: &str, subject: &str) {
    let raw = format!("Subject: {subject}\r\n\r\nbody\r\n");
    let answer = reply(
        session,
        &format!("p1 APPEND {mailbox} {{{}+}}\r\n{raw}\r\n", raw.len()),
    );
    assert!(answer.contains("p1 OK"), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires fresh isolated PostgreSQL and app role env"]
async fn imap_annotations_postgres_contract() {
    let migrator = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator).await.expect("migrations");
    let app = std::env::var("RMAIL_TEST_APP_URL").expect("app URL");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&app)
        .await
        .expect("app pool");
    let runtime = tokio::runtime::Handle::current();
    // Sessions run on blocking threads, as the listener runs them.
    let blocking = pool.clone();
    tokio::task::spawn_blocking(move || scenario(blocking, runtime))
        .await
        .expect("scenario");

    // Webmail and JMAP call the backend from async handlers: a MOVE there
    // carries the values too.
    let root = tempfile::tempdir().unwrap();
    let mut web = UserMailbox::new(root.path(), MaildirMailboxLimits::default())
        .unwrap()
        .with_annotation_hooks(AnnotationStore::postgres(
            pool.clone(),
            tokio::runtime::Handle::current(),
        ));
    web.activate(&AuthenticatedUser {
        username: "carl".into(),
        domain: Some("example.test".into()),
    })
    .unwrap();
    let uid = web
        .append("INBOX", b"Subject: w\r\n\r\nx\r\n", &[])
        .unwrap();
    web.create_mailbox("Work").unwrap();
    web.set_annotations(
        "INBOX",
        &[uid],
        &[AnnotationWrite {
            entry: "/comment".into(),
            shared: true,
            value: Some(b"web".to_vec()),
        }],
    )
    .unwrap();
    web.copy("INBOX", &[uid], "Work", true).unwrap();
    assert!(web.annotations("INBOX", None).unwrap().is_empty());
    let moved = web.annotations("Work", None).unwrap();
    assert_eq!(moved.len(), 1, "{moved:?}");
    assert_eq!(moved[0].value, b"web");

    // One owner's values are capped in total, across messages and folders.
    let mut store = AnnotationStore::postgres(pool.clone(), tokio::runtime::Handle::current());
    let big = vec![b'x'; rmail::imap_annotate::MAX_VALUE_BYTES];
    let full: Vec<AnnotationWrite> = (0..rmail::imap_annotate::MAX_PER_MESSAGE)
        .map(|i| AnnotationWrite {
            entry: format!("/e{i}"),
            shared: true,
            value: Some(big.clone()),
        })
        .collect();
    let per_message = rmail::imap_annotate::MAX_PER_MESSAGE * big.len();
    let fits = u32::try_from(rmail::imap_annotate::MAX_OWNER_BYTES / per_message).unwrap();
    for uid in 1..=fits {
        store
            .set(
                "cap@example.test",
                "cap@example.test",
                "INBOX",
                1,
                &[uid],
                &full,
            )
            .unwrap();
    }
    let one = [AnnotationWrite {
        entry: "/c".into(),
        shared: true,
        value: Some(b"x".to_vec()),
    }];
    assert_eq!(
        store.set(
            "cap@example.test",
            "cap@example.test",
            "Work",
            1,
            &[1],
            &one
        ),
        Err(rmail::imap::MailboxError::Limit)
    );
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.imap_annotations WHERE owner = 'cap@example.test'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(held, i64::from(fits) * full.len() as i64);
}

fn scenario(pool: sqlx::PgPool, runtime: tokio::runtime::Handle) {
    let rows = |mailbox: &str, uid: Option<i64>| -> i64 {
        runtime
            .block_on(
                sqlx::query_scalar(
                    "SELECT count(*) FROM rmail.imap_annotations
                     WHERE owner = 'ann@example.test' AND mailbox = $1
                       AND ($2::bigint IS NULL OR uid = $2)",
                )
                .bind(mailbox)
                .bind(uid)
                .fetch_one(&pool),
            )
            .expect("count")
    };
    let root = tempfile::tempdir().unwrap();
    let store = AnnotationStore::postgres(pool.clone(), runtime.clone());
    let mut a = session(root.path(), &store);
    let mut b = session(root.path(), &store);
    let caps = reply(&mut a, "c1 CAPABILITY\r\n");
    assert!(caps.contains(" ANNOTATE-EXPERIMENT-1"), "{caps}");
    assert!(reply(&mut a, "c2 CREATE Work\r\n").contains("c2 OK"));
    for subject in ["one", "two", "three"] {
        append(&mut a, "INBOX", subject);
    }
    let select = reply(&mut a, "s1 SELECT INBOX\r\n");
    assert!(select.contains("* OK [ANNOTATIONS 65536]"), "{select}");

    // STORE / FETCH / SEARCH.
    let stored = reply(
        &mut a,
        "a1 STORE 1 ANNOTATION (/comment (value.priv \"mine\" value.shared \"ours\"))\r\n",
    );
    assert!(stored.contains("a1 OK"), "{stored}");
    let fetched = reply(&mut a, "a2 FETCH 1 (ANNOTATION (/comment value))\r\n");
    assert!(
        fetched.contains("ANNOTATION (/comment (value.priv \"mine\" value.shared \"ours\"))"),
        "{fetched}"
    );
    assert_eq!(rows("INBOX", Some(1)), 2);
    let found = reply(&mut a, "f1 SEARCH ANNOTATION /comment value.shared OUR\r\n");
    assert!(found.contains("* SEARCH 1\r\n"), "{found}");

    // The per-message cap holds in the database, all or nothing.
    let mut full = String::from("a3 STORE 2 ANNOTATION (");
    for index in 0..32 {
        full.push_str(&format!("/e{index} (value.priv \"p\" value.shared \"s\") "));
    }
    full.push_str(")\r\n");
    assert!(reply(&mut a, &full).contains("a3 OK"));
    let more = reply(
        &mut a,
        "a4 STORE 2:3 ANNOTATION (/one (value.shared \"z\"))\r\n",
    );
    assert!(more.contains("a4 NO [ANNOTATE TOOMANY]"), "{more}");
    assert_eq!(rows("INBOX", Some(2)), 64);
    assert_eq!(rows("INBOX", Some(3)), 0);

    // Another session selected with (ANNOTATE) hears the entry names only.
    reply(&mut b, "s2 SELECT INBOX (ANNOTATE)\r\n");
    reply(
        &mut a,
        "a5 STORE 3 ANNOTATION (/altsubject (value.shared \"x\"))\r\n",
    );
    let heard = reply(&mut b, "n1 NOOP\r\n");
    assert!(
        heard.contains("* 3 FETCH (UID 3 ANNOTATION (/altsubject))\r\n"),
        "{heard}"
    );
    assert!(!heard.contains("\"x\""), "{heard}");
    assert!(!reply(&mut b, "n2 NOOP\r\n").contains("ANNOTATION"));

    // COPY carries the values; NOTIFY reports a change in another mailbox.
    let set = reply(
        &mut b,
        "n3 NOTIFY SET (selected (MessageNew MessageExpunge AnnotationChange)) (personal (MessageNew MessageExpunge AnnotationChange))\r\n",
    );
    assert!(set.contains("n3 OK"), "{set}");
    assert!(reply(&mut a, "c3 COPY 1 Work\r\n").contains("c3 OK"));
    b.idle_poll();
    reply(&mut a, "s3 SELECT Work\r\n");
    let copied = reply(&mut a, "a6 FETCH 1 (ANNOTATION (/comment value))\r\n");
    assert!(
        copied.contains("(/comment (value.priv \"mine\" value.shared \"ours\"))"),
        "{copied}"
    );
    reply(
        &mut a,
        "a7 STORE 1 ANNOTATION (/comment (value.shared \"changed\"))\r\n",
    );
    let status = text(b.idle_poll());
    assert!(status.contains("* STATUS \"Work\""), "{status}");

    // MOVE takes the values along; EXPUNGE drops them.
    reply(&mut a, "s4 SELECT INBOX\r\n");
    assert!(reply(&mut a, "m1 MOVE 2 Work\r\n").contains("m1 OK"));
    assert_eq!(rows("INBOX", Some(2)), 0);
    assert_eq!(rows("Work", Some(2)), 64);
    reply(&mut a, "x1 STORE 1 +FLAGS.SILENT (\\Deleted)\r\n");
    assert!(reply(&mut a, "x2 EXPUNGE\r\n").contains("x2 OK"));
    assert_eq!(rows("INBOX", Some(1)), 0);
    assert_eq!(rows("INBOX", None), 1);

    // RENAME follows the folder (children too); DELETE forgets it.
    reply(&mut a, "s5 SELECT INBOX\r\n");
    assert!(reply(&mut a, "c4 CREATE Work.Sub\r\n").contains("c4 OK"));
    append(&mut a, "Work.Sub", "deep");
    reply(&mut a, "s6 SELECT Work.Sub\r\n");
    reply(
        &mut a,
        "a8 STORE 1 ANNOTATION (/comment (value.priv \"deep\"))\r\n",
    );
    reply(&mut a, "s7 SELECT INBOX\r\n");
    assert!(reply(&mut a, "r1 RENAME Work Old\r\n").contains("r1 OK"));
    assert_eq!(rows("Work", None), 0);
    assert_eq!(rows("Old", None), 66);
    assert_eq!(rows("Old.Sub", None), 1);
    assert!(reply(&mut a, "d1 DELETE Old\r\n").contains("d1 OK"));
    assert_eq!(rows("Old", None), 0);

    // APPEND with annotations stores them with the message.
    let raw = "Subject: draft\r\n\r\nbody\r\n";
    let appended = reply(
        &mut a,
        &format!(
            "p2 APPEND INBOX ANNOTATION (/comment (value.priv \"Don't send\")) {{{}+}}\r\n{raw}\r\n",
            raw.len()
        ),
    );
    assert!(appended.contains("p2 OK [APPENDUID"), "{appended}");
    assert_eq!(rows("INBOX", None), 2);

    // CONDSTORE: the write reports a new MODSEQ that CHANGEDSINCE sees.
    let select = reply(&mut a, "s8 SELECT INBOX (CONDSTORE)\r\n");
    let number = |text: &str, after: &str| -> u64 {
        let rest = &text[text.find(after).expect(after) + after.len()..];
        rest.split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    let highest = number(&select, "HIGHESTMODSEQ ");
    let mut other = session(root.path(), &store);
    reply(&mut other, "s11 SELECT INBOX (CONDSTORE)\r\n");
    let stored = reply(
        &mut a,
        "a9 UID STORE 3 ANNOTATION (/comment (value.shared \"seen\"))\r\n",
    );
    let modseq = number(&stored, "MODSEQ (");
    assert!(
        modseq > highest && stored.contains("FETCH (UID 3 "),
        "{stored}"
    );
    let changed = reply(
        &mut a,
        &format!("f2 UID FETCH 1:* (FLAGS) (CHANGEDSINCE {highest})\r\n"),
    );
    assert!(
        changed.contains("UID 3 ") && changed.matches(" FETCH (").count() == 1,
        "{changed}"
    );
    // Another CONDSTORE session sees it too.
    let seen = reply(
        &mut other,
        &format!("f3 UID FETCH 1:* (FLAGS) (CHANGEDSINCE {highest})\r\n"),
    );
    assert!(
        seen.contains(&format!("UID 3 FLAGS () MODSEQ ({modseq})")),
        "{seen}"
    );
    let status = reply(&mut other, "t2 STATUS INBOX (HIGHESTMODSEQ)\r\n");
    assert!(
        status.contains(&format!("HIGHESTMODSEQ {modseq}")),
        "{status}"
    );

    // bob, sharing ann's mailbox read-only, sees her .shared values only.
    let mut bob = session_as(root.path(), &store, "bob", vec!["ann@example.test".into()]);
    let shared = reply(
        &mut bob,
        "s9 SELECT \"#shared.ann@example_test.INBOX\" (ANNOTATE)\r\n",
    );
    assert!(shared.contains("* OK [ANNOTATIONS READ-ONLY]"), "{shared}");
    let seen = reply(&mut bob, "a10 FETCH 1:2 (ANNOTATION (/comment value))\r\n");
    assert!(
        seen.contains("(/comment (value.priv NIL value.shared \"seen\"))")
            && !seen.contains("Don't send"),
        "{seen}"
    );
    let refused = reply(
        &mut bob,
        "a11 STORE 1 ANNOTATION (/comment (value.shared \"no\"))\r\n",
    );
    assert!(refused.contains("a11 NO"), "{refused}");

    // POP3 and cleanup unlink the file and forget the UID; the next IMAP
    // listing of the folder drops the values.
    let maildir = root.path().join("example.test/ann/Maildir");
    let own =
        rmail::maildir_mailbox::MaildirMailbox::open(&maildir, MaildirMailboxLimits::default())
            .unwrap();
    let path = own
        .message_by_uid("INBOX", 3)
        .unwrap()
        .unwrap()
        .source
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    let name = path.file_name().unwrap().to_str().unwrap().to_owned();
    rmail::uidlist::forget(&maildir, &[name.as_str()]).unwrap();
    assert_eq!(rows("INBOX", Some(3)), 2);
    let mut c = session(root.path(), &store);
    reply(&mut c, "s10 SELECT INBOX\r\n");
    assert_eq!(rows("INBOX", Some(3)), 0);
    assert_eq!(rows("INBOX", None), 1);
}
