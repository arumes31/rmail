//! Independent SQL contract for unpublished payload preparation, never SMTP authority.
//! Run explicitly against a fresh isolated PostgreSQL lab with real service roles.

use sha2::{Digest, Sha256};
use sqlx::{ConnectOptions, Connection, PgConnection, Row, postgres::PgConnectOptions};
use std::time::Duration;
use tokio::time::timeout;

const MAX_BYTES: i64 = 64 * 1024 * 1024;
const MAX_CHUNKS: i32 = 65_536;
const MAX_CHUNK: usize = 65_536;
const FUNCTIONS: [&str; 5] = [
    "rmail.queue_payload_begin(bytea,bigint,integer)",
    "rmail.queue_payload_append(bigint,bytea,bigint,bytea)",
    "rmail.queue_payload_seal(bigint,bytea,bigint,integer,bytea,bytea)",
    "rmail.queue_payload_read(bigint,bytea,integer)",
    "rmail.queue_payload_abort(bigint,bytea)",
];

async fn connect(name: &str) -> PgConnection {
    let url =
        std::env::var(name).unwrap_or_else(|_| panic!("isolated payload fixture missing {name}"));
    let options = url
        .parse::<PgConnectOptions>()
        .expect("isolated fixture URL syntax")
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .expect("isolated payload connection timeout")
        .expect("isolated payload connection failed")
}

fn hash(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

fn initial_chain() -> Vec<u8> {
    hash(b"rmail-payload-v1")
}

fn next_chain(previous: &[u8], offset: i64, data: &[u8]) -> Vec<u8> {
    let mut digest = Sha256::new();
    digest.update(previous);
    digest.update(offset.to_be_bytes());
    digest.update(i32::try_from(data.len()).unwrap().to_be_bytes());
    digest.update(hash(data));
    digest.finalize().to_vec()
}

fn rejected<T>(result: Result<T, sqlx::Error>) {
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("invalid payload operation unexpectedly succeeded"),
    };
    let database = error
        .as_database_error()
        .expect("expected PostgreSQL rejection");
    assert_eq!(database.code().as_deref(), Some("22023"));
    assert_eq!(database.message(), "invalid payload preparation");
    let pg = database
        .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
        .expect("PostgreSQL error metadata");
    assert!(
        pg.detail().is_none(),
        "generic payload error disclosed SQL detail"
    );
    assert!(
        pg.hint().is_none(),
        "generic payload error disclosed SQL hint"
    );
}

fn forbidden<T>(result: Result<T, sqlx::Error>) {
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("forbidden direct payload capability unexpectedly succeeded"),
    };
    assert_eq!(
        error
            .as_database_error()
            .expect("expected PostgreSQL ACL rejection")
            .code()
            .as_deref(),
        Some("42501")
    );
}

async fn begin(
    db: &mut PgConnection,
    cap: Option<&[u8]>,
    bytes: i64,
    chunks: i32,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT rmail.queue_payload_begin($1,$2,$3)")
        .bind(cap)
        .bind(bytes)
        .bind(chunks)
        .fetch_one(db)
        .await
}

async fn append(
    db: &mut PgConnection,
    id: i64,
    cap: Option<&[u8]>,
    offset: i64,
    data: Option<&[u8]>,
) -> Result<Vec<u8>, sqlx::Error> {
    sqlx::query_scalar("SELECT rmail.queue_payload_append($1,$2,$3,$4)")
        .bind(id)
        .bind(cap)
        .bind(offset)
        .bind(data)
        .fetch_one(db)
        .await
}

async fn seal(
    db: &mut PgConnection,
    id: i64,
    cap: Option<&[u8]>,
    total: i64,
    count: i32,
    raw: Option<&[u8]>,
    chain: Option<&[u8]>,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT rmail.queue_payload_seal($1,$2,$3,$4,$5,$6)")
        .bind(id)
        .bind(cap)
        .bind(total)
        .bind(count)
        .bind(raw)
        .bind(chain)
        .fetch_one(db)
        .await
}

async fn read(
    db: &mut PgConnection,
    id: i64,
    cap: Option<&[u8]>,
    sequence: i32,
) -> Result<Vec<u8>, sqlx::Error> {
    sqlx::query_scalar("SELECT rmail.queue_payload_read($1,$2,$3)")
        .bind(id)
        .bind(cap)
        .bind(sequence)
        .fetch_one(db)
        .await
}

async fn abort(db: &mut PgConnection, id: i64, cap: Option<&[u8]>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT rmail.queue_payload_abort($1,$2)")
        .bind(id)
        .bind(cap)
        .fetch_one(db)
        .await
}

async fn snapshot(
    owner: &mut PgConnection,
    id: i64,
) -> (String, i64, i32, Option<Vec<u8>>, Vec<u8>, i64) {
    let row = sqlx::query("SELECT state,bytes,chunks,raw_sha256,chain,(SELECT count(*) FROM rmail.queue_payload_chunks WHERE preparation_id=$1) AS actual_chunks FROM rmail.queue_payload_preparations WHERE id=$1")
        .bind(id).fetch_one(owner).await.expect("inspect private unpublished preparation");
    (
        row.get("state"),
        row.get("bytes"),
        row.get("chunks"),
        row.get("raw_sha256"),
        row.get("chain"),
        row.get("actual_chunks"),
    )
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and payload-preparation service-role env"]
async fn queue_payload_postgres_contract() {
    let url = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("isolated migrator URL");
    rmail::migration::run(&url)
        .await
        .expect("isolated payload migrations");
    let mut owner = connect("RMAIL_TEST_MIGRATOR_URL").await;
    // This is the genuine RED boundary before migration11, not a missing Rust API.
    let available: bool = sqlx::query_scalar(
        "SELECT to_regprocedure('rmail.queue_payload_begin(bytea,bigint,integer)') IS NOT NULL",
    )
    .fetch_one(&mut owner)
    .await
    .expect("inspect actual payload capability");
    assert!(
        available,
        "missing unpublished queue payload preparation feature: queue_payload_begin(bytea,bigint,integer)"
    );
    let mut app = connect("RMAIL_TEST_APP_URL").await;
    let mut dovecot = connect("RMAIL_TEST_DOVECOT_URL").await;
    let app_role: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut app)
        .await
        .unwrap();
    let dovecot_role: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut dovecot)
        .await
        .unwrap();
    assert_eq!(app_role, "rmail_app");
    assert_eq!(dovecot_role, "rmail_dovecot");
    for signature in FUNCTIONS {
        let row = sqlx::query("SELECT p.prosecdef,p.proconfig,has_function_privilege('rmail_app',p.oid,'EXECUTE') AS app_execute,has_function_privilege('rmail_dovecot',p.oid,'EXECUTE') AS dovecot_execute,EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE') AS public_execute FROM pg_proc p WHERE p.oid=to_regprocedure($1)")
            .bind(signature).fetch_one(&mut owner).await.expect("inspect payload function ACL");
        assert!(row.get::<bool, _>("prosecdef"));
        assert!(row.get::<bool, _>("app_execute"));
        assert!(!row.get::<bool, _>("dovecot_execute"));
        assert!(!row.get::<bool, _>("public_execute"));
        let config: Vec<String> = row.get("proconfig");
        assert!(
            config
                .iter()
                .any(|item| item.replace(' ', "") == "search_path=pg_catalog,pg_temp")
        );
    }
    for table in ["queue_payload_preparations", "queue_payload_chunks"] {
        let qualified = format!("rmail.{table}");
        for role in ["rmail_app", "rmail_dovecot"] {
            for privilege in [
                "SELECT",
                "INSERT",
                "UPDATE",
                "DELETE",
                "TRUNCATE",
                "REFERENCES",
                "TRIGGER",
            ] {
                let allowed: bool = sqlx::query_scalar("SELECT has_table_privilege($1,$2,$3)")
                    .bind(role)
                    .bind(&qualified)
                    .bind(privilege)
                    .fetch_one(&mut owner)
                    .await
                    .unwrap();
                assert!(
                    !allowed,
                    "service role has direct private payload privilege"
                );
            }
        }
    }
    let cap_a = [0x11_u8; 32];
    let cap_b = [0x22_u8; 32];
    let wrong_cap = [0x99_u8; 32];
    for cap in [
        None,
        Some(&[][..]),
        Some(&cap_a[..31]),
        Some(&[0x11_u8; 33][..]),
    ] {
        rejected(begin(&mut app, cap, 8, 2).await);
    }
    for (bytes, chunks) in [
        (0, 1),
        (-1, 1),
        (MAX_BYTES + 1, 1),
        (i64::MAX, 1),
        (8, 0),
        (8, -1),
        (8, MAX_CHUNKS + 1),
    ] {
        rejected(begin(&mut app, Some(&cap_a), bytes, chunks).await);
    }
    let id_a = begin(&mut app, Some(&cap_a), 8, 2).await.unwrap();
    assert!(id_a > 0);
    assert_eq!(begin(&mut app, Some(&cap_a), 8, 2).await.unwrap(), id_a);
    rejected(begin(&mut app, Some(&cap_a), 7, 2).await);
    rejected(begin(&mut app, Some(&cap_a), 8, 3).await);
    let id_b = begin(&mut app, Some(&cap_b), MAX_BYTES, MAX_CHUNKS)
        .await
        .unwrap();
    assert_ne!(id_a, id_b);
    assert_eq!(
        snapshot(&mut owner, id_a).await,
        ("uploading".into(), 0, 0, None, initial_chain(), 0)
    );
    rejected(read(&mut app, id_a, Some(&cap_a), 0).await);
    for (id, cap) in [
        (id_a, &wrong_cap[..]),
        (id_a, &cap_b[..]),
        (id_b, &cap_a[..]),
        (i64::MAX, &cap_a[..]),
    ] {
        rejected(append(&mut app, id, Some(cap), 0, Some(b"abc")).await);
        rejected(
            seal(
                &mut app,
                id,
                Some(cap),
                0,
                0,
                Some(&hash(b"")),
                Some(&initial_chain()),
            )
            .await,
        );
        rejected(read(&mut app, id, Some(cap), 0).await);
        rejected(abort(&mut app, id, Some(cap)).await);
    }
    rejected(append(&mut app, id_a, None, 0, Some(b"abc")).await);
    rejected(append(&mut app, id_a, Some(&cap_a), 0, None).await);
    rejected(append(&mut app, id_a, Some(&cap_a), 0, Some(b"")).await);
    rejected(append(&mut app, id_a, Some(&cap_a), -1, Some(b"abc")).await);
    rejected(append(&mut app, id_a, Some(&cap_a), 1, Some(b"abc")).await);
    rejected(
        append(
            &mut app,
            id_b,
            Some(&cap_b),
            0,
            Some(&vec![0x61; MAX_CHUNK + 1]),
        )
        .await,
    );
    let chain_1 = next_chain(&initial_chain(), 0, b"abc");
    assert_eq!(
        append(&mut app, id_a, Some(&cap_a), 0, Some(b"abc"))
            .await
            .unwrap(),
        chain_1
    );
    assert_eq!(
        append(&mut app, id_a, Some(&cap_a), 0, Some(b"abc"))
            .await
            .unwrap(),
        chain_1
    );
    let before_invalid = snapshot(&mut owner, id_a).await;
    rejected(append(&mut app, id_a, Some(&cap_a), 0, Some(b"abd")).await);
    rejected(append(&mut app, id_a, Some(&cap_a), 2, Some(b"d")).await);
    rejected(append(&mut app, id_a, Some(&cap_a), 4, Some(b"d")).await);
    rejected(append(&mut app, id_a, Some(&cap_a), i64::MAX, Some(b"d")).await);
    rejected(append(&mut app, id_a, Some(&cap_a), 3, Some(b"123456")).await);
    assert_eq!(snapshot(&mut owner, id_a).await, before_invalid);
    let chain_2 = next_chain(&chain_1, 3, b"de");
    assert_eq!(
        append(&mut app, id_a, Some(&cap_a), 3, Some(b"de"))
            .await
            .unwrap(),
        chain_2
    );
    rejected(append(&mut app, id_a, Some(&cap_a), 5, Some(b"x")).await);
    let raw = hash(b"abcde");
    let before_seal = snapshot(&mut owner, id_a).await;
    for (total, count) in [(4, 2), (6, 2), (5, 1), (5, 3), (-1, 2), (5, -1)] {
        rejected(
            seal(
                &mut app,
                id_a,
                Some(&cap_a),
                total,
                count,
                Some(&raw),
                Some(&chain_2),
            )
            .await,
        );
    }
    rejected(seal(&mut app, id_a, Some(&cap_a), 5, 2, None, Some(&chain_2)).await);
    rejected(
        seal(
            &mut app,
            id_a,
            Some(&cap_a),
            5,
            2,
            Some(&raw[..31]),
            Some(&chain_2),
        )
        .await,
    );
    rejected(seal(&mut app, id_a, Some(&cap_a), 5, 2, Some(&raw), None).await);
    rejected(
        seal(
            &mut app,
            id_a,
            Some(&cap_a),
            5,
            2,
            Some(&raw),
            Some(&chain_2[..31]),
        )
        .await,
    );
    rejected(
        seal(
            &mut app,
            id_a,
            Some(&cap_a),
            5,
            2,
            Some(&raw),
            Some(&[0_u8; 32]),
        )
        .await,
    );
    assert_eq!(snapshot(&mut owner, id_a).await, before_seal);
    assert!(
        seal(
            &mut app,
            id_a,
            Some(&cap_a),
            5,
            2,
            Some(&raw),
            Some(&chain_2)
        )
        .await
        .unwrap()
    );
    assert!(
        seal(
            &mut app,
            id_a,
            Some(&cap_a),
            5,
            2,
            Some(&raw),
            Some(&chain_2)
        )
        .await
        .unwrap()
    );
    assert_eq!(
        snapshot(&mut owner, id_a).await,
        ("sealed".into(), 5, 2, Some(raw.clone()), chain_2.clone(), 2)
    );
    assert_eq!(read(&mut app, id_a, Some(&cap_a), 0).await.unwrap(), b"abc");
    assert_eq!(read(&mut app, id_a, Some(&cap_a), 1).await.unwrap(), b"de");
    rejected(read(&mut app, id_a, Some(&cap_a), -1).await);
    rejected(read(&mut app, id_a, Some(&cap_a), 2).await);
    rejected(append(&mut app, id_a, Some(&cap_a), 0, Some(b"abc")).await);
    rejected(append(&mut app, id_a, Some(&cap_a), 5, Some(b"x")).await);
    rejected(
        seal(
            &mut app,
            id_a,
            Some(&cap_a),
            5,
            2,
            Some(&[0_u8; 32]),
            Some(&chain_2),
        )
        .await,
    );
    rejected(begin(&mut app, Some(&cap_a), 8, 2).await);
    forbidden(
        sqlx::query("SELECT * FROM rmail.queue_payload_preparations")
            .fetch_all(&mut app)
            .await,
    );
    forbidden(
        sqlx::query("DELETE FROM rmail.queue_payload_chunks")
            .execute(&mut app)
            .await,
    );
    forbidden(begin(&mut owner, Some(&wrong_cap), 8, 2).await);
    forbidden(begin(&mut dovecot, Some(&wrong_cap), 8, 2).await);
    let sequence: String = sqlx::query_scalar(
        "SELECT pg_get_serial_sequence('rmail.queue_payload_preparations','id')",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    forbidden(
        sqlx::query_scalar::<_, i64>("SELECT nextval($1::regclass)")
            .bind(sequence)
            .fetch_one(&mut app)
            .await,
    );
    // SQL stores the supplied raw SHA; only the versioned chain is DB-computed.
    // Retain this witness so structural seal is never reported as raw-SHA proof.
    let cap_c = [0x33_u8; 32];
    let id_c = begin(&mut app, Some(&cap_c), 8, 2).await.unwrap();
    let c_chain = append(&mut app, id_c, Some(&cap_c), 0, Some(b"content"))
        .await
        .unwrap();
    assert!(
        seal(
            &mut app,
            id_c,
            Some(&cap_c),
            7,
            1,
            Some(&[0_u8; 32]),
            Some(&c_chain)
        )
        .await
        .unwrap()
    );
    let stored = read(&mut app, id_c, Some(&cap_c), 0).await.unwrap();
    assert_eq!(stored, b"content");
    assert_ne!(
        hash(&stored),
        vec![0_u8; 32],
        "streaming consumer must detect falsely supplied raw SHA"
    );
    // Empty complete payload is structurally valid; this is no SMTP message gate.
    let cap_empty = [0x44_u8; 32];
    let id_empty = begin(&mut app, Some(&cap_empty), 1, 1).await.unwrap();
    assert!(
        seal(
            &mut app,
            id_empty,
            Some(&cap_empty),
            0,
            0,
            Some(&hash(b"")),
            Some(&initial_chain())
        )
        .await
        .unwrap()
    );
    // Exercise the exact chunk boundary and a same-offset concurrent retry.
    let cap_full = [0x55_u8; 32];
    let id_full = begin(&mut app, Some(&cap_full), MAX_BYTES, MAX_CHUNKS)
        .await
        .unwrap();
    let full = vec![0x80_u8; MAX_CHUNK];
    let full_chain = next_chain(&initial_chain(), 0, &full);
    let mut app_second = connect("RMAIL_TEST_APP_URL").await;
    let (first, retry) = tokio::join!(
        append(&mut app, id_full, Some(&cap_full), 0, Some(&full)),
        append(&mut app_second, id_full, Some(&cap_full), 0, Some(&full))
    );
    assert_eq!(first.unwrap(), full_chain);
    assert_eq!(retry.unwrap(), full_chain);
    assert_eq!(snapshot(&mut owner, id_full).await.1, MAX_CHUNK as i64);
    assert_eq!(snapshot(&mut owner, id_full).await.2, 1);
    assert!(
        seal(
            &mut app,
            id_full,
            Some(&cap_full),
            MAX_CHUNK as i64,
            1,
            Some(&hash(&full)),
            Some(&full_chain)
        )
        .await
        .unwrap()
    );
    assert_eq!(
        read(&mut app, id_full, Some(&cap_full), 0).await.unwrap(),
        full
    );
    // Cancellation/cleanup uses a retained tombstone and cannot resurrect by cap.
    for (id, cap) in [
        (id_a, &cap_a[..]),
        (id_b, &cap_b[..]),
        (id_c, &cap_c[..]),
        (id_empty, &cap_empty[..]),
        (id_full, &cap_full[..]),
    ] {
        assert!(abort(&mut app, id, Some(cap)).await.unwrap());
        assert!(abort(&mut app, id, Some(cap)).await.unwrap());
        let after = snapshot(&mut owner, id).await;
        assert_eq!(after.0, "aborted");
        assert_eq!(after.5, 0);
        rejected(begin(&mut app, Some(cap), 8, 2).await);
        rejected(append(&mut app, id, Some(cap), 0, Some(b"x")).await);
        rejected(read(&mut app, id, Some(cap), 0).await);
        rejected(
            seal(
                &mut app,
                id,
                Some(cap),
                0,
                0,
                Some(&hash(b"")),
                Some(&initial_chain()),
            )
            .await,
        );
    }
    let cap_expired = [0x66_u8; 32];
    let id_expired = begin(&mut app, Some(&cap_expired), 8, 2).await.unwrap();
    sqlx::query("UPDATE rmail.queue_payload_preparations SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1")
        .bind(id_expired).execute(&mut owner).await.unwrap();
    rejected(begin(&mut app, Some(&cap_expired), 8, 2).await);
    rejected(append(&mut app, id_expired, Some(&cap_expired), 0, Some(b"x")).await);
    rejected(
        seal(
            &mut app,
            id_expired,
            Some(&cap_expired),
            0,
            0,
            Some(&hash(b"")),
            Some(&initial_chain()),
        )
        .await,
    );
    rejected(read(&mut app, id_expired, Some(&cap_expired), 0).await);
    rejected(abort(&mut app, id_expired, Some(&cap_expired)).await);
    assert_eq!(snapshot(&mut owner, id_expired).await.0, "uploading");

    // Recovery status is read-only, app-only and capability-scoped.
    let status_cap = [0x77_u8; 32];
    let status_id = begin(&mut app, Some(&status_cap), 8, 2).await.unwrap();
    let row = sqlx::query(
        "SELECT id,state,expired,raw_sha256
         FROM rmail.queue_payload_status($1)",
    )
    .bind(&status_cap[..])
    .fetch_one(&mut app)
    .await
    .expect("status row");
    assert_eq!(row.get::<i64, _>("id"), status_id);
    assert_eq!(row.get::<String, _>("state"), "uploading");
    assert!(!row.get::<bool, _>("expired"));
    assert!(row.get::<Option<Vec<u8>>, _>("raw_sha256").is_none());
    forbidden(
        sqlx::query("SELECT * FROM rmail.queue_payload_status($1)")
            .bind(&status_cap[..])
            .fetch_all(&mut dovecot)
            .await,
    );
    rejected(
        sqlx::query("SELECT * FROM rmail.queue_payload_status($1)")
            .bind(&[0_u8; 31][..])
            .fetch_all(&mut app)
            .await,
    );
    let absent = sqlx::query("SELECT * FROM rmail.queue_payload_status($1)")
        .bind(&[0x78_u8; 32][..])
        .fetch_all(&mut app)
        .await
        .expect("absent status");
    assert!(absent.is_empty());
    // No worker-visible message or delivery schema/receipt is asserted here.
}
