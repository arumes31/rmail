//! Aggregate logical unpublished storage and bounded expiry cleanup, not publication.
//! Each ignored contract requires its own fresh, disposable PostgreSQL database.
use mailtron::queue_payload::{ReapLimits, reap_expired};
use sha2::{Digest, Sha256};
use sqlx::{
    ConnectOptions, Connection, PgConnection, Row, SqlSafeStr,
    migrate::{Migration, MigrationType, Migrator},
    postgres::PgConnectOptions,
};
use std::time::Duration;
use tokio::time::timeout;

const MIB: i64 = 1024 * 1024;
const CHUNK: usize = 65_536;

async fn connect(key: &str) -> PgConnection {
    let url =
        std::env::var(key).unwrap_or_else(|_| panic!("isolated budget fixture missing {key}"));
    let options = url
        .parse::<PgConnectOptions>()
        .expect("isolated URL syntax")
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .expect("isolated connection timeout")
        .expect("isolated connection failed")
}
async fn migrate() -> Result<(), &'static str> {
    mailtron::migration::run(
        &std::env::var("MAILTRON_TEST_MIGRATOR_URL").expect("isolated migrator URL"),
    )
    .await
}
async fn available(owner: &mut PgConnection) {
    let present: bool = sqlx::query_scalar("SELECT to_regclass('mailtron.queue_payload_budget') IS NOT NULL AND to_regprocedure('mailtron.queue_payload_reap(integer,integer,bigint)') IS NOT NULL")
        .fetch_one(owner).await.expect("inspect actual aggregate capability");
    assert!(
        present,
        "missing aggregate payload preparation budget and bounded expiry reaper"
    );
}
fn refusal<T>(result: Result<T, sqlx::Error>, code: &str, message: Option<&str>) {
    let error = match result {
        Ok(_) => panic!("forbidden budget operation succeeded"),
        Err(error) => error,
    };
    let db = error
        .as_database_error()
        .expect("actual PostgreSQL refusal");
    assert_eq!(db.code().as_deref(), Some(code));
    if let Some(expected) = message {
        assert_eq!(db.message(), expected);
    }
}
fn quota<T>(result: Result<T, sqlx::Error>) {
    refusal(
        result,
        "54000",
        Some("payload preparation budget exhausted"),
    );
}
fn invalid<T>(result: Result<T, sqlx::Error>) {
    refusal(result, "22023", Some("invalid payload preparation"));
}
async fn begin(db: &mut PgConnection, cap: &[u8]) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT mailtron.queue_payload_begin($1,67108864,65536)")
        .bind(cap)
        .fetch_one(db)
        .await
}
async fn append(
    db: &mut PgConnection,
    id: i64,
    cap: &[u8],
    offset: i64,
    body: &[u8],
) -> Result<Vec<u8>, sqlx::Error> {
    sqlx::query_scalar("SELECT mailtron.queue_payload_append($1,$2,$3,$4)")
        .bind(id)
        .bind(cap)
        .bind(offset)
        .bind(body)
        .fetch_one(db)
        .await
}
async fn abort(db: &mut PgConnection, id: i64, cap: &[u8]) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT mailtron.queue_payload_abort($1,$2)")
        .bind(id)
        .bind(cap)
        .fetch_one(db)
        .await
}
async fn usage(owner: &mut PgConnection) -> (i64, i64, i64) {
    sqlx::query_as("SELECT used_preparations,used_bytes,used_chunks FROM mailtron.queue_payload_budget WHERE singleton")
        .fetch_one(owner).await.expect("inspect actual logical budget")
}
async fn reconcile(owner: &mut PgConnection) {
    let actual: (i64,i64,i64) = sqlx::query_as("SELECT (SELECT count(*) FROM mailtron.queue_payload_preparations),coalesce(sum(octet_length(body)),0)::bigint,count(*) FROM mailtron.queue_payload_chunks")
        .fetch_one(&mut *owner).await.unwrap();
    assert_eq!(
        usage(owner).await,
        actual,
        "budget differs from actual retained rows"
    );
}
async fn limits(owner: &mut PgConnection, parents: i64, bytes: i64, chunks: i64) {
    let changed = sqlx::query("UPDATE mailtron.queue_payload_budget SET max_preparations=$1,max_bytes=$2,max_chunks=$3 WHERE singleton")
        .bind(parents).bind(bytes).bind(chunks).execute(owner).await.unwrap().rows_affected();
    assert_eq!(changed, 1);
}
async fn expire(owner: &mut PgConnection, id: i64) {
    assert_eq!(sqlx::query("UPDATE mailtron.queue_payload_preparations SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1")
        .bind(id).execute(owner).await.unwrap().rows_affected(),1);
}
#[derive(Debug)]
struct Reaped {
    parents: i64,
    chunks: i64,
    bytes: i64,
    started: i64,
    more: bool,
}
async fn reap(
    db: &mut PgConnection,
    parents: Option<i32>,
    chunks: Option<i32>,
    bytes: Option<i64>,
) -> Result<Reaped, sqlx::Error> {
    let row = sqlx::query("SELECT * FROM mailtron.queue_payload_reap($1,$2,$3)")
        .bind(parents)
        .bind(chunks)
        .bind(bytes)
        .fetch_one(db)
        .await?;
    Ok(Reaped {
        parents: row.get("parents_deleted"),
        chunks: row.get("chunks_deleted"),
        bytes: row.get("bytes_deleted"),
        started: row.get("parents_started"),
        more: row.get("more_expired"),
    })
}
async fn reap_one(owner: &mut PgConnection, chunks: i32, bytes: i64) -> Reaped {
    reap(owner, Some(1), Some(chunks), Some(bytes))
        .await
        .unwrap()
}
async fn seal(
    db: &mut PgConnection,
    id: i64,
    cap: &[u8],
    body: &[u8],
    chain: &[u8],
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT mailtron.queue_payload_seal($1,$2,$3,1,$4,$5)")
        .bind(id)
        .bind(cap)
        .bind(body.len() as i64)
        .bind(Sha256::digest(body).as_slice())
        .bind(chain)
        .fetch_one(db)
        .await
}
async fn read(
    db: &mut PgConnection,
    id: i64,
    cap: &[u8],
    seq: i32,
) -> Result<Vec<u8>, sqlx::Error> {
    sqlx::query_scalar("SELECT mailtron.queue_payload_read($1,$2,$3)")
        .bind(id)
        .bind(cap)
        .bind(seq)
        .fetch_one(db)
        .await
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and real budget service roles"]
async fn queue_payload_budget_postgres_contract() {
    migrate()
        .await
        .expect("isolated migrations before app sessions");
    let mut owner = connect("MAILTRON_TEST_MIGRATOR_URL").await;
    // Baseline migration11 genuinely fails here, before requiring any new Rust API.
    available(&mut owner).await;
    assert_eq!(usage(&mut owner).await, (0, 0, 0));
    let defaults:(i64,i64,i64)=sqlx::query_as("SELECT max_preparations,max_bytes,max_chunks FROM mailtron.queue_payload_budget WHERE singleton")
        .fetch_one(&mut owner).await.unwrap();
    assert_eq!(defaults, (4096, 1024 * MIB, 262_144));
    let mut app = connect("MAILTRON_TEST_APP_URL").await;
    let mut dovecot = connect("MAILTRON_TEST_DOVECOT_URL").await;
    let roles: (String, String) = (
        sqlx::query_scalar("SELECT session_user::text")
            .fetch_one(&mut app)
            .await
            .unwrap(),
        sqlx::query_scalar("SELECT session_user::text")
            .fetch_one(&mut dovecot)
            .await
            .unwrap(),
    );
    assert_eq!(roles, ("mailtron_app".into(), "mailtron_dovecot".into()));
    for role in ["mailtron_app", "mailtron_dovecot"] {
        for privilege in [
            "SELECT",
            "INSERT",
            "UPDATE",
            "DELETE",
            "TRUNCATE",
            "REFERENCES",
            "TRIGGER",
        ] {
            let allowed: bool = sqlx::query_scalar(
                "SELECT has_table_privilege($1,'mailtron.queue_payload_budget',$2)",
            )
            .bind(role)
            .bind(privilege)
            .fetch_one(&mut owner)
            .await
            .unwrap();
            assert!(!allowed, "service directly controls global accounting");
        }
        let allowed:bool=sqlx::query_scalar("SELECT has_function_privilege($1,'mailtron.queue_payload_reap(integer,integer,bigint)','EXECUTE')")
            .bind(role).fetch_one(&mut owner).await.unwrap();
        assert!(!allowed, "service can reap unrelated preparations");
    }
    refusal(
        reap(&mut app, Some(1), Some(1), Some(CHUNK as i64)).await,
        "42501",
        None,
    );
    refusal(
        reap(&mut dovecot, Some(1), Some(1), Some(CHUNK as i64)).await,
        "42501",
        None,
    );
    for (parents, chunks, bytes) in [
        (None, Some(1), Some(65536)),
        (Some(1), None, Some(65536)),
        (Some(1), Some(1), None),
        (Some(0), Some(1), Some(65536)),
        (Some(129), Some(1), Some(65536)),
        (Some(1), Some(0), Some(65536)),
        (Some(1), Some(4097), Some(65536)),
        (Some(1), Some(1), Some(65535)),
        (Some(1), Some(1), Some(64 * MIB + 1)),
    ] {
        refusal(
            reap(&mut owner, parents, chunks, bytes).await,
            "22023",
            Some("invalid payload reaping limits"),
        );
    }
    limits(&mut owner, 2, 5, 2).await;
    let a = [0x11_u8; 32];
    let b = [0x22_u8; 32];
    let c = [0x33_u8; 32];
    let a_id = begin(&mut app, &a).await.unwrap();
    let b_id = begin(&mut app, &b).await.unwrap();
    quota(begin(&mut app, &c).await);
    assert_eq!(
        begin(&mut app, &a).await.unwrap(),
        a_id,
        "full budget must allow same-bounds begin retry"
    );
    let a_chain = append(&mut app, a_id, &a, 0, b"abc").await.unwrap();
    assert_eq!(
        append(&mut app, a_id, &a, 0, b"abc").await.unwrap(),
        a_chain
    );
    quota(append(&mut app, b_id, &b, 0, b"abc").await);
    append(&mut app, b_id, &b, 0, b"de").await.unwrap();
    assert_eq!(usage(&mut owner).await, (2, 5, 2));
    quota(append(&mut app, a_id, &a, 3, b"x").await);
    assert_eq!(
        append(&mut app, a_id, &a, 0, b"abc").await.unwrap(),
        a_chain
    );
    assert!(seal(&mut app, a_id, &a, b"abc", &a_chain).await.unwrap());
    assert_eq!(read(&mut app, a_id, &a, 0).await.unwrap(), b"abc");
    assert!(abort(&mut app, a_id, &a).await.unwrap());
    assert!(abort(&mut app, a_id, &a).await.unwrap());
    assert_eq!(
        usage(&mut owner).await,
        (2, 2, 1),
        "abort must retain slot but release actual body rows once"
    );
    append(&mut app, b_id, &b, 2, b"fgh").await.unwrap();
    assert_eq!(usage(&mut owner).await, (2, 5, 2));
    quota(begin(&mut app, &c).await);
    expire(&mut owner, a_id).await;
    let first = reap_one(&mut owner, 1, CHUNK as i64).await;
    assert_eq!(
        (
            first.parents,
            first.chunks,
            first.bytes,
            first.started,
            first.more
        ),
        (1, 0, 0, 1, false)
    );
    assert_eq!(usage(&mut owner).await, (1, 5, 2));
    let c_id = begin(&mut app, &c).await.unwrap();
    assert!(c_id > a_id);
    assert_eq!(usage(&mut owner).await, (2, 5, 2));
    reconcile(&mut owner).await;
    // A lowered/zero cap blocks positive allocation, never retries/freeing.
    limits(&mut owner, 0, 0, 0).await;
    assert_eq!(begin(&mut app, &b).await.unwrap(), b_id);
    append(&mut app, b_id, &b, 0, b"de").await.unwrap();
    quota(begin(&mut app, &[0x44_u8; 32]).await);
    quota(append(&mut app, c_id, &c, 0, b"x").await);
    assert!(abort(&mut app, b_id, &b).await.unwrap());
    assert_eq!(usage(&mut owner).await, (2, 0, 0));
    assert!(abort(&mut app, c_id, &c).await.unwrap());
    expire(&mut owner, b_id).await;
    expire(&mut owner, c_id).await;
    let one = reap_one(&mut owner, 4096, 64 * MIB).await;
    assert_eq!(
        (one.parents, one.chunks, one.bytes, one.started, one.more),
        (1, 0, 0, 1, true)
    );
    let two = reap_one(&mut owner, 4096, 64 * MIB).await;
    assert_eq!(
        (two.parents, two.chunks, two.bytes, two.started, two.more),
        (1, 0, 0, 1, false)
    );
    assert_eq!(usage(&mut owner).await, (0, 0, 0));
    limits(&mut owner, 4096, 1024 * MIB, 262_144).await;
    // Logical row and body-byte deletion bounds are global per call.
    let cap = [0x55_u8; 32];
    let id = begin(&mut app, &cap).await.unwrap();
    let data = vec![0x80_u8; CHUNK];
    for index in 0..3 {
        append(&mut app, id, &cap, index * CHUNK as i64, &data)
            .await
            .unwrap();
    }
    expire(&mut owner, id).await;
    let part = reap_one(&mut owner, 1, 64 * MIB).await;
    assert_eq!(
        (
            part.parents,
            part.chunks,
            part.bytes,
            part.started,
            part.more
        ),
        (0, 1, 65536, 1, true)
    );
    let historical: (String, i64, i32, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT state,bytes,chunks,raw_sha256 FROM mailtron.queue_payload_preparations WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(historical, ("reaping".into(), 196608, 3, None));
    assert_eq!(usage(&mut owner).await, (1, 131072, 2));
    invalid(begin(&mut app, &cap).await);
    invalid(append(&mut app, id, &cap, 196608, b"x").await);
    invalid(read(&mut app, id, &cap, 0).await);
    invalid(abort(&mut app, id, &cap).await);
    let part = reap_one(&mut owner, 4096, CHUNK as i64).await;
    assert_eq!(
        (
            part.parents,
            part.chunks,
            part.bytes,
            part.started,
            part.more
        ),
        (0, 1, 65536, 0, true)
    );
    let last = reap_one(&mut owner, 4096, CHUNK as i64).await;
    assert_eq!(
        (
            last.parents,
            last.chunks,
            last.bytes,
            last.started,
            last.more
        ),
        (1, 1, 65536, 0, false)
    );
    assert_eq!(usage(&mut owner).await, (0, 0, 0));
    // Complete GC forgets cap uniqueness, but never aliases an old server id.
    let new_id = begin(&mut app, &cap).await.unwrap();
    assert!(new_id > id);
    invalid(append(&mut app, id, &cap, 0, b"x").await);
    invalid(abort(&mut app, id, &cap).await);
    assert_eq!(usage(&mut owner).await, (1, 0, 0));
    // Global chunk-row quota is independent of byte quota and race-safe.
    limits(&mut owner, 4096, 1024 * MIB, 1).await;
    let race_cap = [0x66_u8; 32];
    let race_id = begin(&mut app, &race_cap).await.unwrap();
    let mut app_second = connect("MAILTRON_TEST_APP_URL").await;
    let (left, right) = tokio::join!(
        append(&mut app, new_id, &cap, 0, b"a"),
        append(&mut app_second, race_id, &race_cap, 0, b"b")
    );
    match (left, right) {
        (Ok(_), Err(error)) | (Err(error), Ok(_)) => quota::<Vec<u8>>(Err(error)),
        _ => panic!("concurrent positive appends did not enforce one global row slot"),
    }
    assert_eq!(usage(&mut owner).await, (2, 1, 1));
    reconcile(&mut owner).await;
    abort(&mut app, new_id, &cap).await.unwrap();
    abort(&mut app, race_id, &race_cap).await.unwrap();
    assert_eq!(usage(&mut owner).await, (2, 0, 0));
    reconcile(&mut owner).await;
    let none = reap_one(&mut owner, 4096, 64 * MIB).await;
    assert_eq!(
        (
            none.parents,
            none.chunks,
            none.bytes,
            none.started,
            none.more
        ),
        (0, 0, 0, 0, false)
    );
    // A partially reaped sealed parent must clear its raw digest to satisfy the
    // existing sealed/raw constraint while retaining historical counters.
    limits(&mut owner, 4096, 1024 * MIB, 262_144).await;
    let sealed_cap = [0x77_u8; 32];
    let sealed_id = begin(&mut app, &sealed_cap).await.unwrap();
    append(&mut app, sealed_id, &sealed_cap, 0, &data)
        .await
        .unwrap();
    let sealed_chain = append(&mut app, sealed_id, &sealed_cap, CHUNK as i64, &data)
        .await
        .unwrap();
    let mut digest = Sha256::new();
    digest.update(&data);
    digest.update(&data);
    let raw = digest.finalize().to_vec();
    let sealed: bool = sqlx::query_scalar("SELECT mailtron.queue_payload_seal($1,$2,$3,2,$4,$5)")
        .bind(sealed_id)
        .bind(&sealed_cap[..])
        .bind(2 * CHUNK as i64)
        .bind(raw)
        .bind(sealed_chain)
        .fetch_one(&mut app)
        .await
        .unwrap();
    assert!(sealed);
    expire(&mut owner, sealed_id).await;
    let part = reap_one(&mut owner, 1, CHUNK as i64).await;
    assert_eq!(
        (
            part.parents,
            part.chunks,
            part.bytes,
            part.started,
            part.more
        ),
        (0, 1, 65536, 1, true)
    );
    let historical: (String, i64, i32, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT state,bytes,chunks,raw_sha256 FROM mailtron.queue_payload_preparations WHERE id=$1",
    )
    .bind(sealed_id)
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(historical, ("reaping".into(), 131072, 2, None));
    let last = reap_one(&mut owner, 1, CHUNK as i64).await;
    assert_eq!(
        (
            last.parents,
            last.chunks,
            last.bytes,
            last.started,
            last.more
        ),
        (1, 1, 65536, 0, false)
    );
    assert_eq!(usage(&mut owner).await, (2, 0, 0));
    reconcile(&mut owner).await;

    // Drive the real Rust entrypoint to its actual common-guard wait, then
    // cancel before history/budget/table access. Only these expired tombstones
    // exist, so the subsequent normal Rust call has an exact nonzero result.
    expire(&mut owner, new_id).await;
    expire(&mut owner, race_id).await;
    let unchanged = usage(&mut owner).await;
    const AUTHORITY: i64 = 0x4d54_524f_4e41_5554;
    sqlx::query("SELECT pg_catalog.pg_advisory_lock($1)")
        .bind(AUTHORITY)
        .execute(&mut owner)
        .await
        .unwrap();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("payload-reap-cancel-{nonce}");
    let mut tagged = url::Url::parse(
        &std::env::var("MAILTRON_TEST_MIGRATOR_URL").expect("isolated migrator URL"),
    )
    .unwrap();
    let pairs: Vec<_> = tagged
        .query_pairs()
        .filter(|(key, _)| key != "application_name")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    tagged.set_query(None);
    tagged
        .query_pairs_mut()
        .extend_pairs(pairs)
        .append_pair("application_name", &name);
    let operation_url = tagged.to_string();
    let mut operation = Box::pin(reap_expired(&operation_url, ReapLimits::default()));
    let observe = timeout(Duration::from_secs(3), async {
        loop {
            let pid: Option<i32> = sqlx::query_scalar(
                "SELECT a.pid FROM pg_catalog.pg_stat_activity a
                 JOIN pg_catalog.pg_locks l ON l.pid=a.pid
                 WHERE a.application_name=$1 AND a.datname=pg_catalog.current_database()
                 AND l.locktype='advisory' AND l.classid::bigint=$2 AND l.objid::bigint=$3
                 AND l.objsubid=1 AND l.mode='ExclusiveLock' AND NOT l.granted",
            )
            .bind(&name)
            .bind(AUTHORITY >> 32)
            .bind(AUTHORITY & 0xffff_ffff)
            .fetch_optional(&mut owner)
            .await
            .unwrap();
            if let Some(pid) = pid {
                let touched: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks l
                     JOIN pg_catalog.pg_class c ON c.oid=l.relation
                     JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                     WHERE l.pid=$1 AND n.nspname='mailtron')",
                )
                .bind(pid)
                .fetch_one(&mut owner)
                .await
                .unwrap();
                assert!(
                    !touched,
                    "Rust reaper touched history/queue tables before common guard"
                );
                return pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    let pid = tokio::select! {
        biased;
        _ = operation.as_mut() => panic!("Rust reaper completed instead of waiting at held common guard"),
        observed = observe => observed.expect("no actual Rust reaper common-guard waiter"),
    };
    assert_eq!(usage(&mut owner).await, unchanged);
    drop(operation);
    let released: bool = sqlx::query_scalar("SELECT pg_catalog.pg_advisory_unlock($1)")
        .bind(AUTHORITY)
        .fetch_one(&mut owner)
        .await
        .unwrap();
    assert!(released);
    // Dropping a socket does not synchronously interrupt a server lock wait.
    // Observe actual disappearance after releasing it before asserting cleanup.
    timeout(Duration::from_secs(8), async {
        loop {
            let live: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid=$1)",
            )
            .bind(pid)
            .fetch_one(&mut owner)
            .await
            .unwrap();
            if !live {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cancelled actual Rust reaper backend did not disappear");
    assert_eq!(usage(&mut owner).await, unchanged);
    let states: Vec<String> = sqlx::query_scalar(
        "SELECT state FROM mailtron.queue_payload_preparations WHERE id IN ($1,$2) ORDER BY id",
    )
    .bind(new_id)
    .bind(race_id)
    .fetch_all(&mut owner)
    .await
    .unwrap();
    assert_eq!(states, vec!["aborted", "aborted"]);
    let normal = reap_expired(
        &std::env::var("MAILTRON_TEST_MIGRATOR_URL").unwrap(),
        ReapLimits::default(),
    )
    .await
    .expect("actual Rust reaper after cancellation cleanup");
    assert_eq!(
        (
            normal.parents_deleted,
            normal.chunks_deleted,
            normal.bytes_deleted,
            normal.parents_started,
            normal.more_expired
        ),
        (2, 0, 0, 2, false)
    );
    assert_eq!(usage(&mut owner).await, (0, 0, 0));
    reconcile(&mut owner).await;
}

// Actual immutable pre-upgrade SQL + SQLx ledger; no reimplementation of migration12.
fn pre_budget_migrations() -> Migrator {
    let sources = [
        include_str!("../migrations/0001_runtime.sql"),
        include_str!("../migrations/0002_identity_capture.sql"),
        include_str!("../migrations/0003_identity_projection.sql"),
        include_str!("../migrations/0004_webauthn_projection.sql"),
        include_str!("../migrations/0005_smtp_auth.sql"),
        include_str!("../migrations/0006_smtp_credentials.sql"),
        include_str!("../migrations/0007_auth_versions.sql"),
        include_str!("../migrations/0008_sender_context.sql"),
        include_str!("../migrations/0009_sender_policy.sql"),
        include_str!("../migrations/0010_recipient_context.sql"),
        include_str!("../migrations/0011_queue_payload.sql"),
    ];
    let migrations = sources
        .into_iter()
        .enumerate()
        .map(|(index, source)| {
            Migration::new(
                index as i64 + 1,
                "actual pre-budget fixture".into(),
                MigrationType::Simple,
                source.into_sql_str(),
                false,
            )
        })
        .collect();
    let mut migrator = Migrator::with_migrations(migrations);
    migrator.dangerous_set_table_name("mailtron._sqlx_migrations");
    migrator
}

#[tokio::test]
#[ignore = "requires a separate fresh isolated PostgreSQL database for real migration11 upgrade"]
async fn queue_payload_budget_upgrade_postgres_contract() {
    let mut owner = connect("MAILTRON_TEST_MIGRATOR_URL").await;
    pre_budget_migrations()
        .run(&mut owner)
        .await
        .expect("actual baseline migrations1 through11");
    let before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mailtron._sqlx_migrations WHERE success")
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert_eq!(before, 11);
    let mut app = connect("MAILTRON_TEST_APP_URL").await;
    let a = [0xa1_u8; 32];
    let b = [0xb2_u8; 32];
    let c = [0xc3_u8; 32];
    let a_id = begin(&mut app, &a).await.unwrap();
    let b_id = begin(&mut app, &b).await.unwrap();
    let c_id = begin(&mut app, &c).await.unwrap();
    append(&mut app, a_id, &a, 0, b"live").await.unwrap();
    append(&mut app, b_id, &b, 0, b"removed").await.unwrap();
    abort(&mut app, b_id, &b).await.unwrap();
    append(&mut app, c_id, &c, 0, b"xy").await.unwrap();
    expire(&mut owner, c_id).await;
    // Offline upgrade must refuse even an idle old app session, without partial DDL.
    let blocked = migrate().await;
    assert!(
        blocked.is_err(),
        "budget migration proceeded while old app session remained connected"
    );
    let absent: bool =
        sqlx::query_scalar("SELECT to_regclass('mailtron.queue_payload_budget') IS NULL")
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert!(absent);
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mailtron._sqlx_migrations WHERE success")
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert_eq!(count, 11);
    app.close()
        .await
        .expect("stop old app session before upgrade");
    // close() sends termination; observe actual server disappearance rather
    // than assuming socket shutdown synchronously removes pg_stat_activity.
    timeout(Duration::from_secs(5),async {
        loop {
            let live:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='mailtron_app')").fetch_one(&mut owner).await.unwrap();
            if !live { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("old app backend did not terminate before offline upgrade");
    migrate()
        .await
        .expect("quiesced actual migration12 upgrade");
    available(&mut owner).await;
    assert_eq!(
        usage(&mut owner).await,
        (3, 6, 2),
        "backfill incorrectly charged historical aborted counters or ignored expired rows"
    );
    reconcile(&mut owner).await;
    let aborted: (i64, i32) =
        sqlx::query_as("SELECT bytes,chunks FROM mailtron.queue_payload_preparations WHERE id=$1")
            .bind(b_id)
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert_eq!(aborted, (7, 1));
    let mut app = connect("MAILTRON_TEST_APP_URL").await;
    // Lowering caps below retained usage is an explicit drain state, not corruption.
    limits(&mut owner, 0, 0, 0).await;
    append(&mut app, a_id, &a, 0, b"live").await.unwrap();
    quota(begin(&mut app, &[0xd4_u8; 32]).await);
    abort(&mut app, a_id, &a).await.unwrap();
    assert_eq!(usage(&mut owner).await, (3, 2, 1));
    expire(&mut owner, a_id).await;
    expire(&mut owner, b_id).await;
    let result = reap(&mut owner, Some(128), Some(4096), Some(64 * MIB))
        .await
        .unwrap();
    assert_eq!(
        (
            result.parents,
            result.chunks,
            result.bytes,
            result.started,
            result.more
        ),
        (3, 1, 2, 3, false)
    );
    assert_eq!(usage(&mut owner).await, (0, 0, 0));
    reconcile(&mut owner).await;
}

#[tokio::test]
#[ignore = "requires a separate fresh isolated PostgreSQL database for corrupt migration11 upgrade"]
async fn queue_payload_budget_corrupt_upgrade_postgres_contract() {
    let mut owner = connect("MAILTRON_TEST_MIGRATOR_URL").await;
    pre_budget_migrations()
        .run(&mut owner)
        .await
        .expect("actual baseline migrations1 through11 before corruption");
    let helper_before: String = sqlx::query_scalar(
        "SELECT pg_catalog.pg_get_functiondef('mailtron.queue_payload_lock(bigint,bytea)'::regprocedure)",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    let mut app = connect("MAILTRON_TEST_APP_URL").await;
    let cap = [0xe5_u8; 32];
    let body = b"retained";
    let id = begin(&mut app, &cap).await.unwrap();
    let chain = append(&mut app, id, &cap, 0, body).await.unwrap();
    app.close()
        .await
        .expect("close actual old app after seeding body");
    timeout(Duration::from_secs(5), async {
        loop {
            let live: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE datname=current_database() AND usename='mailtron_app')",
            )
            .fetch_one(&mut owner)
            .await
            .unwrap();
            if !live { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("old app backend did not disappear before corrupt upgrade");
    // This remains valid under every migration11 row constraint, but disagrees
    // with the actual retained chunk. Migration12 must fail its inventory check.
    assert_eq!(
        sqlx::query("UPDATE mailtron.queue_payload_preparations SET bytes=bytes+1 WHERE id=$1")
            .bind(id)
            .execute(&mut owner)
            .await
            .unwrap()
            .rows_affected(),
        1
    );
    let parent_before: (String,i64,i32,Option<Vec<u8>>,Vec<u8>) = sqlx::query_as(
        "SELECT state,bytes,chunks,raw_sha256,chain FROM mailtron.queue_payload_preparations WHERE id=$1",
    ).bind(id).fetch_one(&mut owner).await.unwrap();
    assert_eq!(
        parent_before,
        ("uploading".into(), 9, 1, None, chain.clone())
    );
    let blocked = migrate().await;
    assert!(
        blocked.is_err(),
        "migration12 accepted corrupt retained payload summary"
    );
    let no_app: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE datname=current_database() AND usename='mailtron_app')",
    ).fetch_one(&mut owner).await.unwrap();
    assert!(
        no_app,
        "corrupt upgrade refusal could be an old app-session refusal"
    );
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM mailtron._sqlx_migrations ORDER BY version")
            .fetch_all(&mut owner)
            .await
            .unwrap();
    assert_eq!(
        versions,
        (1..=11).collect::<Vec<i64>>(),
        "failed migration changed the exact ledger"
    );
    let absent: bool = sqlx::query_scalar("SELECT to_regclass('mailtron.queue_payload_budget') IS NULL AND to_regprocedure('mailtron.queue_payload_reap(integer,integer,bigint)') IS NULL")
        .fetch_one(&mut owner).await.unwrap();
    assert!(
        absent,
        "failed corrupt upgrade left partial budget/reaper objects"
    );
    let helper_after: String = sqlx::query_scalar(
        "SELECT pg_catalog.pg_get_functiondef('mailtron.queue_payload_lock(bigint,bytea)'::regprocedure)",
    ).fetch_one(&mut owner).await.unwrap();
    assert_eq!(
        helper_after, helper_before,
        "failed upgrade changed old helper"
    );
    let parent_after: (String,i64,i32,Option<Vec<u8>>,Vec<u8>) = sqlx::query_as(
        "SELECT state,bytes,chunks,raw_sha256,chain FROM mailtron.queue_payload_preparations WHERE id=$1",
    ).bind(id).fetch_one(&mut owner).await.unwrap();
    assert_eq!(
        parent_after, parent_before,
        "failed upgrade rewrote corrupt state"
    );
    let actual: (Vec<u8>,Vec<u8>) = sqlx::query_as(
        "SELECT body,chain FROM mailtron.queue_payload_chunks WHERE preparation_id=$1 AND sequence=0",
    ).bind(id).fetch_one(&mut owner).await.unwrap();
    assert_eq!(actual, (body.to_vec(), chain.clone()));
    // Repair from actual retained storage, not a manufactured new preparation.
    assert_eq!(sqlx::query("UPDATE mailtron.queue_payload_preparations SET bytes=(SELECT coalesce(sum(octet_length(body)),0) FROM mailtron.queue_payload_chunks WHERE preparation_id=$1),chunks=(SELECT count(*)::integer FROM mailtron.queue_payload_chunks WHERE preparation_id=$1) WHERE id=$1")
        .bind(id).execute(&mut owner).await.unwrap().rows_affected(),1);
    migrate()
        .await
        .expect("actual migration12 after real summary repair");
    available(&mut owner).await;
    assert_eq!(usage(&mut owner).await, (1, 8, 1));
    reconcile(&mut owner).await;
    let versions: Vec<i64> = sqlx::query_scalar(
        "SELECT version FROM mailtron._sqlx_migrations WHERE success ORDER BY version",
    )
    .fetch_all(&mut owner)
    .await
    .unwrap();
    assert_eq!(versions, (1..=12).collect::<Vec<i64>>());
    let mut app = connect("MAILTRON_TEST_APP_URL").await;
    assert_eq!(begin(&mut app, &cap).await.unwrap(), id);
    assert_eq!(append(&mut app, id, &cap, 0, body).await.unwrap(), chain);
    assert!(seal(&mut app, id, &cap, body, &chain).await.unwrap());
    assert_eq!(read(&mut app, id, &cap, 0).await.unwrap(), body);
    abort(&mut app, id, &cap).await.unwrap();
    assert_eq!(usage(&mut owner).await, (1, 0, 0));
    expire(&mut owner, id).await;
    let reaped = reap_one(&mut owner, 1, CHUNK as i64).await;
    assert_eq!(
        (
            reaped.parents,
            reaped.chunks,
            reaped.bytes,
            reaped.started,
            reaped.more
        ),
        (1, 0, 0, 1, false)
    );
    assert_eq!(usage(&mut owner).await, (0, 0, 0));
    reconcile(&mut owner).await;
}
