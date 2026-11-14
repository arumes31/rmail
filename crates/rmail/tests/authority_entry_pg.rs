//! Real PostgreSQL entry ordering; requires a disposable, quiesced lab database.
//! Covers the migrator entry; queue/submission writers share the same guard.
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use std::{future::Future, pin::Pin, time::Duration};
use tokio::time::{Instant, sleep, timeout};

// Independent protocol value: the production helper stays private.
const AUTHORITY: i64 = 0x4d54_524f_4e41_5554;
const WAIT: Duration = Duration::from_secs(5);

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("isolated authority fixture missing {name}"))
}

async fn connect(url: &str) -> PgConnection {
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated database configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    timeout(WAIT, PgConnection::connect_with(&options))
        .await
        .expect("isolated database connect timeout")
        .unwrap_or_else(|_| panic!("isolated database connection failed"))
}

fn tagged(url: &str, name: &str) -> String {
    let mut parsed = url::Url::parse(url).expect("isolated fixture URL syntax");
    let pairs: Vec<_> = parsed
        .query_pairs()
        .filter(|(key, _)| {
            key != "application_name" && key != "options[default_transaction_isolation]"
        })
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    parsed.set_query(None);
    parsed
        .query_pairs_mut()
        .extend_pairs(pairs)
        .append_pair("application_name", name)
        .append_pair("options[default_transaction_isolation]", "serializable");
    parsed.into()
}

async fn shared(db: &mut PgConnection, acquire: bool) {
    if acquire {
        sqlx::query("SELECT pg_catalog.pg_advisory_lock_shared($1)")
            .bind(AUTHORITY)
            .execute(db)
            .await
            .expect("hold shared authority guard");
    } else {
        let released: bool = sqlx::query_scalar("SELECT pg_catalog.pg_advisory_unlock_shared($1)")
            .bind(AUTHORITY)
            .fetch_one(db)
            .await
            .expect("release shared authority guard");
        assert!(released, "fixture did not own shared authority guard");
    }
}

async fn wait_at_guard<F: Future>(
    future: &mut Pin<Box<F>>,
    observer: &mut PgConnection,
    name: &str,
) -> i32 {
    let observation = async {
        let deadline = Instant::now() + WAIT;
        loop {
            let pid: Option<i32> = sqlx::query_scalar(
                "SELECT a.pid FROM pg_catalog.pg_stat_activity a
                 JOIN pg_catalog.pg_locks l ON l.pid=a.pid
                 WHERE a.application_name=$1 AND a.datname=pg_catalog.current_database()
                 AND l.locktype='advisory' AND l.classid::bigint=$2 AND l.objid::bigint=$3
                 AND l.objsubid=1 AND l.mode='ExclusiveLock' AND NOT l.granted",
            )
            .bind(name)
            .bind(AUTHORITY >> 32)
            .bind(AUTHORITY & 0xffff_ffff)
            .fetch_optional(&mut *observer)
            .await
            .expect("observe real authority waiter");
            if let Some(pid) = pid {
                let touched: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks l
                     JOIN pg_catalog.pg_class c ON c.oid=l.relation
                     JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                     WHERE l.pid=$1 AND n.nspname='rmail')",
                )
                .bind(pid)
                .fetch_one(&mut *observer)
                .await
                .expect("observe prior authority SQL");
                assert!(
                    !touched,
                    "migration accessed history/identity relations before entry guard"
                );
                return pid;
            }
            assert!(
                Instant::now() < deadline,
                "migration never waited at common authority entry guard"
            );
            sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        biased;
        _ = future.as_mut() => panic!("migration completed while shared authority guard was held"),
        pid = observation => pid,
    }
}

async fn backend_gone(observer: &mut PgConnection, pid: i32) {
    // Dropping a socket need not interrupt a PostgreSQL advisory-lock wait.
    // Caller first releases its shared guard; allow server EOF/lock cleanup.
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid=$1)",
        )
        .bind(pid)
        .fetch_one(&mut *observer)
        .await
        .expect("observe cancelled backend");
        if !exists {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "cancelled maintenance backend retained its guard"
        );
        sleep(Duration::from_millis(20)).await;
    }
    let acquired: bool = sqlx::query_scalar("SELECT pg_catalog.pg_try_advisory_lock($1)")
        .bind(AUTHORITY)
        .fetch_one(&mut *observer)
        .await
        .expect("probe guard cleanup");
    assert!(acquired, "cancelled operation leaked authority guard");
    let released: bool = sqlx::query_scalar("SELECT pg_catalog.pg_advisory_unlock($1)")
        .bind(AUTHORITY)
        .fetch_one(observer)
        .await
        .expect("release cleanup probe");
    assert!(released);
}

// SQLx0.9 PostgreSQL migrate.rs: CRC_32_ISO_HDLC(database)*0x3d32ad9e.
// Blocking that independent built-in lock gives a second public-call boundary,
// after the common guard SELECT has completed and before schema/ledger work.
fn sqlx_migration_lock(database: &str) -> i64 {
    let mut crc = !0_u32;
    for byte in database.bytes() {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0_u32.wrapping_sub(crc & 1)));
        }
    }
    i64::from(!crc) * 0x3d32ad9e
}

#[tokio::test]
#[ignore = "requires disposable isolated PostgreSQL and authority-entry fixture env"]
async fn authority_entry_postgres_contract() {
    let url = required("RMAIL_TEST_MIGRATOR_URL");
    rmail::migration::run(&url)
        .await
        .expect("isolated migrations");
    let mut holder = connect(&url).await;
    let mut observer = connect(&required("RMAIL_TEST_BOOTSTRAP_URL")).await;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut ambient = connect(&tagged(&url, &format!("authority-default-{nonce}"))).await;
    let isolation: String = sqlx::query_scalar("SHOW default_transaction_isolation")
        .fetch_one(&mut ambient)
        .await
        .expect("verify real fixture default isolation");
    assert_eq!(isolation, "serializable");
    ambient
        .close()
        .await
        .expect("close default-isolation probe");
    // The migrator must first block at the common exclusive authority guard.
    shared(&mut holder, true).await;
    let name = format!("authority-cancel-{nonce}");
    let operation_url = tagged(&url, &name);
    let mut future = Box::pin(rmail::migration::run(&operation_url));
    let pid = wait_at_guard(&mut future, &mut observer, &name).await;
    drop(future);
    shared(&mut holder, false).await;
    backend_gone(&mut observer, pid).await;

    // A migrator uses SQLx-owned internal transactions. Its common exclusive
    // guard must still exist while the independent SQLx session lock is pending.
    let database: String = sqlx::query_scalar("SELECT pg_catalog.current_database()")
        .fetch_one(&mut observer)
        .await
        .unwrap();
    let sqlx_lock = sqlx_migration_lock(&database);
    assert_ne!(sqlx_lock, AUTHORITY);
    sqlx::query("SELECT pg_catalog.pg_advisory_lock($1)")
        .bind(sqlx_lock)
        .execute(&mut holder)
        .await
        .unwrap();
    let name = format!("authority-migrate-{nonce}");
    let operation_url = tagged(&url, &name);
    let mut future = Box::pin(rmail::migration::run(&operation_url));
    let observation = async {
        let deadline = Instant::now() + WAIT;
        loop {
            let pid: Option<i32> = sqlx::query_scalar(
                "SELECT a.pid FROM pg_catalog.pg_stat_activity a JOIN pg_catalog.pg_locks l ON l.pid=a.pid
                 WHERE a.application_name=$1 AND a.datname=pg_catalog.current_database()
                 AND l.locktype='advisory' AND l.classid::bigint=$2 AND l.objid::bigint=$3
                 AND l.objsubid=1 AND NOT l.granted")
                .bind(&name).bind(sqlx_lock >> 32).bind(sqlx_lock & 0xffff_ffff)
                .fetch_optional(&mut observer).await.unwrap();
            if let Some(pid) = pid {
                let owned: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks WHERE pid=$1 AND locktype='advisory'
                     AND classid::bigint=$2 AND objid::bigint=$3 AND objsubid=1
                     AND mode='ExclusiveLock' AND granted)")
                    .bind(pid).bind(AUTHORITY >> 32).bind(AUTHORITY & 0xffff_ffff)
                    .fetch_one(&mut observer).await.unwrap();
                assert!(
                    owned,
                    "migration lost common guard after its acquisition statement"
                );
                break pid;
            }
            assert!(
                Instant::now() < deadline,
                "migration did not reach SQLx lock boundary"
            );
            sleep(Duration::from_millis(10)).await;
        }
    };
    let pid = tokio::select! {
        _ = future.as_mut() => panic!("migration bypassed held SQLx maintenance lock"),
        pid = observation => pid,
    };
    drop(future);
    let released: bool = sqlx::query_scalar("SELECT pg_catalog.pg_advisory_unlock($1)")
        .bind(sqlx_lock)
        .fetch_one(&mut holder)
        .await
        .unwrap();
    assert!(released);
    backend_gone(&mut observer, pid).await;
    let result = timeout(WAIT, rmail::migration::run(&url))
        .await
        .expect("migration recovery timeout");
    assert!(
        result.is_ok(),
        "migration failed after cancellation cleanup"
    );
}
