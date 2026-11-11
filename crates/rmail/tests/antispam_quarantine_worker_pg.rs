//! PostgreSQL contract for the released-quarantine delivery worker.
//!
//! Run explicitly against a fresh isolated PostgreSQL lab:
//! `RMAIL_TEST_MIGRATOR_URL=... RMAIL_TEST_APP_URL=... cargo test ...`

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use rmail::antispam::quarantine_worker::{DeliveryError, DeliveryLimits, deliver_released};
use sha2::{Digest, Sha256};
use sqlx::{ConnectOptions, Connection, PgConnection, Row, postgres::PgConnectOptions};
use tokio::io::AsyncWrite;
use tokio::time::timeout;

async fn connect(name: &str) -> PgConnection {
    let url = std::env::var(name).unwrap_or_else(|_| panic!("missing {name}"));
    let options = url
        .parse::<PgConnectOptions>()
        .expect("isolated fixture URL syntax")
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .expect("isolated connection timeout")
        .expect("isolated connection failed")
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

async fn sealed_payload(connection: &mut PgConnection, capability: &[u8; 32], body: &[u8]) -> i64 {
    let id: i64 = sqlx::query_scalar("SELECT rmail.queue_payload_begin($1,$2,$3)")
        .bind(&capability[..])
        .bind(65_536_i64)
        .bind(1_i32)
        .fetch_one(&mut *connection)
        .await
        .expect("begin payload");
    let chain: Vec<u8> = sqlx::query_scalar("SELECT rmail.queue_payload_append($1,$2,$3,$4)")
        .bind(id)
        .bind(&capability[..])
        .bind(0_i64)
        .bind(body)
        .fetch_one(&mut *connection)
        .await
        .expect("append payload");
    assert_eq!(chain, next_chain(&initial_chain(), 0, body));
    let sealed: bool = sqlx::query_scalar("SELECT rmail.queue_payload_seal($1,$2,$3,$4,$5,$6)")
        .bind(id)
        .bind(&capability[..])
        .bind(i64::try_from(body.len()).unwrap())
        .bind(1_i32)
        .bind(hash(body))
        .bind(&chain)
        .fetch_one(&mut *connection)
        .await
        .expect("seal payload");
    assert!(sealed);
    id
}

async fn enqueue_and_release(
    app: &mut PgConnection,
    prep: i64,
    capability: &[u8; 32],
    body: &[u8],
    digest: &[u8; 32],
) -> i64 {
    let row = sqlx::query("SELECT * FROM rmail.antispam_quarantine_enqueue($1,$2,$3,$4,$5,$6,$7)")
        .bind(prep)
        .bind(&capability[..])
        .bind(hash(body))
        .bind(&digest[..])
        .bind("spam")
        .bind(false)
        .bind(3600_i32)
        .fetch_one(&mut *app)
        .await
        .expect("enqueue quarantine");
    let job_id: i64 = row.get("job_id");
    let released = sqlx::query("SELECT * FROM rmail.antispam_quarantine_release($1,$2)")
        .bind(job_id)
        .bind(&capability[..])
        .fetch_one(&mut *app)
        .await
        .expect("release quarantine");
    assert_eq!(released.get::<String, _>("job_state"), "released");
    job_id
}

struct FailWriter;

impl AsyncWrite for FailWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::other("sink failed")))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Released messages recorded as `(job_id, bytes)`.
type Delivered = Arc<Mutex<Vec<(i64, Vec<u8>)>>>;

/// One-message sink: records its bytes as a separate message on shutdown.
struct MessageSink {
    buffer: Vec<u8>,
    delivered: Delivered,
    job_id: i64,
}

impl AsyncWrite for MessageSink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.buffer.extend_from_slice(buffer);
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let message = std::mem::take(&mut self.buffer);
        let job_id = self.job_id;
        self.delivered.lock().unwrap().push((job_id, message));
        Poll::Ready(Ok(()))
    }
}

fn message_sinks(
    delivered: &Delivered,
) -> impl FnMut(i64) -> std::future::Ready<io::Result<MessageSink>> {
    let delivered = delivered.clone();
    move |job_id| {
        std::future::ready(Ok(MessageSink {
            buffer: Vec::new(),
            delivered: delivered.clone(),
            job_id,
        }))
    }
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and quarantine service-role env"]
async fn quarantine_delivery_worker_postgres_contract() {
    let migrator_url = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator_url)
        .await
        .expect("migrations");
    let mut owner = connect("RMAIL_TEST_MIGRATOR_URL").await;
    let mut app = connect("RMAIL_TEST_APP_URL").await;

    // The worker functions are migrator-only.
    for signature in [
        "rmail.antispam_quarantine_claim(integer)",
        "rmail.antispam_quarantine_read_chunk(bigint,integer)",
        "rmail.antispam_quarantine_complete(bigint)",
    ] {
        for role in ["rmail_app", "rmail_dovecot"] {
            let allowed: bool =
                sqlx::query_scalar("SELECT has_function_privilege($1,$2,'EXECUTE')")
                    .bind(role)
                    .bind(signature)
                    .fetch_one(&mut owner)
                    .await
                    .unwrap();
            assert!(!allowed, "{role} must not execute {signature}");
        }
    }

    let cap = [0x41u8; 32];
    let body = b"Subject: quarantine delivery\r\n\r\nbody bytes 0123456789";
    let prep = sealed_payload(&mut app, &cap, body).await;
    let job = enqueue_and_release(&mut app, prep, &cap, body, &[0x51u8; 32]).await;
    let cap_second = [0x43u8; 32];
    let body_second = b"Subject: second

other body";
    let prep_second = sealed_payload(&mut app, &cap_second, body_second).await;
    let job_second = enqueue_and_release(
        &mut app,
        prep_second,
        &cap_second,
        body_second,
        &[0x53u8; 32],
    )
    .await;

    // Each released message goes through its own sink, never concatenated.
    let delivered = Arc::new(Mutex::new(Vec::new()));
    let summary = deliver_released(
        &migrator_url,
        message_sinks(&delivered),
        DeliveryLimits::default(),
    )
    .await
    .expect("delivery");
    assert_eq!(summary.jobs_claimed, 2);
    assert_eq!(summary.jobs_delivered, 2);
    assert_eq!(
        summary.bytes_delivered,
        (body.len() + body_second.len()) as u64
    );
    assert!(!summary.more_released);
    let mut delivered = delivered.lock().unwrap().clone();
    delivered.sort();
    let mut expected = vec![(job, body.to_vec()), (job_second, body_second.to_vec())];
    expected.sort();
    assert_eq!(delivered, expected);

    let state: String =
        sqlx::query_scalar("SELECT state FROM rmail.antispam_quarantine_jobs WHERE id=$1")
            .bind(job)
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert_eq!(state, "deleted");
    let chunks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.queue_payload_chunks WHERE preparation_id=$1",
    )
    .bind(prep)
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(chunks, 0);

    // A second pass claims nothing.
    let empty = Arc::new(Mutex::new(Vec::new()));
    let summary = deliver_released(
        &migrator_url,
        message_sinks(&empty),
        DeliveryLimits::default(),
    )
    .await
    .expect("empty delivery");
    assert_eq!(summary.jobs_claimed, 0);
    assert!(empty.lock().unwrap().is_empty());

    // A sink failure rolls back the complete operation; the job stays released
    // and its chunks remain for a retry.
    let cap_fail = [0x42u8; 32];
    let body_fail = b"Subject: retry\r\n\r\nretained";
    let prep_fail = sealed_payload(&mut app, &cap_fail, body_fail).await;
    let job_fail =
        enqueue_and_release(&mut app, prep_fail, &cap_fail, body_fail, &[0x52u8; 32]).await;
    let error = deliver_released(
        &migrator_url,
        |_| std::future::ready(Ok(FailWriter)),
        DeliveryLimits::default(),
    )
    .await
    .expect_err("sink must fail");
    assert_eq!(error, DeliveryError::Io);
    let state: String =
        sqlx::query_scalar("SELECT state FROM rmail.antispam_quarantine_jobs WHERE id=$1")
            .bind(job_fail)
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert_eq!(state, "released");
    let chunks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.queue_payload_chunks WHERE preparation_id=$1",
    )
    .bind(prep_fail)
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(chunks > 0);

    // The app role cannot run the privileged worker.
    let app_url = std::env::var("RMAIL_TEST_APP_URL").expect("app URL");
    let error = deliver_released(
        &app_url,
        |_| std::future::ready(Ok(Vec::<u8>::new())),
        DeliveryLimits::default(),
    )
    .await
    .expect_err("app role must be rejected");
    assert!(
        matches!(
            error,
            DeliveryError::Forbidden
                | DeliveryError::StorageContractMismatch
                | DeliveryError::Database
        ),
        "app role must not run the delivery worker: {error:?}"
    );
}
