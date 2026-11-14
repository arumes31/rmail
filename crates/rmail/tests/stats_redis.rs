//! Fake-Redis tests for the bounded daily counter export.

use std::sync::Arc;
use std::time::Duration;

use rmail::stats::{Counter, StatsRegistry};
use rmail::stats_redis::{RedisExportError, RedisStatsExporter, RedisStatsTarget};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::time::timeout;

#[derive(Clone, Debug)]
struct Command {
    key: String,
    value: String,
    ttl: String,
}

async fn read_line(stream: &mut TcpStream) -> String {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = stream.read(&mut byte).await.unwrap();
        if read == 0 {
            break;
        }
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            break;
        }
    }
    String::from_utf8(line).unwrap()
}

async fn read_command(stream: &mut TcpStream) -> Command {
    let header = read_line(stream).await;
    assert_eq!(header, "*5\r\n");
    let mut parts = Vec::new();
    for _ in 0..5 {
        let length = read_line(stream).await;
        let length: usize = length.trim_start_matches('$').trim_end().parse().unwrap();
        let mut body = vec![0u8; length + 2];
        stream.read_exact(&mut body).await.unwrap();
        parts.push(String::from_utf8(body[..length].to_vec()).unwrap());
    }
    assert_eq!(parts[0], "SET");
    assert_eq!(parts[3], "EX");
    Command {
        key: parts[1].clone(),
        value: parts[2].clone(),
        ttl: parts[4].clone(),
    }
}

async fn start_fake_redis(
    replies: Vec<&'static str>,
) -> (u16, tokio::task::JoinHandle<Vec<Command>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let replies: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(replies));
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut commands = Vec::new();
        for index in 0..12 {
            let command = read_command(&mut stream).await;
            commands.push(command);
            let reply = replies
                .lock()
                .await
                .get(index)
                .copied()
                .unwrap_or("+OK\r\n");
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
        commands
    });
    (port, handle)
}

fn snapshot() -> rmail::stats::StatsSnapshot {
    let registry = StatsRegistry::new();
    registry.increment(Counter::Delivered, 5);
    registry.increment(Counter::SmtpMessages, 3);
    registry.increment(Counter::AuthFailure, 2);
    registry.snapshot()
}

#[tokio::test]
async fn exports_all_fixed_counters_with_ttl_and_absolute_values() {
    let (port, server) = start_fake_redis(Vec::new()).await;
    let target = RedisStatsTarget::parse(&format!("redis://127.0.0.1:{port}")).unwrap();
    let exporter = RedisStatsExporter::new(target, Duration::from_secs(2), 8)
        .await
        .unwrap();
    let written = exporter.export_day(123, &snapshot()).await.unwrap();
    assert_eq!(written, 12);

    let commands = timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(commands.len(), 12);
    assert_eq!(commands[0].key, "rmail:stats:smtp_connections:123");
    assert_eq!(commands[0].value, "0");
    assert!(commands.iter().all(|command| command.ttl == "691200"));
    let delivered = commands
        .iter()
        .find(|command| command.key.contains(":delivered:"))
        .unwrap();
    assert_eq!(delivered.value, "5");
    let auth = commands
        .iter()
        .find(|command| command.key.contains(":auth_failure:"))
        .unwrap();
    assert_eq!(auth.value, "2");
    assert!(
        commands
            .iter()
            .all(|command| command.key.starts_with("rmail:stats:"))
    );
}

#[tokio::test]
async fn redis_error_replies_fail_the_export() {
    let (port, server) = start_fake_redis(vec!["-ERR write denied\r\n"]).await;
    let target = RedisStatsTarget::parse(&format!("redis://127.0.0.1:{port}")).unwrap();
    let exporter = RedisStatsExporter::new(target, Duration::from_secs(2), 8)
        .await
        .unwrap();
    assert_eq!(
        exporter.export_day(1, &snapshot()).await.unwrap_err(),
        RedisExportError::Rejected
    );
    let _ = server.await;
}

#[tokio::test]
async fn stalled_redis_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(stream);
    });
    let target = RedisStatsTarget::parse(&format!("redis://127.0.0.1:{port}")).unwrap();
    let exporter = RedisStatsExporter::new(target, Duration::from_millis(150), 8)
        .await
        .unwrap();
    assert_eq!(
        exporter.export_day(1, &snapshot()).await.unwrap_err(),
        RedisExportError::Timeout
    );
    server.abort();
}
