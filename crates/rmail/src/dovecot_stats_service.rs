//! Bounded Dovecot stats socket service.
//!
//! Accepts connections on an operator-supplied listener, writes the fixed
//! [`DovecotStats::render`] snapshot, flushes and closes. The protocol is a
//! read-only push: no client input is parsed, no state is mutated and the
//! response size is bounded by the render itself (under 4 KiB).
//!
//! There is no vendor bind address: the caller binds the listener (normally
//! loopback or a private socket path). A real per-service counter feed and the
//! high-performance mode remain separate work.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::dovecot_stats::DovecotStats;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatsServiceLimits {
    pub max_connections: usize,
    pub write_timeout_ms: u64,
}

impl Default for StatsServiceLimits {
    fn default() -> Self {
        Self {
            max_connections: 8,
            write_timeout_ms: 2_000,
        }
    }
}

impl StatsServiceLimits {
    pub fn validate(self) -> Result<(), &'static str> {
        if !(1..=128).contains(&self.max_connections)
            || !(50..=30_000).contains(&self.write_timeout_ms)
        {
            return Err("invalid stats service limits");
        }
        Ok(())
    }
}

/// Serve snapshots until `stop` fires. At most `max_connections` writes run at
/// once; excess connections are closed without a response.
pub async fn serve(
    listener: TcpListener,
    stats: Arc<DovecotStats>,
    limits: StatsServiceLimits,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    limits.validate()?;
    let permits = Arc::new(Semaphore::new(limits.max_connections));
    let timeout = Duration::from_millis(limits.write_timeout_ms);
    let mut clients = tokio::task::JoinSet::new();
    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            joined = clients.join_next(), if !clients.is_empty() => {
                // A panicked session is contained; the listener keeps serving.
                // Panic text may carry session data, so only the event is logged.
                if matches!(joined, Some(Err(_))) {
                    eprintln!("stats client task panicked");
                }
            }
            accepted = listener.accept() => {
                // accept() also reports per-connection network errors and
                // EMFILE; one bad client must not stop the listener.
                let Ok((mut stream, _)) = accepted else {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    // Bounded: refuse excess clients instead of queueing.
                    let _ = stream.shutdown().await;
                    continue;
                };
                let stats = stats.clone();
                clients.spawn(async move {
                    let _permit = permit;
                    let snapshot = stats.render();
                    let _ = tokio::time::timeout(timeout, async {
                        stream.write_all(snapshot.as_bytes()).await?;
                        stream.flush().await?;
                        stream.shutdown().await
                    })
                    .await;
                });
            }
        }
    }
    clients.abort_all();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while clients.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dovecot_stats::Service;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn serves_the_fixed_snapshot_and_closes() {
        let stats = Arc::new(DovecotStats::new());
        stats.connection_opened(Service::Imap);
        stats.increment(Service::Imap, crate::dovecot_stats::Counter::Logins, 1);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            stats,
            StatsServiceLimits::default(),
            stop_rx,
        ));

        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("imap_connections=1\n"), "{text}");
        assert!(text.contains("imap_open=1\n"), "{text}");
        assert!(text.contains("imap_logins=1\n"), "{text}");
        assert!(text.contains("pop3_connections=0\n"), "{text}");
        assert_eq!(text.lines().count(), 36);
        assert!(text.len() < 4096);

        stop_tx.send_replace(true);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn serves_multiple_clients_and_stops_cleanly() {
        let stats = Arc::new(DovecotStats::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            stats,
            StatsServiceLimits::default(),
            stop_rx,
        ));
        for _ in 0..3 {
            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut text = String::new();
            tokio::time::timeout(Duration::from_secs(2), client.read_to_string(&mut text))
                .await
                .unwrap()
                .unwrap();
            assert!(text.contains("sieve_rejected=0\n"), "{text}");
        }
        stop_tx.send_replace(true);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn invalid_limits_are_rejected() {
        let bad = [
            StatsServiceLimits {
                max_connections: 0,
                ..StatsServiceLimits::default()
            },
            StatsServiceLimits {
                max_connections: 129,
                ..StatsServiceLimits::default()
            },
            StatsServiceLimits {
                write_timeout_ms: 0,
                ..StatsServiceLimits::default()
            },
            StatsServiceLimits {
                write_timeout_ms: 30_001,
                ..StatsServiceLimits::default()
            },
        ];
        for limits in bad {
            assert!(limits.validate().is_err(), "{limits:?}");
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(true);
        assert_eq!(
            serve(
                listener,
                Arc::new(DovecotStats::new()),
                StatsServiceLimits {
                    max_connections: 0,
                    ..StatsServiceLimits::default()
                },
                stop_rx
            )
            .await,
            Err("invalid stats service limits")
        );
    }
}
