//! Auto-learn: a user moving mail into Junk trains rspamd as spam, moving it
//! out of Junk (except into Trash) trains it as ham. IMAP sessions only queue
//! the message; one background worker talks to the rspamd controller.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::rspamd::{RspamdClient, RspamdConfig};

/// Queued messages; further moves are dropped while the queue is full.
pub(crate) const QUEUE: usize = 256;
/// Larger messages are skipped: they say little about spam and cost memory.
pub(crate) const MAX_LEARN_BYTES: usize = 2 * 1024 * 1024;
/// Wait before the one retry of a failed learn.
const RETRY_AFTER: Duration = Duration::from_secs(2);

/// Learns dropped on a full queue, and learns that failed after the retry.
pub static DROPPED: AtomicU64 = AtomicU64::new(0);
pub static FAILED: AtomicU64 = AtomicU64::new(0);

/// Count one lost learn; logs the 1st, 2nd, 4th, 8th, ... so a long outage
/// cannot flood the log.
fn lost(counter: &AtomicU64, what: &str) {
    let total = counter.fetch_add(1, Ordering::Relaxed) + 1;
    if total.is_power_of_two() {
        eprintln!("rspamd learn {what} ({total} so far)");
    }
}

struct Learn {
    spam: bool,
    message: Vec<u8>,
}

/// Cheap handle the IMAP sessions use to queue training.
#[derive(Clone, Debug)]
pub struct Learner {
    tx: mpsc::Sender<Learn>,
}

impl Learner {
    /// Queue one message without waiting; a full queue drops it.
    pub fn offer(&self, spam: bool, message: &[u8]) {
        if message.len() <= MAX_LEARN_BYTES {
            let queued = self.tx.try_send(Learn {
                spam,
                message: message.to_vec(),
            });
            if matches!(queued, Err(mpsc::error::TrySendError::Full(_))) {
                lost(&DROPPED, "dropped: queue full");
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        QUEUE - self.tx.capacity()
    }
}

/// `Some(true)` trains spam, `Some(false)` ham, `None` nothing.
pub fn learn_class(from: &str, to: &str) -> Option<bool> {
    let junk = |name: &str| name.eq_ignore_ascii_case("Junk");
    match (junk(from), junk(to)) {
        (false, true) => Some(true),
        (true, false) if !to.eq_ignore_ascii_case("Trash") => Some(false),
        _ => None,
    }
}

/// The background half: sends queued messages to the controller.
pub struct LearnWorker {
    client: RspamdClient,
    password: Option<String>,
    rx: mpsc::Receiver<Learn>,
}

impl LearnWorker {
    pub async fn run(
        mut self,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return Ok(());
                    }
                }
                item = self.rx.recv() => {
                    let Some(item) = item else { return Ok(()) };
                    let password = self.password.as_deref();
                    if self.client.learn(&item.message, item.spam, password).await.is_err() {
                        tokio::time::sleep(RETRY_AFTER).await;
                        if let Err(error) =
                            self.client.learn(&item.message, item.spam, password).await
                        {
                            lost(&FAILED, &format!("failed: {error}"));
                        }
                    }
                }
            }
        }
    }
}

/// The rspamd controller client and password: `RSPAMD_HOST` (unless
/// `DISABLE_RSPAMD`), `RSPAMD_CONTROLLER_PORT` (11334), `RSPAMD_PASSWORD`.
#[allow(clippy::type_complexity)]
pub fn controller_from_lookup(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<(RspamdClient, Option<String>)>, &'static str> {
    let disabled = lookup("DISABLE_RSPAMD").is_some_and(|v| {
        let v = v.trim().to_ascii_lowercase();
        !v.is_empty() && !matches!(v.as_str(), "0" | "false" | "no" | "off")
    });
    let Some(host) = lookup("RSPAMD_HOST") else {
        return Ok(None);
    };
    if disabled {
        return Ok(None);
    }
    let port = lookup("RSPAMD_CONTROLLER_PORT").map_or(Ok(11_334), |v| {
        v.trim()
            .parse()
            .map_err(|_| "invalid RSPAMD_CONTROLLER_PORT")
    })?;
    let client = RspamdClient::new(RspamdConfig {
        host,
        port,
        ..Default::default()
    })
    .map_err(|_| "invalid rspamd controller configuration")?;
    Ok(Some((
        client,
        lookup("RSPAMD_PASSWORD").filter(|v| !v.is_empty()),
    )))
}

/// Enabled with rspamd (`RSPAMD_HOST`, not `DISABLE_RSPAMD`) unless
/// `RSPAMD_LEARN` is falsy. Controller port `RSPAMD_CONTROLLER_PORT`
/// (11334), optional `RSPAMD_PASSWORD`.
pub fn from_lookup(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<(Learner, LearnWorker)>, &'static str> {
    let falsy = |key: &str| {
        lookup(key).is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
        })
    };
    if falsy("RSPAMD_LEARN") {
        return Ok(None);
    }
    let Some((client, password)) = controller_from_lookup(&lookup)? else {
        return Ok(None);
    };
    let (tx, rx) = mpsc::channel(QUEUE);
    Ok(Some((
        Learner { tx },
        LearnWorker {
            client,
            password,
            rx,
        },
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junk_moves_pick_the_class() {
        assert_eq!(learn_class("INBOX", "Junk"), Some(true));
        assert_eq!(learn_class("Archive", "junk"), Some(true));
        assert_eq!(learn_class("Junk", "INBOX"), Some(false));
        assert_eq!(learn_class("Junk", "Trash"), None);
        assert_eq!(learn_class("Junk", "Junk"), None);
        assert_eq!(learn_class("INBOX", "Archive"), None);
    }

    #[test]
    fn config_follows_rspamd() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert!(from_lookup(env(&[])).unwrap().is_none());
        assert!(
            from_lookup(env(&[("RSPAMD_HOST", "rspamd")]))
                .unwrap()
                .is_some()
        );
        assert!(
            from_lookup(env(&[("RSPAMD_HOST", "rspamd"), ("RSPAMD_LEARN", "off")]))
                .unwrap()
                .is_none()
        );
        assert!(
            from_lookup(env(&[("RSPAMD_HOST", "rspamd"), ("DISABLE_RSPAMD", "1")]))
                .unwrap()
                .is_none()
        );
        assert!(
            from_lookup(env(&[
                ("RSPAMD_HOST", "rspamd"),
                ("RSPAMD_CONTROLLER_PORT", "x")
            ]))
            .is_err()
        );
    }

    #[test]
    fn a_full_queue_counts_drops() {
        let (learner, _worker) = from_lookup(|key| (key == "RSPAMD_HOST").then(|| "rspamd".into()))
            .unwrap()
            .unwrap();
        let before = DROPPED.load(Ordering::Relaxed);
        for _ in 0..=QUEUE {
            learner.offer(true, b"x");
        }
        assert!(DROPPED.load(Ordering::Relaxed) > before);
    }

    #[tokio::test]
    async fn a_failed_learn_is_retried_once() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let server = tokio::spawn(async move {
            // First attempt: the connection is closed without a reply.
            drop(listener.accept().await.unwrap());
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.ends_with(b"ham body") {
                let read = stream.read(&mut chunk).await.unwrap();
                assert!(read > 0);
                request.extend_from_slice(&chunk[..read]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n{\"success\":true}")
                .await
                .unwrap();
        });
        let (learner, worker) = from_lookup(|key| match key {
            "RSPAMD_HOST" => Some("127.0.0.1".into()),
            "RSPAMD_CONTROLLER_PORT" => Some(port.clone()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let running = tokio::spawn(worker.run(stop));
        learner.offer(false, b"ham body");
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("retried")
            .unwrap();
        running.abort();
    }

    #[tokio::test]
    async fn worker_posts_to_the_controller() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.ends_with(b"spam body") {
                let read = stream.read(&mut chunk).await.unwrap();
                assert!(read > 0);
                request.extend_from_slice(&chunk[..read]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n{\"success\":true}")
                .await
                .unwrap();
            String::from_utf8(request).unwrap()
        });
        let port = port.to_string();
        let (learner, worker) = from_lookup(|key| match key {
            "RSPAMD_HOST" => Some("127.0.0.1".into()),
            "RSPAMD_CONTROLLER_PORT" => Some(port.clone()),
            "RSPAMD_PASSWORD" => Some("secret".into()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        let (stop_tx, stop) = tokio::sync::watch::channel(false);
        let running = tokio::spawn(worker.run(stop));
        learner.offer(true, b"spam body");
        let request = server.await.unwrap();
        assert!(request.starts_with("POST /learnspam HTTP/1.1\r\n"));
        assert!(request.contains("\r\nPassword: secret\r\n"));
        stop_tx.send(true).unwrap();
        running.await.unwrap().unwrap();
    }
}
