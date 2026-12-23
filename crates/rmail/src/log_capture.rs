//! Log viewer: the service's stderr is copied into a bounded in-memory ring
//! (still written to the real stderr, so `docker logs` is unchanged) and
//! shown in the admin center.
//!
//! ```text
//! GET /api/v1/admin/logs?q=<text>&limit=<n>   newest first
//! ```
//!
//! shortcut: memory only (last 5000 lines since start); ship stderr to a
//! log system or `SYSLOG_TARGET` for history. Capture is Linux-only.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;

const MAX_LINES: usize = 5000;
const MAX_LINE: usize = 2000;

#[derive(Default)]
pub struct LogRing {
    lines: Mutex<VecDeque<(u64, String)>>,
    syslog: std::sync::OnceLock<tokio::sync::mpsc::Sender<String>>,
}

impl LogRing {
    /// Attach a bounded shipper for live `SYSLOG_TARGET` forwarding (drops on backpressure).
    pub fn set_syslog(&self, tx: tokio::sync::mpsc::Sender<String>) {
        let _ = self.syslog.set(tx);
    }

    pub fn push(&self, line: &str) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let line: String = line
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .take(MAX_LINE)
            .collect();
        if line.trim().is_empty() {
            return;
        }
        if let Some(tx) = self.syslog.get() {
            let _ = tx.try_send(line.clone());
        }
        if let Ok(mut lines) = self.lines.lock() {
            if lines.len() >= MAX_LINES {
                lines.pop_front();
            }
            lines.push_back((now, line));
        }
    }

    /// Newest first, lines containing `query` (case-insensitive).
    pub fn search(&self, query: &str, limit: usize) -> Vec<(u64, String)> {
        let query = query.to_lowercase();
        self.lines
            .lock()
            .map(|lines| {
                lines
                    .iter()
                    .rev()
                    .filter(|(_, l)| query.is_empty() || l.to_lowercase().contains(&query))
                    .take(limit)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn router(self: Arc<Self>, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Router {
        Router::new()
            .route("/api/v1/admin/logs", get(show))
            .with_state((self, authorizer))
    }
}

#[cfg(target_os = "linux")]
static CAPTURE: Mutex<Option<(std::os::fd::OwnedFd, std::thread::JoinHandle<()>)>> =
    Mutex::new(None);

/// Route this process's stderr through `ring`. Call once at startup.
#[cfg(target_os = "linux")]
pub fn install(ring: Arc<LogRing>) -> std::io::Result<()> {
    use std::io::{BufRead, Write};
    use std::os::fd::AsFd;
    let (reader, writer) = rustix::pipe::pipe()?;
    let original = rustix::io::dup(std::io::stderr().as_fd())?;
    let restore = rustix::io::dup(&original)?;
    rustix::stdio::dup2_stderr(&writer)?;
    drop(writer);
    let handle = std::thread::Builder::new()
        .name("log-capture".into())
        .spawn(move || {
            let mut out = std::fs::File::from(original);
            let mut input = std::io::BufReader::new(std::fs::File::from(reader));
            let mut buffer = Vec::new();
            loop {
                buffer.clear();
                match input.read_until(b'\n', &mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let _ = out.write_all(&buffer);
                        ring.push(String::from_utf8_lossy(&buffer).trim_end());
                    }
                }
            }
        })?;
    if let Ok(mut capture) = CAPTURE.lock() {
        *capture = Some((restore, handle));
    }
    Ok(())
}

/// Put the real stderr back and wait until every captured line is written,
/// so messages printed just before exit are not lost.
#[cfg(target_os = "linux")]
pub fn finish() {
    let taken = CAPTURE.lock().ok().and_then(|mut c| c.take());
    if let Some((restore, handle)) = taken
        && rustix::stdio::dup2_stderr(&restore).is_ok()
    {
        // The pipe's last writer is gone now, so the copier drains and stops;
        // a child process still holding it must not block exit for long.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while !handle.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn install(_ring: Arc<LogRing>) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn finish() {}

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    limit: Option<usize>,
}

async fn show(
    State((ring, authorizer)): State<(Arc<LogRing>, Arc<dyn AdminAuthorizer + Send + Sync>)>,
    headers: HeaderMap,
    Query(query): Query<LogQuery>,
) -> Response {
    if !authorizer.authorize(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    let lines: Vec<serde_json::Value> = ring
        .search(&query.q, query.limit.unwrap_or(500).clamp(1, MAX_LINES))
        .into_iter()
        .map(|(at, line)| json!({ "at": at, "line": line }))
        .collect();
    Json(json!({ "lines": lines })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_is_bounded_cleaned_and_searchable() {
        let ring = LogRing::default();
        for i in 0..MAX_LINES + 10 {
            ring.push(&format!("imap login failure user=u{i}\x1b[31m"));
        }
        ring.push("   ");
        let all = ring.search("", MAX_LINES * 2);
        assert_eq!(all.len(), MAX_LINES);
        assert!(
            all[0].1.ends_with(&format!("u{}[31m", MAX_LINES + 9)),
            "{}",
            all[0].1
        );
        assert_eq!(ring.search("USER=U5009", 10).len(), 1);
        assert!(ring.search("u3 ", 10).is_empty());
    }
}
