//! Bounded Redis export for the daily statistics counters.
//!
//! This is intentionally a tiny RESP client: one TCP connection per export,
//! `SET key value EX ttl` for each fixed counter, bounded replies and timeouts.
//! There is no vendor Redis, no implicit default target, and no message content.
//! The operation is idempotent; retrying after an error is safe.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use crate::stats::{Counter, StatsSnapshot};

pub const DEFAULT_TTL_DAYS: u32 = 8;
pub const MAX_TTL_DAYS: u32 = 31;
const MAX_LINE_BYTES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedisStatsTarget {
    pub host: String,
    pub port: u16,
}

impl RedisStatsTarget {
    /// Parse `redis://host:port` (bracketed IPv6 supported). No userinfo,
    /// database path, query or fragment is accepted.
    pub fn parse(raw: &str) -> Result<Self, RedisExportError> {
        if raw.len() < 10 || raw.len() > 1024 {
            return Err(RedisExportError::InvalidTarget);
        }
        let rest = raw
            .strip_prefix("redis://")
            .ok_or(RedisExportError::InvalidTarget)?;
        if rest.is_empty()
            || rest.contains('@')
            || rest.contains('/')
            || rest.contains('?')
            || rest.contains('#')
            || rest.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(RedisExportError::InvalidTarget);
        }
        let (host, port) = if let Some(rest) = rest.strip_prefix('[') {
            let (host, tail) = rest
                .split_once(']')
                .ok_or(RedisExportError::InvalidTarget)?;
            let port = tail
                .strip_prefix(':')
                .ok_or(RedisExportError::InvalidTarget)?;
            (host.to_owned(), port)
        } else {
            let (host, port) = rest
                .rsplit_once(':')
                .ok_or(RedisExportError::InvalidTarget)?;
            if host.contains(':') {
                return Err(RedisExportError::InvalidTarget);
            }
            (host.to_owned(), port)
        };
        if host.is_empty() || host.len() > 253 {
            return Err(RedisExportError::InvalidTarget);
        }
        let port: u16 = port.parse().map_err(|_| RedisExportError::InvalidTarget)?;
        if port == 0 {
            return Err(RedisExportError::InvalidTarget);
        }
        Ok(Self { host, port })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedisExportError {
    InvalidTarget,
    InvalidTtl,
    Connect,
    Io,
    Timeout,
    Rejected,
    Protocol,
}

impl std::fmt::Display for RedisExportError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidTarget => "invalid Redis target",
            Self::InvalidTtl => "invalid Redis counter TTL",
            Self::Connect => "Redis connection failed",
            Self::Io => "Redis I/O failed",
            Self::Timeout => "Redis export timed out",
            Self::Rejected => "Redis rejected the counter update",
            Self::Protocol => "Redis response was malformed",
        })
    }
}

impl std::error::Error for RedisExportError {}

pub struct RedisStatsExporter {
    addresses: Vec<SocketAddr>,
    timeout: Duration,
    ttl_days: u32,
}

impl RedisStatsExporter {
    /// Resolve the target once and validate the TTL (1..=31 days).
    pub async fn new(
        target: RedisStatsTarget,
        timeout: Duration,
        ttl_days: u32,
    ) -> Result<Self, RedisExportError> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(RedisExportError::Timeout);
        }
        if !(1..=MAX_TTL_DAYS).contains(&ttl_days) {
            return Err(RedisExportError::InvalidTtl);
        }
        let lookup = timeout_at(
            Instant::now() + timeout,
            tokio::net::lookup_host((target.host.as_str(), target.port)),
        )
        .await
        .map_err(|_| RedisExportError::Timeout)?
        .map_err(|_| RedisExportError::Connect)?;
        let addresses: Vec<SocketAddr> = lookup.collect();
        if addresses.is_empty() {
            return Err(RedisExportError::Connect);
        }
        Ok(Self {
            addresses,
            timeout,
            ttl_days,
        })
    }

    /// Write all fixed counters for `day` with absolute values and a TTL.
    /// Returns the number of keys written.
    pub async fn export_day(
        &self,
        day: u32,
        snapshot: &StatsSnapshot,
    ) -> Result<u32, RedisExportError> {
        let mut stream = self.connect().await?;
        let ttl_seconds = self.ttl_days.saturating_mul(86_400);
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(RedisExportError::Timeout)?;
        let mut written = 0u32;
        for counter in Counter::ALL {
            let key = counter_key(counter, day);
            let value = snapshot.get(counter).to_string();
            let ttl = ttl_seconds.to_string();
            let command = resp_set(&key, &value, &ttl);
            match timeout_at(deadline, stream.write_all(&command)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(RedisExportError::Io),
                Err(_) => return Err(RedisExportError::Timeout),
            }
            match read_reply(&mut stream, deadline).await? {
                Reply::Ok | Reply::Integer => written = written.saturating_add(1),
                Reply::Error => return Err(RedisExportError::Rejected),
            }
        }
        Ok(written)
    }

    async fn connect(&self) -> Result<TcpStream, RedisExportError> {
        for address in &self.addresses {
            let result =
                timeout_at(Instant::now() + self.timeout, TcpStream::connect(address)).await;
            let Ok(Ok(stream)) = result else {
                continue;
            };
            if stream.set_nodelay(true).is_err() {
                return Err(RedisExportError::Io);
            }
            return Ok(stream);
        }
        Err(RedisExportError::Connect)
    }
}

impl std::fmt::Debug for RedisStatsExporter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RedisStatsExporter")
            .field("addresses", &self.addresses)
            .field("timeout", &self.timeout)
            .field("ttl_days", &self.ttl_days)
            .finish()
    }
}

enum Reply {
    Ok,
    Integer,
    Error,
}

async fn read_reply(stream: &mut TcpStream, deadline: Instant) -> Result<Reply, RedisExportError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match timeout_at(deadline, stream.read(&mut byte)).await {
            Ok(Ok(0)) => return Err(RedisExportError::Protocol),
            Ok(Ok(_)) => line.push(byte[0]),
            Ok(Err(_)) => return Err(RedisExportError::Io),
            Err(_) => return Err(RedisExportError::Timeout),
        }
        if line.ends_with(b"\r\n") {
            break;
        }
        if line.len() > MAX_LINE_BYTES {
            return Err(RedisExportError::Protocol);
        }
    }
    let line = std::str::from_utf8(&line).map_err(|_| RedisExportError::Protocol)?;
    let line = line.trim_end_matches("\r\n");
    if line == "+OK" {
        return Ok(Reply::Ok);
    }
    if let Some(rest) = line.strip_prefix('-') {
        if rest.len() > MAX_LINE_BYTES {
            return Err(RedisExportError::Protocol);
        }
        return Ok(Reply::Error);
    }
    if let Some(rest) = line.strip_prefix(':') {
        return rest
            .parse::<i64>()
            .map(|_| Reply::Integer)
            .map_err(|_| RedisExportError::Protocol);
    }
    Err(RedisExportError::Protocol)
}

fn counter_key(counter: Counter, day: u32) -> String {
    format!("rmail:stats:{}:{day}", counter.as_str())
}

fn resp_set(key: &str, value: &str, ttl: &str) -> Vec<u8> {
    let parts = ["SET", key, value, "EX", ttl];
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(format!("*{}\r\n", parts.len()).as_bytes());
    for part in parts {
        out.extend_from_slice(format!("${}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_parser_rejects_ambiguous_forms() {
        assert_eq!(
            RedisStatsTarget::parse("redis://127.0.0.1:6379").unwrap(),
            RedisStatsTarget {
                host: "127.0.0.1".into(),
                port: 6379
            }
        );
        assert_eq!(
            RedisStatsTarget::parse("redis://[::1]:6379").unwrap().host,
            "::1"
        );
        for raw in [
            "",
            "redis://",
            "redis://host",
            "redis://user@host:6379",
            "redis://host:6379/0",
            "redis://host:0",
            "http://host:6379",
            "redis://host:6379?x=1",
        ] {
            assert_eq!(
                RedisStatsTarget::parse(raw),
                Err(RedisExportError::InvalidTarget),
                "{raw}"
            );
        }
    }

    #[test]
    fn resp_set_is_well_formed_and_bounded() {
        let command = resp_set("rmail:stats:delivered:1", "42", "691200");
        let text = String::from_utf8(command).unwrap();
        assert_eq!(
            text,
            "*5\r\n$3\r\nSET\r\n$23\r\nrmail:stats:delivered:1\r\n$2\r\n42\r\n$2\r\nEX\r\n$6\r\n691200\r\n"
        );
    }

    #[tokio::test]
    async fn ttl_and_timeout_are_validated() {
        let target = RedisStatsTarget::parse("redis://127.0.0.1:6379").unwrap();
        assert_eq!(
            RedisStatsExporter::new(target.clone(), Duration::ZERO, 8)
                .await
                .unwrap_err(),
            RedisExportError::Timeout
        );
        assert_eq!(
            RedisStatsExporter::new(target.clone(), Duration::from_secs(1), 0)
                .await
                .unwrap_err(),
            RedisExportError::InvalidTtl
        );
        assert_eq!(
            RedisStatsExporter::new(target, Duration::from_secs(1), 32)
                .await
                .unwrap_err(),
            RedisExportError::InvalidTtl
        );
    }
}
