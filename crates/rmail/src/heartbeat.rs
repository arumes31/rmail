//! Optional operator-configured heartbeat.
//!
//! There is no vendor default: the loop only starts when `HEARTBEAT_URL` is
//! configured. One bounded `GET` is sent per interval. Redirects are rejected
//! (a 3xx is a failure), response headers/bodies are capped, and the URL is
//! never logged because it commonly contains a private token.
//!
//! HTTP and HTTPS are supported. HTTPS verifies the public webpki roots for the
//! production loop; [`probe`] accepts an explicit root store so tests can use a
//! private CA.

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;
use url::Url;

const MAX_URL_BYTES: usize = 2048;
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_RESPONSE_DRAIN: usize = 4 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct HeartbeatLimits {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl Default for HeartbeatLimits {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
        }
    }
}

impl HeartbeatLimits {
    pub fn validate(self) -> Result<(), HeartbeatError> {
        if self.connect_timeout.is_zero()
            || self.connect_timeout > Duration::from_secs(30)
            || self.request_timeout.is_zero()
            || self.request_timeout > Duration::from_secs(60)
        {
            return Err(HeartbeatError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeartbeatScheme {
    Http,
    Https,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeartbeatEndpoint {
    scheme: HeartbeatScheme,
    host: String,
    port: u16,
    path: String,
}

impl HeartbeatEndpoint {
    pub fn parse(raw: &str) -> Result<Self, HeartbeatError> {
        if raw.len() < 8 || raw.len() > MAX_URL_BYTES {
            return Err(HeartbeatError::InvalidEndpoint);
        }
        // WHATWG parsing repairs `http:///host` into `http://host/`; require an explicit authority.
        let authority = raw.split_once("://").map(|(_, rest)| rest);
        if !authority.is_some_and(|rest| !rest.starts_with(['/', '\\'])) {
            return Err(HeartbeatError::InvalidEndpoint);
        }
        let url = Url::parse(raw).map_err(|_| HeartbeatError::InvalidEndpoint)?;
        let scheme = match url.scheme() {
            "http" => HeartbeatScheme::Http,
            "https" => HeartbeatScheme::Https,
            _ => return Err(HeartbeatError::InvalidEndpoint),
        };
        if !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.cannot_be_a_base()
        {
            return Err(HeartbeatError::InvalidEndpoint);
        }
        let host = url
            .host_str()
            .filter(|host| !host.is_empty() && host.len() <= 253)
            .ok_or(HeartbeatError::InvalidEndpoint)?
            .to_owned();
        if host
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
        {
            return Err(HeartbeatError::InvalidEndpoint);
        }
        let port = url
            .port_or_known_default()
            .ok_or(HeartbeatError::InvalidEndpoint)?;
        let mut path = url.path().to_owned();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        if path.len() > MAX_URL_BYTES {
            return Err(HeartbeatError::InvalidEndpoint);
        }
        Ok(Self {
            scheme,
            host,
            port,
            path,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn path(&self) -> &str {
        &self.path
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeartbeatError {
    InvalidEndpoint,
    InvalidLimits,
    Connect,
    Tls,
    Timeout,
    Io,
    Protocol,
    TooLarge,
    Status(u16),
}

impl std::fmt::Display for HeartbeatError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidEndpoint => formatter.write_str("invalid heartbeat endpoint"),
            Self::InvalidLimits => formatter.write_str("invalid heartbeat limits"),
            Self::Connect => formatter.write_str("heartbeat connection failed"),
            Self::Tls => formatter.write_str("heartbeat TLS failed"),
            Self::Timeout => formatter.write_str("heartbeat timed out"),
            Self::Io => formatter.write_str("heartbeat I/O failed"),
            Self::Protocol => formatter.write_str("heartbeat response malformed"),
            Self::TooLarge => formatter.write_str("heartbeat response exceeded its limit"),
            Self::Status(status) => write!(formatter, "heartbeat status {status}"),
        }
    }
}

impl std::error::Error for HeartbeatError {}

/// Send one bounded heartbeat request and return the 2xx status.
pub async fn probe(
    endpoint: &HeartbeatEndpoint,
    roots: &RootCertStore,
    limits: HeartbeatLimits,
) -> Result<u16, HeartbeatError> {
    limits.validate()?;
    let deadline = Instant::now()
        .checked_add(limits.request_timeout)
        .ok_or(HeartbeatError::InvalidLimits)?;
    let connect_deadline = Instant::now()
        .checked_add(limits.connect_timeout)
        .ok_or(HeartbeatError::InvalidLimits)?
        .min(deadline);

    let tcp = match timeout_at(
        connect_deadline,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => return Err(HeartbeatError::Connect),
        Err(_) => return Err(HeartbeatError::Timeout),
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rmail/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        endpoint.path,
        host_header(endpoint),
        env!("CARGO_PKG_VERSION")
    );

    match endpoint.scheme {
        HeartbeatScheme::Http => {
            let mut stream = tcp;
            exchange(&mut stream, &request, deadline).await
        }
        HeartbeatScheme::Https => {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|_| HeartbeatError::Tls)?
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(config));
            let name = ServerName::try_from(endpoint.host.clone())
                .map_err(|_| HeartbeatError::InvalidEndpoint)?;
            let mut stream = match timeout_at(deadline, connector.connect(name, tcp)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) => return Err(HeartbeatError::Tls),
                Err(_) => return Err(HeartbeatError::Timeout),
            };
            exchange(&mut stream, &request, deadline).await
        }
    }
}

async fn exchange<S>(
    stream: &mut S,
    request: &str,
    deadline: Instant,
) -> Result<u16, HeartbeatError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    match timeout_at(deadline, stream.write_all(request.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return Err(HeartbeatError::Io),
        Err(_) => return Err(HeartbeatError::Timeout),
    }
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match timeout_at(deadline, stream.read(&mut byte)).await {
            Ok(Ok(0)) => return Err(HeartbeatError::Protocol),
            Ok(Ok(_)) => head.push(byte[0]),
            Ok(Err(_)) => return Err(HeartbeatError::Io),
            Err(_) => return Err(HeartbeatError::Timeout),
        }
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > MAX_HEADER_BYTES {
            return Err(HeartbeatError::TooLarge);
        }
    }
    let head = std::str::from_utf8(&head).map_err(|_| HeartbeatError::Protocol)?;
    let status_line = head.lines().next().ok_or(HeartbeatError::Protocol)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or(HeartbeatError::Protocol)?;
    if !version.starts_with("HTTP/1.") {
        return Err(HeartbeatError::Protocol);
    }
    let status = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or(HeartbeatError::Protocol)?;
    if !(200..=299).contains(&status) {
        return Err(HeartbeatError::Status(status));
    }
    // Drain at most a small body so the peer can close cleanly.
    let mut drained = 0usize;
    let mut buffer = [0u8; 1024];
    loop {
        match timeout_at(deadline, stream.read(&mut buffer)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => {
                drained = drained.saturating_add(read);
                if drained > MAX_RESPONSE_DRAIN {
                    return Err(HeartbeatError::TooLarge);
                }
            }
            Ok(Err(_)) => break,
            Err(_) => return Err(HeartbeatError::Timeout),
        }
    }
    Ok(status)
}

fn host_header(endpoint: &HeartbeatEndpoint) -> String {
    let default_port = match endpoint.scheme {
        HeartbeatScheme::Http => 80,
        HeartbeatScheme::Https => 443,
    };
    let host = if endpoint.host.contains(':') && !endpoint.host.starts_with('[') {
        format!("[{}]", endpoint.host)
    } else {
        endpoint.host.clone()
    };
    if endpoint.port == default_port {
        host
    } else {
        format!("{host}:{}", endpoint.port)
    }
}

fn public_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// Run the heartbeat until `stop` fires. No URL is logged.
pub async fn run(
    url: String,
    interval: Duration,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    if interval < Duration::from_secs(10) || interval > Duration::from_secs(86_400) {
        return Err("invalid heartbeat interval");
    }
    let endpoint = HeartbeatEndpoint::parse(&url).map_err(|_| "invalid heartbeat endpoint")?;
    let roots = public_roots();
    let limits = HeartbeatLimits::default();
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        match probe(&endpoint, &roots, limits).await {
            Ok(_) => {}
            Err(error) => eprintln!("heartbeat failed: {error}"),
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_requires_http_scheme_and_no_userinfo_or_fragment() {
        for raw in [
            "",
            "ftp://example.test/ping",
            "http://user:pass@example.test/ping",
            "http://example.test/ping#fragment",
            "http:///missing-host",
            "not a url",
        ] {
            assert_eq!(
                HeartbeatEndpoint::parse(raw),
                Err(HeartbeatError::InvalidEndpoint),
                "{raw}"
            );
        }
        let endpoint = HeartbeatEndpoint::parse("https://example.test/ping/abc?token=1").unwrap();
        assert_eq!(endpoint.host(), "example.test");
        assert_eq!(endpoint.path(), "/ping/abc?token=1");
    }

    #[test]
    fn limits_are_bounded() {
        assert!(HeartbeatLimits::default().validate().is_ok());
        for limits in [
            HeartbeatLimits {
                connect_timeout: Duration::ZERO,
                ..HeartbeatLimits::default()
            },
            HeartbeatLimits {
                connect_timeout: Duration::from_secs(31),
                ..HeartbeatLimits::default()
            },
            HeartbeatLimits {
                request_timeout: Duration::ZERO,
                ..HeartbeatLimits::default()
            },
            HeartbeatLimits {
                request_timeout: Duration::from_secs(61),
                ..HeartbeatLimits::default()
            },
        ] {
            assert_eq!(limits.validate(), Err(HeartbeatError::InvalidLimits));
        }
    }
}
