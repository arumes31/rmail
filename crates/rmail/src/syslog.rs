//! Opt-in syslog emitter with RFC 5424 and RFC 3164 formatting.
//!
//! There is no vendor default: a target must be configured explicitly. UDP and
//! TCP targets are supported; TCP uses newline-delimited frames. Messages are
//! sanitized (no CR/LF/control bytes) and bounded. The emitter is stateless and
//! reconnects per message so a failed target cannot poison later sends.

use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_MESSAGE_BYTES: usize = 1024;
const MAX_TARGET_BYTES: usize = 1024;
const MAX_APP_BYTES: usize = 48;
const MAX_HOST_BYTES: usize = 253;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyslogFormat {
    Rfc5424,
    Rfc3164,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyslogSettings {
    pub format: SyslogFormat,
    pub hostname: String,
    pub app_name: String,
    pub facility: u8,
    pub default_severity: u8,
}

impl SyslogSettings {
    pub fn validate(&self) -> Result<(), SyslogError> {
        if self.hostname.is_empty()
            || self.hostname.len() > MAX_HOST_BYTES
            || self
                .hostname
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
            || self.app_name.is_empty()
            || self.app_name.len() > MAX_APP_BYTES
            || !self
                .app_name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            || self.facility > 23
            || self.default_severity > 7
        {
            return Err(SyslogError::InvalidSettings);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyslogTransport {
    Udp,
    Tcp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyslogTarget {
    pub transport: SyslogTransport,
    pub host: String,
    pub port: u16,
}

impl SyslogTarget {
    pub fn parse(raw: &str) -> Result<Self, SyslogError> {
        if raw.len() < 9 || raw.len() > MAX_TARGET_BYTES {
            return Err(SyslogError::InvalidTarget);
        }
        if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(SyslogError::InvalidTarget);
        }
        let (transport, rest) = if let Some(rest) = raw.strip_prefix("udp://") {
            (SyslogTransport::Udp, rest)
        } else if let Some(rest) = raw.strip_prefix("tcp://") {
            (SyslogTransport::Tcp, rest)
        } else {
            return Err(SyslogError::InvalidTarget);
        };
        if rest.contains('@') || rest.contains('/') || rest.is_empty() {
            return Err(SyslogError::InvalidTarget);
        }
        let (host, port) = if let Some(rest) = rest.strip_prefix('[') {
            let (host, tail) = rest.split_once(']').ok_or(SyslogError::InvalidTarget)?;
            let port = tail.strip_prefix(':').ok_or(SyslogError::InvalidTarget)?;
            (host.to_owned(), port)
        } else {
            let (host, port) = rest.rsplit_once(':').ok_or(SyslogError::InvalidTarget)?;
            if host.contains(':') {
                return Err(SyslogError::InvalidTarget);
            }
            (host.to_owned(), port)
        };
        if host.is_empty()
            || host.len() > MAX_HOST_BYTES
            || host
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
        {
            return Err(SyslogError::InvalidTarget);
        }
        let port: u16 = port.parse().map_err(|_| SyslogError::InvalidTarget)?;
        if port == 0 {
            return Err(SyslogError::InvalidTarget);
        }
        Ok(Self {
            transport,
            host,
            port,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyslogError {
    InvalidTarget,
    InvalidSettings,
    Connect,
    Io,
    Timeout,
    InvalidResponse,
}

impl fmt::Display for SyslogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidTarget => "invalid syslog target",
            Self::InvalidSettings => "invalid syslog settings",
            Self::Connect => "syslog connection failed",
            Self::Io => "syslog send failed",
            Self::Timeout => "syslog send timed out",
            Self::InvalidResponse => "syslog target rejected the message",
        })
    }
}

impl std::error::Error for SyslogError {}

/// Send one datagram/stream per message, resolving the target lazily on each
/// send so rotated container IPs work and startup never blocks on DNS.
pub struct SyslogEmitter {
    target: SyslogTarget,
    settings: SyslogSettings,
    timeout: Duration,
}

impl SyslogEmitter {
    pub async fn new(
        target: SyslogTarget,
        settings: SyslogSettings,
        timeout: Duration,
    ) -> Result<Self, SyslogError> {
        settings.validate()?;
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(SyslogError::InvalidSettings);
        }
        Ok(Self {
            target,
            settings,
            timeout,
        })
    }

    pub fn settings(&self) -> &SyslogSettings {
        &self.settings
    }

    pub async fn send(&self, message: &str) -> Result<(), SyslogError> {
        self.send_with_severity(self.settings.default_severity, message)
            .await
    }

    pub async fn send_with_severity(&self, severity: u8, message: &str) -> Result<(), SyslogError> {
        if severity > 7 {
            return Err(SyslogError::InvalidSettings);
        }
        let payload = match self.settings.format {
            SyslogFormat::Rfc5424 => {
                format_rfc5424(&self.settings, severity, SystemTime::now(), message)
            }
            SyslogFormat::Rfc3164 => {
                format_rfc3164(&self.settings, severity, SystemTime::now(), message)
            }
        };
        self.dispatch(payload.as_bytes()).await
    }

    async fn resolve(&self) -> Result<Vec<SocketAddr>, SyslogError> {
        let lookup = tokio::time::timeout(
            self.timeout,
            tokio::net::lookup_host((self.target.host.as_str(), self.target.port)),
        )
        .await
        .map_err(|_| SyslogError::Timeout)?
        .map_err(|_| SyslogError::Connect)?;
        let addresses: Vec<SocketAddr> = lookup.collect();
        if addresses.is_empty() {
            return Err(SyslogError::Connect);
        }
        Ok(addresses)
    }

    async fn dispatch(&self, payload: &[u8]) -> Result<(), SyslogError> {
        let addresses = self.resolve().await?;
        match self.target.transport {
            SyslogTransport::Udp => {
                let mut last = SyslogError::Io;
                for address in &addresses {
                    let socket = match tokio::net::UdpSocket::bind(udp_bind_addr(address)).await {
                        Ok(socket) => socket,
                        Err(_) => {
                            last = SyslogError::Io;
                            continue;
                        }
                    };
                    match tokio::time::timeout(self.timeout, socket.send_to(payload, address)).await
                    {
                        Ok(Ok(_)) => return Ok(()),
                        Ok(Err(_)) => last = SyslogError::Io,
                        Err(_) => last = SyslogError::Timeout,
                    }
                }
                Err(last)
            }
            SyslogTransport::Tcp => {
                let mut last = SyslogError::Connect;
                for address in &addresses {
                    let connect =
                        tokio::time::timeout(self.timeout, tokio::net::TcpStream::connect(address))
                            .await;
                    let Ok(Ok(mut stream)) = connect else {
                        last = match connect {
                            Err(_) => SyslogError::Timeout,
                            Ok(Err(_)) => SyslogError::Connect,
                            _ => SyslogError::Connect,
                        };
                        continue;
                    };
                    let mut frame = payload.to_vec();
                    frame.push(b'\n');
                    match tokio::time::timeout(self.timeout, async {
                        use tokio::io::AsyncWriteExt;
                        stream.write_all(&frame).await?;
                        stream.flush().await
                    })
                    .await
                    {
                        Ok(Ok(())) => return Ok(()),
                        Ok(Err(_)) => last = SyslogError::Io,
                        Err(_) => last = SyslogError::Timeout,
                    }
                }
                Err(last)
            }
        }
    }
}

impl fmt::Debug for SyslogEmitter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SyslogEmitter")
            .field("transport", &self.target.transport)
            .field("host", &self.target.host)
            .field("port", &self.target.port)
            .field("format", &self.settings.format)
            .field("facility", &self.settings.facility)
            .field("default_severity", &self.settings.default_severity)
            .finish()
    }
}

pub fn format_rfc5424(
    settings: &SyslogSettings,
    severity: u8,
    timestamp: SystemTime,
    message: &str,
) -> String {
    let priority = u16::from(settings.facility) * 8 + u16::from(severity.min(7));
    format!(
        "<{priority}>1 {} {} {} {} - - {}",
        rfc3339(timestamp),
        settings.hostname,
        settings.app_name,
        std::process::id(),
        sanitize(message)
    )
}

pub fn format_rfc3164(
    settings: &SyslogSettings,
    severity: u8,
    timestamp: SystemTime,
    message: &str,
) -> String {
    let priority = u16::from(settings.facility) * 8 + u16::from(severity.min(7));
    format!(
        "<{priority}>{} {} {}[{}]: {}",
        rfc3164_timestamp(timestamp),
        settings.hostname,
        settings.app_name,
        std::process::id(),
        sanitize(message)
    )
}

fn sanitize(message: &str) -> String {
    let mut out = String::with_capacity(message.len().min(MAX_MESSAGE_BYTES));
    for character in message.chars() {
        let character = if character.is_control() {
            ' '
        } else {
            character
        };
        if out.len() + character.len_utf8() > MAX_MESSAGE_BYTES {
            break;
        }
        out.push(character);
    }
    out
}

fn rfc3339(timestamp: SystemTime) -> String {
    let duration = timestamp
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let seconds = duration.as_secs();
    let millis = duration.subsec_millis();
    let days = (seconds / 86_400) as i64;
    let rem = seconds % 86_400;
    let (year, month, day) = crate::util::civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn rfc3164_timestamp(timestamp: SystemTime) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let duration = timestamp
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let seconds = duration.as_secs();
    let days = (seconds / 86_400) as i64;
    let rem = seconds % 86_400;
    let (_, month, day) = crate::util::civil_from_days(days);
    format!(
        "{} {:>2} {:02}:{:02}:{:02}",
        MONTHS[(month - 1) as usize],
        day,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn severity_from_name(name: &str) -> Option<u8> {
    Some(match name {
        "emerg" | "emergency" => 0,
        "alert" => 1,
        "crit" | "critical" => 2,
        "err" | "error" => 3,
        "warning" | "warn" => 4,
        "notice" => 5,
        "info" => 6,
        "debug" => 7,
        _ => return name.parse().ok().filter(|value| *value <= 7),
    })
}

fn facility_from_name(name: &str) -> Option<u8> {
    Some(match name {
        "kern" => 0,
        "user" => 1,
        "mail" => 2,
        "daemon" => 3,
        "auth" => 4,
        "syslog" => 5,
        "lpr" => 6,
        "news" => 7,
        "uucp" => 8,
        "cron" => 9,
        "authpriv" => 10,
        "ftp" => 11,
        "local0" => 16,
        "local1" => 17,
        "local2" => 18,
        "local3" => 19,
        "local4" => 20,
        "local5" => 21,
        "local6" => 22,
        "local7" => 23,
        _ => return name.parse().ok().filter(|value| *value <= 23),
    })
}

/// Build a [`SyslogEmitter`] from `SYSLOG_*` environment variables when
/// `SYSLOG_TARGET` is configured and non-empty.
pub async fn from_env(default_hostname: &str) -> Result<Option<SyslogEmitter>, String> {
    let Some(raw) = std::env::var("SYSLOG_TARGET")
        .ok()
        .filter(|v| !v.trim().is_empty())
    else {
        return Ok(None);
    };
    let target = SyslogTarget::parse(raw.trim()).map_err(|error| error.to_string())?;
    let hostname = std::env::var("SYSLOG_HOSTNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| default_hostname.to_owned());
    let format = match std::env::var("SYSLOG_FORMAT")
        .unwrap_or_else(|_| "rfc5424".into())
        .as_str()
    {
        "rfc5424" | "RFC5424" => SyslogFormat::Rfc5424,
        "rfc3164" | "RFC3164" => SyslogFormat::Rfc3164,
        _ => return Err("SYSLOG_FORMAT must be rfc5424 or rfc3164".into()),
    };
    let facility =
        facility_from_name(&std::env::var("SYSLOG_FACILITY").unwrap_or_else(|_| "local0".into()))
            .ok_or("SYSLOG_FACILITY is invalid")?;
    let severity =
        severity_from_name(&std::env::var("SYSLOG_SEVERITY").unwrap_or_else(|_| "info".into()))
            .ok_or("SYSLOG_SEVERITY is invalid")?;
    let settings = SyslogSettings {
        format,
        hostname,
        app_name: std::env::var("SYSLOG_APP_NAME").unwrap_or_else(|_| "rmail".into()),
        facility,
        default_severity: severity,
    };
    let emitter = SyslogEmitter::new(target, settings, Duration::from_secs(5))
        .await
        .map_err(|error| error.to_string())?;
    Ok(Some(emitter))
}

/// Forward queued log lines to `emitter` until the channel closes or `stop` fires.
pub async fn run_shipper(
    emitter: SyslogEmitter,
    mut rx: tokio::sync::mpsc::Receiver<String>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            line = rx.recv() => {
                let Some(line) = line else { break };
                let _ = emitter.send(&line).await;
            }
        }
    }
}

/// `rmail healthcheck syslog`: require SYSLOG_TARGET and send one test
/// message. No vendor target exists.
pub async fn healthcheck() -> Result<(), String> {
    let emitter = from_env("localhost")
        .await?
        .ok_or("SYSLOG_TARGET is required (udp://host:port or tcp://host:port)")?;
    emitter
        .send("rmail syslog test")
        .await
        .map_err(|error| error.to_string())?;
    println!("syslog: test message sent");
    Ok(())
}

fn udp_bind_addr(address: &SocketAddr) -> &'static str {
    if address.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_bind_addr_matches_target_family() {
        let v4: SocketAddr = "127.0.0.1:514".parse().unwrap();
        let v6: SocketAddr = "[::1]:514".parse().unwrap();
        assert_eq!(udp_bind_addr(&v4), "0.0.0.0:0");
        assert_eq!(udp_bind_addr(&v6), "[::]:0");
    }
}
