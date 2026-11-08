//! Received formatting over actual session observations, not send authority.
use crate::{attachment_primitives::CalendarFields, envelope_address::EnvelopeAddress};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReceivedError {
    InvalidConfiguration,
    InvalidObservation,
    Resource,
    Unavailable,
}

pub(super) struct ReceivedSettings {
    local_host: String,
    local_info: String,
    pub(super) timezone: String,
    pub(super) enabled: bool,
    max_header_bytes: usize,
}
impl ReceivedSettings {
    pub(super) fn new(
        host: &str,
        info: &str,
        timezone: &str,
        enabled: bool,
        max_header_bytes: usize,
    ) -> Result<Self, ReceivedError> {
        if !field(host, 255)
            || !field(info, 512)
            || !field(timezone, 128)
            || !(128..=65_536).contains(&max_header_bytes)
        {
            return Err(ReceivedError::InvalidConfiguration);
        }
        Ok(Self {
            local_host: host.into(),
            local_info: info.into(),
            timezone: timezone.into(),
            enabled,
            max_header_bytes,
        })
    }
}

/// Observed transport fields. No caller-provided value here grants AUTH/relay.
pub(super) struct SessionMetadata {
    pub(super) peer: SocketAddr,
    connection_id: String,
    pub(super) cipher: Option<&'static str>,
}
impl SessionMetadata {
    pub(super) fn accepted(stream: &tokio::net::TcpStream) -> Result<Self, ReceivedError> {
        let peer = stream.peer_addr().map_err(|_| ReceivedError::Unavailable)?;
        let mut random = [0u8; 16];
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut random)
            .map_err(|_| ReceivedError::Resource)?;
        random[6] = (random[6] & 0x0f) | 0x40;
        random[8] = (random[8] & 0x3f) | 0x80;
        let hex: String = random.iter().map(|byte| format!("{byte:02X}")).collect();
        let connection_id = format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        );
        Ok(Self {
            peer,
            connection_id,
            cipher: None,
        })
    }
    pub(super) fn note_tls(
        &mut self,
        connection: &rustls::ServerConnection,
    ) -> Result<(), ReceivedError> {
        let version = connection
            .protocol_version()
            .ok_or(ReceivedError::InvalidObservation)?;
        if !matches!(
            version,
            rustls::ProtocolVersion::TLSv1_2 | rustls::ProtocolVersion::TLSv1_3
        ) {
            return Err(ReceivedError::InvalidObservation);
        }
        let suite = connection
            .negotiated_cipher_suite()
            .ok_or(ReceivedError::InvalidObservation)?
            .suite();
        // rustls names TLS1.3 enum variants with TLS13_; Node standardName uses
        // the actual IANA TLS_ spelling. No configured cipher is substituted.
        self.cipher = Some(match suite {
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => {
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
            }
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => {
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
            }
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => {
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
            }
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => {
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
            }
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => {
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
            }
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
                "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
            }
            _ => return Err(ReceivedError::InvalidObservation),
        });
        Ok(())
    }
    pub(super) fn transaction_id(&self, sequence: u64) -> Result<String, ReceivedError> {
        if sequence == 0 {
            return Err(ReceivedError::InvalidObservation);
        }
        Ok(format!("{}.{sequence}", self.connection_id))
    }
}

pub(super) struct ReceivedObservation<'a> {
    pub(super) greeting: &'a str,
    pub(super) esmtp: bool,
    pub(super) authenticated: bool,
    pub(super) peer_ip: IpAddr,
    pub(super) cipher: Option<&'a str>,
    pub(super) transaction_id: &'a str,
    pub(super) mail: &'a EnvelopeAddress,
    pub(super) calendar: CalendarFields,
}

fn field(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}
fn peer_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(value) => value
            .to_ipv4_mapped()
            .map_or_else(|| value.to_string(), |v4| format!("::ffff:{v4}")),
        other => other.to_string(),
    }
}
pub(super) fn format_received(
    settings: &ReceivedSettings,
    value: ReceivedObservation<'_>,
) -> Result<String, ReceivedError> {
    if !field(value.greeting, 255)
        || !field(value.transaction_id, 80)
        || !value
            .transaction_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        || value.cipher.is_some_and(|cipher| {
            !field(cipher, 128)
                || !cipher
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
    {
        return Err(ReceivedError::InvalidObservation);
    }
    let date = value.calendar;
    let leap = date.year % 4 == 0 && (date.year % 100 != 0 || date.year % 400 == 0);
    let month_days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=9999).contains(&date.year)
        || !(1..=12).contains(&date.month)
        || date.dow > 6
        || date.day == 0
        || date.day > month_days[usize::from(date.month.saturating_sub(1)).min(11)]
        || date.hour > 23
        || date.minute > 59
        || date.second > 59
        || !(-840..=840).contains(&date.offset_minutes)
    {
        return Err(ReceivedError::InvalidObservation);
    }
    let mut smtp = if value.esmtp {
        "ESMTP".to_owned()
    } else {
        "SMTP".to_owned()
    };
    if value.cipher.is_some() {
        smtp.push('S');
    }
    if value.authenticated {
        smtp.push('A');
    }
    let mut text = format!(
        "Received: from {} ([{}])\r\n\tby {} ({}) with {} id {}\r\n\tenvelope-from {}",
        value.greeting,
        peer_ip(value.peer_ip),
        settings.local_host,
        settings.local_info,
        smtp,
        value.transaction_id,
        value.mail.format(false)
    );
    if let Some(cipher) = value.cipher {
        text.push_str("\r\n\ttls ");
        text.push_str(cipher);
    }
    if value.authenticated {
        text.push_str(" (authenticated bits=0)");
    }
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let east = -date.offset_minutes;
    text.push_str(&format!(
        ";\r\n\t{}, {:02} {} {} {:02}:{:02}:{:02} {}{:02}{:02}\r\n",
        DAYS[usize::from(date.dow)],
        date.day,
        MONTHS[usize::from(date.month - 1)],
        date.year,
        date.hour,
        date.minute,
        date.second,
        if east < 0 { '-' } else { '+' },
        east.abs() / 60,
        east.abs() % 60
    ));
    if text.len() > settings.max_header_bytes {
        return Err(ReceivedError::Resource);
    }
    Ok(text)
}
#[cfg(test)]
mod tests;
