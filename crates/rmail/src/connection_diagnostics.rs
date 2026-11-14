//! Bounded connection diagnostics for the admin surface.
//!
//! A caller supplies observations through [`ConnectionSource`] (for example a
//! listener registry or an OS socket inventory). This module validates, bounds
//! and orders them, derives per-service counters and renders deterministic log
//! lines. It performs no I/O, no reverse lookup and no shell command; peer
//! values are already parsed [`IpAddr`]s, so no text can inject a field.
//!
//! Message content, credentials and capabilities never appear here.

use std::fmt;
use std::net::IpAddr;

pub const MAX_CONNECTIONS: usize = 4096;
pub const MAX_USER_BYTES: usize = 320;
pub const MAX_IDLE_SECONDS: u64 = 7 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Service {
    Smtp,
    Submission,
    Imap,
    Imaps,
    Pop3,
    Pop3s,
    Lmtp,
    Sieve,
}

impl Service {
    pub const ALL: [Self; 8] = [
        Self::Smtp,
        Self::Submission,
        Self::Imap,
        Self::Imaps,
        Self::Pop3,
        Self::Pop3s,
        Self::Lmtp,
        Self::Sieve,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Submission => "submission",
            Self::Imap => "imap",
            Self::Imaps => "imaps",
            Self::Pop3 => "pop3",
            Self::Pop3s => "pop3s",
            Self::Lmtp => "lmtp",
            Self::Sieve => "sieve",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|service| service.as_str() == value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    Greeting,
    Ready,
    Transaction,
    Closing,
}

impl ConnectionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Greeting => "greeting",
            Self::Ready => "ready",
            Self::Transaction => "transaction",
            Self::Closing => "closing",
        }
    }
}

/// One bounded observation. `authenticated` is the verified login name, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub service: Service,
    pub peer: IpAddr,
    pub tls: bool,
    pub authenticated: Option<String>,
    pub state: ConnectionState,
    pub idle_seconds: u64,
}

/// The seam a listener registry or socket inventory implements.
pub trait ConnectionSource {
    fn observe(&self, max: usize) -> Result<Vec<Observation>, DiagnosticsError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_connections: usize,
    pub max_idle_seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            max_idle_seconds: 60 * 60,
        }
    }
}

impl Limits {
    pub fn validate(self) -> Result<(), DiagnosticsError> {
        if !(1..=MAX_CONNECTIONS).contains(&self.max_connections)
            || self.max_idle_seconds > MAX_IDLE_SECONDS
        {
            return Err(DiagnosticsError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceSummary {
    pub total: usize,
    pub tls: usize,
    pub authenticated: usize,
    pub unauthenticated: usize,
    pub oldest_idle_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostics {
    pub connections: Vec<Observation>,
    pub summaries: Vec<(Service, ServiceSummary)>,
}

impl Diagnostics {
    pub fn summary(&self, service: Service) -> ServiceSummary {
        self.summaries
            .iter()
            .find(|(known, _)| *known == service)
            .map(|(_, summary)| *summary)
            .unwrap_or_default()
    }

    /// One deterministic line per connection, bounded and free of message data.
    pub fn render_log(&self) -> String {
        let mut out = String::with_capacity(self.connections.len() * 80);
        for connection in &self.connections {
            out.push_str(&format!(
                "service={} peer={} tls={} user={} state={} idle={}s\n",
                connection.service.as_str(),
                connection.peer,
                if connection.tls { "yes" } else { "no" },
                connection.authenticated.as_deref().unwrap_or("-"),
                connection.state.as_str(),
                connection.idle_seconds
            ));
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticsError {
    InvalidLimits,
    TooMany,
    InvalidObservation,
    Source,
}

impl fmt::Display for DiagnosticsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid connection diagnostics limits",
            Self::TooMany => "connection source exceeds its bound",
            Self::InvalidObservation => "invalid connection observation",
            Self::Source => "connection source failed",
        })
    }
}

impl std::error::Error for DiagnosticsError {}

/// Collect, validate and summarize one snapshot.
pub fn collect(
    source: &impl ConnectionSource,
    limits: Limits,
) -> Result<Diagnostics, DiagnosticsError> {
    limits.validate()?;
    let mut connections = source.observe(limits.max_connections)?;
    if connections.len() > limits.max_connections {
        return Err(DiagnosticsError::TooMany);
    }
    for observation in &connections {
        if observation.idle_seconds > limits.max_idle_seconds
            || observation.authenticated.as_deref().is_some_and(|user| {
                user.is_empty()
                    || user.len() > MAX_USER_BYTES
                    || user
                        .chars()
                        .any(|character| character.is_control() || character.is_whitespace())
            })
        {
            return Err(DiagnosticsError::InvalidObservation);
        }
    }
    connections.sort_by(|left, right| {
        left.service
            .cmp(&right.service)
            .then(left.peer.cmp(&right.peer))
            .then(right.idle_seconds.cmp(&left.idle_seconds))
    });
    let mut summaries = Vec::with_capacity(Service::ALL.len());
    for service in Service::ALL {
        let mut summary = ServiceSummary::default();
        for connection in connections
            .iter()
            .filter(|connection| connection.service == service)
        {
            summary.total += 1;
            if connection.tls {
                summary.tls += 1;
            }
            if connection.authenticated.is_some() {
                summary.authenticated += 1;
            } else {
                summary.unauthenticated += 1;
            }
            summary.oldest_idle_seconds = summary.oldest_idle_seconds.max(connection.idle_seconds);
        }
        summaries.push((service, summary));
    }
    Ok(Diagnostics {
        connections,
        summaries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    struct Fake(Vec<Observation>, bool);

    impl ConnectionSource for Fake {
        fn observe(&self, _max: usize) -> Result<Vec<Observation>, DiagnosticsError> {
            if self.1 {
                return Err(DiagnosticsError::Source);
            }
            Ok(self.0.clone())
        }
    }

    fn observation(service: Service, peer: [u8; 4], idle: u64) -> Observation {
        Observation {
            service,
            peer: IpAddr::V4(Ipv4Addr::from(peer)),
            tls: service == Service::Imaps,
            authenticated: Some("alice@example.test".into()),
            state: ConnectionState::Ready,
            idle_seconds: idle,
        }
    }

    #[test]
    fn collects_sorts_and_summarizes_per_service() {
        let source = Fake(
            vec![
                observation(Service::Imaps, [192, 0, 2, 2], 5),
                observation(Service::Smtp, [192, 0, 2, 3], 40),
                observation(Service::Imaps, [192, 0, 2, 1], 9),
                Observation {
                    authenticated: None,
                    state: ConnectionState::Greeting,
                    ..observation(Service::Smtp, [192, 0, 2, 4], 1)
                },
            ],
            false,
        );
        let diagnostics = collect(&source, Limits::default()).unwrap();
        assert_eq!(diagnostics.connections.len(), 4);
        assert_eq!(
            diagnostics
                .connections
                .iter()
                .map(|connection| connection.peer.to_string())
                .collect::<Vec<_>>(),
            vec!["192.0.2.3", "192.0.2.4", "192.0.2.1", "192.0.2.2"]
        );
        let smtp = diagnostics.summary(Service::Smtp);
        assert_eq!(smtp.total, 2);
        assert_eq!(smtp.tls, 0);
        assert_eq!(smtp.authenticated, 1);
        assert_eq!(smtp.unauthenticated, 1);
        assert_eq!(smtp.oldest_idle_seconds, 40);
        let imaps = diagnostics.summary(Service::Imaps);
        assert_eq!(imaps.total, 2);
        assert_eq!(imaps.tls, 2);
        assert_eq!(imaps.oldest_idle_seconds, 9);
        assert_eq!(
            diagnostics.summary(Service::Lmtp),
            ServiceSummary::default()
        );
        assert_eq!(diagnostics.summaries.len(), Service::ALL.len());
        let log = diagnostics.render_log();
        assert!(log.contains("service=smtp peer=192.0.2.3 tls=no user=alice@example.test"));
        assert!(log.contains("user=- state=greeting"));
        assert!(log.lines().all(|line| line.len() < 200));
    }

    #[test]
    fn ipv6_peers_and_states_render_without_injection() {
        let source = Fake(
            vec![Observation {
                service: Service::Submission,
                peer: IpAddr::V6(Ipv6Addr::LOCALHOST),
                tls: true,
                authenticated: None,
                state: ConnectionState::Transaction,
                idle_seconds: 0,
            }],
            false,
        );
        let diagnostics = collect(&source, Limits::default()).unwrap();
        let log = diagnostics.render_log();
        assert!(log.contains("peer=::1"));
        assert!(log.contains("state=transaction"));
        assert!(log.contains("tls=yes"));
        assert!(!log.contains('\r'));
    }

    #[test]
    fn bounds_and_invalid_observations_fail_closed() {
        for limits in [
            Limits {
                max_connections: 0,
                ..Limits::default()
            },
            Limits {
                max_connections: MAX_CONNECTIONS + 1,
                ..Limits::default()
            },
            Limits {
                max_idle_seconds: MAX_IDLE_SECONDS + 1,
                ..Limits::default()
            },
        ] {
            assert_eq!(
                collect(&Fake(Vec::new(), false), limits),
                Err(DiagnosticsError::InvalidLimits)
            );
        }

        let source = Fake(vec![observation(Service::Smtp, [192, 0, 2, 1], 10)], false);
        assert_eq!(
            collect(
                &source,
                Limits {
                    max_idle_seconds: 9,
                    ..Limits::default()
                }
            ),
            Err(DiagnosticsError::InvalidObservation)
        );

        for user in [
            "",
            "has space",
            "line\nbreak",
            &"x".repeat(MAX_USER_BYTES + 1),
        ] {
            let source = Fake(
                vec![Observation {
                    authenticated: Some(user.into()),
                    ..observation(Service::Smtp, [192, 0, 2, 1], 1)
                }],
                false,
            );
            assert_eq!(
                collect(&source, Limits::default()),
                Err(DiagnosticsError::InvalidObservation),
                "{user:?}"
            );
        }

        let too_many = Fake(
            (0..3)
                .map(|index| observation(Service::Smtp, [192, 0, 2, index as u8], 1))
                .collect(),
            false,
        );
        assert_eq!(
            collect(
                &too_many,
                Limits {
                    max_connections: 2,
                    ..Limits::default()
                }
            ),
            Err(DiagnosticsError::TooMany)
        );

        assert_eq!(
            collect(&Fake(Vec::new(), true), Limits::default()),
            Err(DiagnosticsError::Source)
        );
    }

    #[test]
    fn service_names_round_trip() {
        for service in Service::ALL {
            assert_eq!(Service::parse(service.as_str()), Some(service));
        }
        assert_eq!(Service::parse("SMTP"), None);
        assert_eq!(Service::parse("unknown"), None);
        for state in [
            ConnectionState::Greeting,
            ConnectionState::Ready,
            ConnectionState::Transaction,
            ConnectionState::Closing,
        ] {
            assert!(!state.as_str().is_empty());
        }
    }
}
