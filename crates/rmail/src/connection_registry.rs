//! Bounded in-process registry of live mail connections.
//!
//! Listeners open one tracked entry per connection and keep the [`TrackedConnection`]
//! guard alive; dropping it removes the entry. `observe` feeds
//! [`crate::connection_diagnostics`] with the current list. The registry stores
//! no message content, credentials or capabilities.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::connection_diagnostics::{
    ConnectionSource, ConnectionState, DiagnosticsError, MAX_CONNECTIONS, MAX_USER_BYTES,
    Observation, Service,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryLimits {
    pub max_connections: usize,
}

impl Default for RegistryLimits {
    fn default() -> Self {
        Self {
            max_connections: 4096,
        }
    }
}

impl RegistryLimits {
    pub fn validate(self) -> Result<(), DiagnosticsError> {
        if !(1..=MAX_CONNECTIONS).contains(&self.max_connections) {
            return Err(DiagnosticsError::InvalidLimits);
        }
        Ok(())
    }
}

struct Entry {
    service: Service,
    peer: IpAddr,
    tls: bool,
    authenticated: Option<String>,
    state: ConnectionState,
    last_activity: u64,
}

pub struct ConnectionRegistry {
    limits: RegistryLimits,
    next: AtomicU64,
    entries: Mutex<BTreeMap<u64, Entry>>,
}

impl ConnectionRegistry {
    pub fn new(limits: RegistryLimits) -> Result<Self, DiagnosticsError> {
        limits.validate()?;
        Ok(Self {
            limits,
            next: AtomicU64::new(1),
            entries: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn limits(&self) -> RegistryLimits {
        self.limits
    }

    /// Track one connection. `None` means the bound is reached; the connection
    /// is served normally but not listed.
    pub fn open(
        self: &Arc<Self>,
        service: Service,
        peer: IpAddr,
        tls: bool,
    ) -> Option<TrackedConnection> {
        let mut entries = self.entries.lock().ok()?;
        if entries.len() >= self.limits.max_connections {
            return None;
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        entries.insert(
            id,
            Entry {
                service,
                peer,
                tls,
                authenticated: None,
                state: ConnectionState::Ready,
                last_activity: unix_seconds(),
            },
        );
        Some(TrackedConnection {
            registry: Arc::clone(self),
            id,
        })
    }

    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .map(|entries| entries.len())
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ConnectionSource for ConnectionRegistry {
    fn observe(&self, max: usize) -> Result<Vec<Observation>, DiagnosticsError> {
        let now = unix_seconds();
        let entries = self.entries.lock().map_err(|_| DiagnosticsError::Source)?;
        if entries.len() > max {
            return Err(DiagnosticsError::TooMany);
        }
        Ok(entries
            .values()
            .map(|entry| Observation {
                service: entry.service,
                peer: entry.peer,
                tls: entry.tls,
                authenticated: entry.authenticated.clone(),
                state: entry.state,
                idle_seconds: now.saturating_sub(entry.last_activity),
            })
            .collect())
    }
}

pub struct TrackedConnection {
    registry: Arc<ConnectionRegistry>,
    id: u64,
}

impl TrackedConnection {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn set_tls(&self, tls: bool) {
        self.update(|entry| entry.tls = tls);
    }

    pub fn set_state(&self, state: ConnectionState) {
        self.update(|entry| entry.state = state);
    }

    /// Ignore names the diagnostics validator would reject.
    pub fn set_user(&self, user: &str) {
        if user.is_empty()
            || user.len() > MAX_USER_BYTES
            || user
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return;
        }
        self.update(|entry| entry.authenticated = Some(user.to_owned()));
    }

    fn update(&self, apply: impl FnOnce(&mut Entry)) {
        let Ok(mut entries) = self.registry.entries.lock() else {
            return;
        };
        if let Some(entry) = entries.get_mut(&self.id) {
            apply(entry);
            entry.last_activity = unix_seconds();
        }
    }
}

impl Drop for TrackedConnection {
    fn drop(&mut self) {
        if let Ok(mut entries) = self.registry.entries.lock() {
            entries.remove(&self.id);
        }
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn registry(max: usize) -> Arc<ConnectionRegistry> {
        Arc::new(
            ConnectionRegistry::new(RegistryLimits {
                max_connections: max,
            })
            .unwrap(),
        )
    }

    #[test]
    fn tracks_updates_and_drops_connections() {
        let registry = registry(2);
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let first = registry.open(Service::Imap, peer, false).unwrap();
        first.set_user("alice@example.test");
        first.set_state(ConnectionState::Transaction);
        first.set_tls(true);
        assert_eq!(registry.len(), 1);
        let observed = registry.observe(2).unwrap();
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].service, Service::Imap);
        assert_eq!(
            observed[0].authenticated.as_deref(),
            Some("alice@example.test")
        );
        assert_eq!(observed[0].state, ConnectionState::Transaction);
        assert!(observed[0].tls);

        let second = registry.open(Service::Lmtp, peer, false).unwrap();
        assert!(registry.open(Service::Smtp, peer, false).is_none());
        drop(second);
        assert_eq!(registry.len(), 1);
        drop(first);
        assert!(registry.is_empty());
    }

    #[test]
    fn invalid_names_and_limits_fail_closed() {
        let registry = registry(1);
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let tracked = registry.open(Service::Imaps, peer, false).unwrap();
        tracked.set_user("has space");
        tracked.set_user("line\nbreak");
        tracked.set_user("");
        assert_eq!(
            registry.observe(1).unwrap()[0].authenticated,
            None,
            "invalid names are ignored"
        );
        assert_eq!(registry.observe(0).unwrap_err(), DiagnosticsError::TooMany);
        assert_eq!(
            ConnectionRegistry::new(RegistryLimits { max_connections: 0 }).err(),
            Some(DiagnosticsError::InvalidLimits)
        );
        assert_eq!(
            ConnectionRegistry::new(RegistryLimits {
                max_connections: MAX_CONNECTIONS + 1
            })
            .err(),
            Some(DiagnosticsError::InvalidLimits)
        );
    }
}
