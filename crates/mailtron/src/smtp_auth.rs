//! SMTP password proof is distinct from permission to relay or send as an address.
use crate::password_verify::{PasswordError, prepare_sha512};
use sqlx::{ConnectOptions, Connection, PgConnection, Row, postgres::PgConnectOptions};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct SmtpAuthPolicy {
    pub default_domain: Option<String>,
    pub max_inflight: usize,
    pub max_candidates: usize,
    pub max_password_bytes: usize,
    pub max_rounds_total: u32,
    pub total_timeout: Duration,
}
impl Default for SmtpAuthPolicy {
    fn default() -> Self {
        Self {
            default_domain: None,
            max_inflight: 4,
            max_candidates: 32,
            max_password_bytes: 256,
            max_rounds_total: 1_000_000,
            total_timeout: Duration::from_secs(5),
        }
    }
}

/// A password proof against a database snapshot, not a session or relay grant.
/// Deliberately does not expose account identifiers through Debug/Serialize.
pub enum SmtpPasswordCheck {
    Rejected,
    PasswordVerified {
        address: String,
        disabled: Option<bool>,
        generation_id: i64,
        user_revision: i64,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpAuthError {
    InvalidInput,
    InvalidConfiguration,
    Unavailable,
    Timeout,
    Busy,
    LimitExceeded,
    UnsupportedCredential,
}

#[derive(Clone)]
pub struct SmtpAuthenticator {
    options: PgConnectOptions,
    policy: SmtpAuthPolicy,
    permits: Arc<Semaphore>,
}
impl SmtpAuthenticator {
    /// Clone one configured backend for the service. New instances have
    /// independent limits and must not be created per incoming request.
    pub fn new(database_url: &str, policy: SmtpAuthPolicy) -> Result<Self, SmtpAuthError> {
        if !(1..=64).contains(&policy.max_inflight)
            || !(1..=256).contains(&policy.max_candidates)
            || !(1..=1024).contains(&policy.max_password_bytes)
            || !(1000..=1_000_000).contains(&policy.max_rounds_total)
            || policy.total_timeout.is_zero()
            || policy.total_timeout > Duration::from_secs(30)
            || policy.default_domain.as_ref().is_some_and(|d| {
                d.is_empty()
                    || d.len() > 253
                    || d.chars()
                        .any(|c| c.is_control() || c.is_whitespace() || c == '@')
            })
        {
            return Err(SmtpAuthError::InvalidConfiguration);
        }
        let options = database_url
            .parse::<PgConnectOptions>()
            .map_err(|_| SmtpAuthError::InvalidConfiguration)?
            .options([(
                "statement_timeout",
                policy.total_timeout.as_millis().max(1).to_string(),
            )])
            .disable_statement_logging();
        let permits = Arc::new(Semaphore::new(policy.max_inflight));
        Ok(Self {
            options,
            policy,
            permits,
        })
    }
    pub async fn authenticate(
        &self,
        login: &str,
        password: &[u8],
    ) -> Result<SmtpPasswordCheck, SmtpAuthError> {
        let deadline = Instant::now() + self.policy.total_timeout;
        if login.is_empty() || login.len() > 320 || login.bytes().any(|b| b.is_ascii_control()) {
            return Err(SmtpAuthError::InvalidInput);
        }
        if password.len() > self.policy.max_password_bytes {
            return Err(SmtpAuthError::LimitExceeded);
        }
        let address = if !login.contains('@') {
            match &self.policy.default_domain {
                Some(domain) => format!("{login}@{domain}"),
                None => login.to_owned(),
            }
        } else {
            login.to_owned()
        };
        if address.len() > 320 {
            return Err(SmtpAuthError::InvalidInput);
        }
        // No unbounded queue: lookup and CPU work share this permit.
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SmtpAuthError::Busy)?;
        let candidates = timeout_at(deadline, self.lookup(&address))
            .await
            .map_err(|_| SmtpAuthError::Timeout)??;
        if Instant::now() >= deadline {
            return Err(SmtpAuthError::Timeout);
        }
        if candidates.is_empty() {
            return Ok(SmtpPasswordCheck::Rejected);
        }
        let metadata = (
            candidates[0].generation_id,
            candidates[0].user_revision,
            candidates[0].disabled,
        );
        let mut total_rounds = 0u32;
        let mut unsupported = false;
        let mut supported = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            if (
                candidate.generation_id,
                candidate.user_revision,
                candidate.disabled,
            ) != metadata
            {
                return Err(SmtpAuthError::Unavailable);
            }
            if let Some(hash) = candidate.password.as_ref().filter(|h| !h.is_empty()) {
                let prepared = match prepare_sha512(hash, self.policy.max_rounds_total) {
                    Ok(prepared) => prepared,
                    Err(PasswordError::CostExceeded) => return Err(SmtpAuthError::LimitExceeded),
                    Err(_) => {
                        unsupported = true;
                        continue;
                    }
                };
                total_rounds = total_rounds
                    .checked_add(prepared.rounds())
                    .filter(|n| *n <= self.policy.max_rounds_total)
                    .ok_or(SmtpAuthError::LimitExceeded)?;
                supported.push(candidate);
            }
        }
        let password = Zeroizing::new(password.to_vec());
        let max_rounds = self.policy.max_rounds_total;
        run_worker(permit, deadline, move |cancelled| {
            for candidate in supported {
                if cancelled.load(Ordering::Acquire) {
                    return Err(SmtpAuthError::Timeout);
                }
                if let Some(hash) = candidate.password.as_ref().filter(|h| !h.is_empty()) {
                    let prepared = prepare_sha512(hash, max_rounds).map_err(password_error)?;
                    match prepared.verify(&password) {
                        Ok(true) => {
                            return Ok(SmtpPasswordCheck::PasswordVerified {
                                address,
                                disabled: metadata.2,
                                generation_id: metadata.0,
                                user_revision: metadata.1,
                            });
                        }
                        Ok(false) => {}
                        Err(PasswordError::CostExceeded) => {
                            return Err(SmtpAuthError::LimitExceeded);
                        }
                        Err(_) => unsupported = true,
                    }
                }
            }
            if unsupported {
                Err(SmtpAuthError::UnsupportedCredential)
            } else {
                Ok(SmtpPasswordCheck::Rejected)
            }
        })
        .await
    }

    async fn lookup(&self, address: &str) -> Result<Vec<Candidate>, SmtpAuthError> {
        // Owned connection closes on cancellation. SQL timeout also bounds work;
        // fetched row/field caps do not bound PostgreSQL's internal UNION memory.
        let mut connection = PgConnection::connect_with(&self.options)
            .await
            .map_err(|_| SmtpAuthError::Unavailable)?;
        let rows=sqlx::query("SELECT generation_id,user_revision,disabled,CASE WHEN octet_length(password)<=1024 THEN password ELSE NULL END AS password,coalesce(octet_length(password)>1024,false) AS oversized FROM mailtron.identity_smtp_candidates WHERE address=$1 LIMIT $2")
            .bind(address).bind((self.policy.max_candidates+1) as i64).fetch_all(&mut connection).await.map_err(|_|SmtpAuthError::Unavailable)?;
        if rows.len() > self.policy.max_candidates {
            return Err(SmtpAuthError::LimitExceeded);
        }
        rows.into_iter()
            .map(|row| {
                if row
                    .try_get::<bool, _>("oversized")
                    .map_err(|_| SmtpAuthError::Unavailable)?
                {
                    return Err(SmtpAuthError::LimitExceeded);
                }
                Ok(Candidate {
                    password: row
                        .try_get::<Option<String>, _>("password")
                        .map_err(|_| SmtpAuthError::Unavailable)?
                        .map(Zeroizing::new),
                    disabled: row
                        .try_get("disabled")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                    generation_id: row
                        .try_get("generation_id")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                    user_revision: row
                        .try_get("user_revision")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                })
            })
            .collect()
    }
}

struct Candidate {
    password: Option<Zeroizing<String>>,
    disabled: Option<bool>,
    generation_id: i64,
    user_revision: i64,
}
fn password_error(error: PasswordError) -> SmtpAuthError {
    match error {
        PasswordError::CostExceeded => SmtpAuthError::LimitExceeded,
        _ => SmtpAuthError::UnsupportedCredential,
    }
}
struct CancelOnDrop(Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

async fn run_worker<T: Send + 'static>(
    permit: OwnedSemaphorePermit,
    deadline: Instant,
    task: impl FnOnce(Arc<AtomicBool>) -> Result<T, SmtpAuthError> + Send + 'static,
) -> Result<T, SmtpAuthError> {
    if Instant::now() >= deadline {
        return Err(SmtpAuthError::Timeout);
    }
    let cancelled = Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(cancelled.clone());
    let job = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if cancelled.load(Ordering::Acquire) || Instant::now() >= deadline {
            return Err(SmtpAuthError::Timeout);
        }
        task(cancelled)
    });
    let result = timeout_at(deadline, job)
        .await
        .map_err(|_| SmtpAuthError::Timeout)?
        .map_err(|_| SmtpAuthError::Unavailable)?;
    if Instant::now() >= deadline {
        return Err(SmtpAuthError::Timeout);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn clones_share_busy_budget_before_any_database_connection() {
        let auth = SmtpAuthenticator::new(
            "postgres://user:password@127.0.0.1:1/mailtron",
            SmtpAuthPolicy {
                max_inflight: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let _held = auth.permits.clone().acquire_owned().await.unwrap();
        assert!(matches!(
            auth.clone().authenticate("a@b", b"pass").await,
            Err(SmtpAuthError::Busy)
        ));
    }

    #[tokio::test]
    async fn disconnect_retains_cpu_permit_until_worker_really_finishes() {
        worker_cancellation_contract(false).await;
    }
    #[tokio::test]
    async fn response_timeout_retains_cpu_permit_until_worker_really_finishes() {
        worker_cancellation_contract(true).await;
    }
    async fn worker_cancellation_contract(expire: bool) {
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let request = tokio::spawn(run_worker(
            permit,
            Instant::now() + Duration::from_secs(2),
            move |cancelled| {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
                let _ = observed_tx.send(cancelled.load(Ordering::Acquire));
                Ok(())
            },
        ));
        tokio::time::timeout(Duration::from_secs(1), entered_rx)
            .await
            .unwrap()
            .unwrap();
        if expire {
            assert_eq!(request.await.unwrap(), Err(SmtpAuthError::Timeout));
        } else {
            request.abort();
            assert!(request.await.unwrap_err().is_cancelled());
        }
        assert!(
            semaphore.clone().try_acquire_owned().is_err(),
            "aborted hash work released capacity early"
        );
        release_tx.send(()).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), observed_rx)
                .await
                .unwrap()
                .unwrap(),
            "worker did not observe cancellation"
        );
        let _released = tokio::time::timeout(Duration::from_secs(1), semaphore.acquire_owned())
            .await
            .unwrap()
            .unwrap();
    }
    #[test]
    fn rejects_invalid_configuration_without_connecting() {
        assert!(matches!(
            SmtpAuthenticator::new("not-a-url", SmtpAuthPolicy::default()),
            Err(SmtpAuthError::InvalidConfiguration)
        ));
        let url = "postgres://user:password@127.0.0.1/mailtron";
        for policy in [
            SmtpAuthPolicy {
                max_inflight: 0,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_inflight: 65,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_candidates: 0,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_candidates: 257,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_password_bytes: 0,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_password_bytes: 1025,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_rounds_total: 999,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_rounds_total: 1_000_001,
                ..Default::default()
            },
            SmtpAuthPolicy {
                total_timeout: Duration::ZERO,
                ..Default::default()
            },
            SmtpAuthPolicy {
                total_timeout: Duration::from_secs(31),
                ..Default::default()
            },
            SmtpAuthPolicy {
                default_domain: Some("bad\ndomain".into()),
                ..Default::default()
            },
            SmtpAuthPolicy {
                default_domain: Some("".into()),
                ..Default::default()
            },
        ] {
            assert!(matches!(
                SmtpAuthenticator::new(url, policy),
                Err(SmtpAuthError::InvalidConfiguration)
            ));
        }
    }
    #[tokio::test]
    async fn rejects_invalid_login_and_password_before_connecting() {
        let auth = SmtpAuthenticator::new(
            "postgres://user:password@127.0.0.1:1/mailtron",
            SmtpAuthPolicy::default(),
        )
        .unwrap();
        for login in ["", "a\0@b", "a\r\n@b"] {
            assert!(matches!(
                auth.authenticate(login, b"pass").await,
                Err(SmtpAuthError::InvalidInput)
            ));
        }
        assert!(matches!(
            auth.authenticate(&"a".repeat(321), b"pass").await,
            Err(SmtpAuthError::InvalidInput)
        ));
        assert!(matches!(
            auth.authenticate("a@b", &vec![b'x'; 257]).await,
            Err(SmtpAuthError::LimitExceeded)
        ));
    }
}
