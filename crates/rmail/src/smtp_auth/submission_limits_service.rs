//! Pre-DATA sending limits for an authenticated submission grant.
//! An Allowed observation neither reserves counters nor authorizes DATA/queue.
use super::submission_limits::{Gate, guard_blocks, numeric_gate};
use super::{SmtpAuthGrant, SmtpAuthenticator, SubmissionLimitError};
use crate::authority_guard;
use crate::submission_relay_limits::{
    RelayGate, RelayIdentifier, RelayRule, evaluate_relay, used_from_counter,
};
use sqlx::{Connection, PgConnection, Postgres, Row, Transaction};
use std::sync::Arc;
use tokio::time::{Instant, timeout_at};

/// Who gets a notice mail about a denial: the imported notify flags of the
/// rule that denied. A block without a rule notifies the admin only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NoticeFlags {
    /// `notify_box`: the sending mailbox.
    pub user: bool,
    /// `notify_admin`: `LIMIT_NOTICE_ADMIN`.
    pub admin: bool,
    /// `notify_domain_admin`: `postmaster@<domain>`.
    pub domain_admin: bool,
}

impl NoticeFlags {
    pub(crate) const ADMIN: Self = Self {
        user: false,
        admin: true,
        domain_admin: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SubmissionLimitDecision {
    Allowed,
    DeniedBox(NoticeFlags),
    DeniedDomain(NoticeFlags),
    DeniedRelay(NoticeFlags),
}

/// Relay-aware verdict of one inspection.
pub(crate) type SubmissionLimitVerdict = SubmissionLimitDecision;

struct Policy<'a> {
    timezone: &'a str,
    version: i64,
}

impl SmtpAuthenticator {
    /// Relay-aware variant. `relay` must be the exact transport/route
    /// identifier supplied by the caller; this method never infers one.
    pub(crate) async fn inspect_submission_limits_relay(
        &self,
        grant: &SmtpAuthGrant,
        recipients: usize,
        relay: Option<&RelayIdentifier>,
    ) -> Result<SubmissionLimitVerdict, SubmissionLimitError> {
        if !Arc::ptr_eq(&self.issuer, &grant.issuer) {
            return Err(SubmissionLimitError::InvalidOrigin);
        }
        if !(1..=4096).contains(&recipients) {
            return Err(SubmissionLimitError::Resource);
        }
        let deadline = Instant::now() + self.policy.total_timeout;
        let _permit = self
            .recheck_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SubmissionLimitError::Busy)?;
        let mut commit_started = false;
        let result = timeout_at(deadline, async {
            // Dedicated connection: cancellation never returns a possibly
            // committing transaction to a shared pool.
            let mut connection = PgConnection::connect_with(&self.options).await.map_err(db_error)?;
            let mut tx = authority_guard::begin_writer(&mut connection).await.map_err(db_error)?;
            // A pre-lock revalidate on another connection cannot replace
            // this fresh check after the actual common writer wait.
            require_current(&mut tx, grant).await?;
            let settings = sqlx::query(
                "SELECT enabled,profile,source_key,timezone,policy_version,
                 EXISTS(SELECT 1 FROM pg_catalog.pg_timezone_names n WHERE n.name=p.timezone) AS valid_zone
                 FROM rmail.smtp_submission_limits_settings p WHERE singleton"
            ).fetch_optional(&mut *tx).await.map_err(db_error)?
                .ok_or(SubmissionLimitError::MissingPolicy)?;
            let enabled: bool = settings.try_get("enabled").map_err(db_error)?;
            if !enabled {
                return Err(SubmissionLimitError::MissingPolicy);
            }
            let profile: String = settings.try_get("profile").map_err(db_error)?;
            let source: String = settings.try_get("source_key").map_err(db_error)?;
            let timezone: String = settings.try_get("timezone").map_err(db_error)?;
            let version: i64 = settings.try_get("policy_version").map_err(db_error)?;
            let valid_zone: bool = settings.try_get("valid_zone").map_err(db_error)?;
            if profile != "RmailSubmissionLimitsV1" || source.is_empty()
                || source.len()>256 || timezone.is_empty() || timezone.len()>128
                || version<=0 || !valid_zone {
                return Err(SubmissionLimitError::InvalidPolicy);
            }
            let address = grant.address.to_ascii_lowercase();
            let domain = address.split('@').nth(1);
            let policy = Policy { timezone: &timezone, version };
            let verdict = if let Some(flags) = check_scope(&mut tx, &address, domain,
                false, &policy, recipients).await? {
                SubmissionLimitVerdict::DeniedBox(flags)
            } else if let Some(flags) = match domain {
                Some(domain) => check_scope(&mut tx, domain, None, true, &policy, recipients).await?,
                None => None,
            } {
                SubmissionLimitVerdict::DeniedDomain(flags)
            } else if let Some(relay) = relay {
                match check_relay(&mut tx, &address, relay, &policy, recipients).await? {
                    Some(flags) => SubmissionLimitVerdict::DeniedRelay(flags),
                    None => SubmissionLimitVerdict::Allowed,
                }
            } else { SubmissionLimitVerdict::Allowed };
            // The guard cannot stop session time expiry while a SQL operation
            // waits. Recheck on a fresh statement before committing effects.
            require_current(&mut tx, grant).await?;
            commit_started = true;
            // Only a known successful COMMIT permits the final denial reply.
            // A lost commit response is explicitly unknown, never assumed safe
            // to replay or interpreted as a durable message receipt.
            tx.commit().await.map_err(|_| SubmissionLimitError::CommitOutcomeUnknown)?;
            Ok(verdict)
        }).await;
        match result {
            Ok(result) => result,
            Err(_) if commit_started => Err(SubmissionLimitError::CommitOutcomeUnknown),
            Err(_) => Err(SubmissionLimitError::Timeout),
        }
    }
}

/// Grant-level API for the shared submission session (`rmail::submit`).
impl SmtpAuthenticator {
    /// Box/domain day-limit verdict for `recipients` accepted RCPTs, plus the
    /// relay day limit when `relay` names the outbound route they take.
    /// `Ok(None)` when no enabled limits profile exists.
    pub(crate) async fn submission_limit(
        &self,
        grant: &SmtpAuthGrant,
        recipients: usize,
        relay: Option<&RelayIdentifier>,
    ) -> Result<Option<SubmissionLimitDecision>, SubmissionLimitError> {
        match self
            .inspect_submission_limits_relay(grant, recipients, relay)
            .await
        {
            Ok(verdict) => Ok(Some(verdict)),
            Err(SubmissionLimitError::MissingPolicy) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Charge the box and domain day counters after a message was queued.
    /// A missing or disabled profile charges nothing.
    pub(crate) async fn charge_submission(
        &self,
        grant: &SmtpAuthGrant,
        recipients: usize,
    ) -> Result<(), SubmissionLimitError> {
        if !Arc::ptr_eq(&self.issuer, &grant.issuer) {
            return Err(SubmissionLimitError::InvalidOrigin);
        }
        if !(1..=4096).contains(&recipients) {
            return Err(SubmissionLimitError::Resource);
        }
        let deadline = Instant::now() + self.policy.total_timeout;
        let _permit = self
            .recheck_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SubmissionLimitError::Busy)?;
        let mut commit_started = false;
        let result = timeout_at(deadline, async {
            let mut connection = PgConnection::connect_with(&self.options)
                .await
                .map_err(db_error)?;
            let mut tx = authority_guard::begin_writer(&mut connection)
                .await
                .map_err(db_error)?;
            let settings = sqlx::query(
                "SELECT enabled,timezone,policy_version
                 FROM rmail.smtp_submission_limits_settings WHERE singleton",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
            let Some(settings) = settings else {
                return Ok(());
            };
            let enabled: bool = settings.try_get("enabled").map_err(db_error)?;
            if !enabled {
                return Ok(());
            }
            let timezone: String = settings.try_get("timezone").map_err(db_error)?;
            let version: i64 = settings.try_get("policy_version").map_err(db_error)?;
            let amount = i64::try_from(recipients).map_err(|_| SubmissionLimitError::Resource)?;
            let address = grant.address.to_ascii_lowercase();
            let mut targets = vec![address.clone()];
            if let Some(domain) = address.split('@').nth(1) {
                targets.push(format!("@{domain}"));
            }
            for target in targets {
                let _: i64 =
                    sqlx::query_scalar("SELECT rmail.smtp_submission_counter_charge($1,$2,$3,$4)")
                        .bind(version)
                        .bind(&timezone)
                        .bind(target)
                        .bind(amount)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(db_error)?;
            }
            commit_started = true;
            tx.commit()
                .await
                .map_err(|_| SubmissionLimitError::CommitOutcomeUnknown)?;
            Ok(())
        })
        .await;
        match result {
            Ok(result) => result,
            Err(_) if commit_started => Err(SubmissionLimitError::CommitOutcomeUnknown),
            Err(_) => Err(SubmissionLimitError::Timeout),
        }
    }
}

impl SmtpAuthenticator {
    /// Claim the one limit notice mail of `scope` (user, limit) for the current
    /// local policy day. `Some(reset time)` when this caller should send it,
    /// `None` when it was already sent or no enabled profile exists.
    pub(crate) async fn claim_limit_notice(
        &self,
        grant: &SmtpAuthGrant,
        scope: &str,
    ) -> Result<Option<String>, SubmissionLimitError> {
        if !Arc::ptr_eq(&self.issuer, &grant.issuer) {
            return Err(SubmissionLimitError::InvalidOrigin);
        }
        let deadline = Instant::now() + self.policy.total_timeout;
        let _permit = self
            .recheck_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SubmissionLimitError::Busy)?;
        let result = timeout_at(deadline, async {
            let mut connection = PgConnection::connect_with(&self.options)
                .await
                .map_err(db_error)?;
            let mut tx = authority_guard::begin_writer(&mut connection)
                .await
                .map_err(db_error)?;
            let version: Option<i64> = sqlx::query_scalar(
                "SELECT policy_version FROM rmail.smtp_submission_limits_settings
                 WHERE singleton AND enabled",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
            let Some(version) = version else {
                return Ok(None);
            };
            let resets: Option<String> =
                sqlx::query_scalar("SELECT rmail.smtp_submission_limit_notice_claim($1,$2)")
                    .bind(version)
                    .bind(scope)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db_error)?;
            // A lost commit at worst skips one notice; it never sends two.
            tx.commit().await.map_err(db_error)?;
            Ok(resets)
        })
        .await;
        result.unwrap_or(Err(SubmissionLimitError::Timeout))
    }
}

/// Charge accepted RCPT recipients against the relay day counter.
///
/// The caller invokes this only after the SMTP hook accepted the recipients.
/// It is separate from [`SmtpAuthenticator::inspect_submission_limits_relay`]
/// because an Allowed inspection neither reserves counters nor authorizes
/// DATA/queue. The SQL function re-validates the profile, advisory lock and
/// storage budget.
impl SmtpAuthenticator {
    pub(crate) async fn charge_relay_recipients(
        &self,
        grant: &SmtpAuthGrant,
        relay: &RelayIdentifier,
        recipients: usize,
    ) -> Result<(), SubmissionLimitError> {
        if !Arc::ptr_eq(&self.issuer, &grant.issuer) {
            return Err(SubmissionLimitError::InvalidOrigin);
        }
        if !(1..=4096).contains(&recipients) {
            return Err(SubmissionLimitError::Resource);
        }
        let deadline = Instant::now() + self.policy.total_timeout;
        let _permit = self
            .recheck_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SubmissionLimitError::Busy)?;
        let mut commit_started = false;
        let result = timeout_at(deadline, async {
            let mut connection = PgConnection::connect_with(&self.options)
                .await
                .map_err(db_error)?;
            let mut tx = authority_guard::begin_writer(&mut connection)
                .await
                .map_err(db_error)?;
            require_current(&mut tx, grant).await?;
            let settings = sqlx::query(
                "SELECT enabled,timezone,policy_version
                 FROM rmail.smtp_submission_limits_settings WHERE singleton",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?
            .ok_or(SubmissionLimitError::MissingPolicy)?;
            let enabled: bool = settings.try_get("enabled").map_err(db_error)?;
            let timezone: String = settings.try_get("timezone").map_err(db_error)?;
            let version: i64 = settings.try_get("policy_version").map_err(db_error)?;
            if !enabled || timezone.is_empty() || timezone.len() > 128 || version <= 0 {
                return Err(SubmissionLimitError::InvalidPolicy);
            }
            let amount = i64::try_from(recipients).map_err(|_| SubmissionLimitError::Resource)?;
            let _: i64 = sqlx::query_scalar(
                "SELECT rmail.smtp_submission_relay_counter_charge($1,$2,$3,$4)",
            )
            .bind(version)
            .bind(&timezone)
            .bind(relay.as_str())
            .bind(amount)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
            require_current(&mut tx, grant).await?;
            commit_started = true;
            tx.commit()
                .await
                .map_err(|_| SubmissionLimitError::CommitOutcomeUnknown)?;
            Ok(())
        })
        .await;
        match result {
            Ok(result) => result,
            Err(_) if commit_started => Err(SubmissionLimitError::CommitOutcomeUnknown),
            Err(_) => Err(SubmissionLimitError::Timeout),
        }
    }
}

/// Some(notice flags) means the exact Source relay denial.
async fn check_relay(
    tx: &mut Transaction<'_, Postgres>,
    selector: &str,
    relay: &RelayIdentifier,
    policy: &Policy<'_>,
    recipients: usize,
) -> Result<Option<NoticeFlags>, SubmissionLimitError> {
    let row = sqlx::query(
        "SELECT identifier,day_limit,block,notify_admin
         FROM rmail.smtp_submission_relay_limits_settings
         WHERE identifier=$1 OR identifier='*'
         ORDER BY CASE WHEN identifier=$1 THEN 0 ELSE 1 END LIMIT 1",
    )
    .bind(relay.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    let flags = match &row {
        Some(row) => NoticeFlags {
            admin: row.try_get("notify_admin").map_err(db_error)?,
            ..NoticeFlags::default()
        },
        None => NoticeFlags::ADMIN,
    };
    // Same semantics as box/domain: a block written by an earlier relay hit
    // (guard|relay|<id>) denies until it expires or is cleared.
    let guard_key = format!("guard|relay|{}", relay.as_str());
    if guard_denies(tx, &guard_key, policy).await? {
        return Ok(Some(flags));
    }
    let Some(row) = row else {
        return Ok(None);
    };
    let rule = RelayRule {
        identifier: row.try_get("identifier").map_err(db_error)?,
        day_limit: row.try_get("day_limit").map_err(db_error)?,
        block: row.try_get("block").map_err(db_error)?,
        notify_admin: row.try_get("notify_admin").map_err(db_error)?,
    };
    // Relay counters live in their own key namespace so a relay identifier can
    // never collide with a mailbox address or `@domain` key.
    let counter: Option<Vec<u8>> = sqlx::query_scalar(
        "WITH stamp AS MATERIALIZED (
             SELECT to_char(clock_timestamp() AT TIME ZONE $2,'YYYYMMDD') AS day
         ) SELECT c.raw_value FROM stamp
         JOIN rmail.smtp_submission_counters_state c
         ON c.counter_key='limit|relay|'||$1||'|'||stamp.day
         WHERE c.expires_at IS NULL OR c.expires_at>clock_timestamp()",
    )
    .bind(relay.as_str())
    .bind(policy.timezone)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    let used =
        used_from_counter(counter.as_deref()).map_err(|_| SubmissionLimitError::InvalidState)?;
    let recipients = u32::try_from(recipients).map_err(|_| SubmissionLimitError::Resource)?;
    match evaluate_relay(&rule, used, recipients).map_err(|_| SubmissionLimitError::InvalidState)? {
        RelayGate::Allow => Ok(None),
        // Same as box/domain Gate::EarlyReject: deny before block/notice.
        RelayGate::Deny {
            multi_recipient: true,
        } => Ok(Some(flags)),
        RelayGate::Deny {
            multi_recipient: false,
        } => {
            let comment = format!("Hit relay/{} limit", rule.identifier);
            let _: bool = sqlx::query_scalar(
                "SELECT rmail.smtp_submission_limit_effect($1,$2,$3,'relay',$4,$5,$6,$7,false,false)",
            )
            .bind(policy.version)
            .bind(selector)
            .bind(relay.as_str())
            .bind(rule.block)
            .bind(Option::<&str>::None)
            .bind(comment)
            .bind(rule.notify_admin)
            .fetch_one(&mut **tx)
            .await
            .map_err(db_error)?;
            Ok(Some(flags))
        }
    }
}

async fn require_current(
    tx: &mut Transaction<'_, Postgres>,
    grant: &SmtpAuthGrant,
) -> Result<(), SubmissionLimitError> {
    let (kind, id) = grant.origin.source.kind_id();
    let current: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM rmail.identity_smtp_credentials_for($1) c
         WHERE c.address=$1 AND c.generation_id=$2 AND c.account_auth_version=$3
         AND c.generation_auth_version=$4 AND c.activation_auth_version=$5
         AND c.credential_kind=$6 AND c.credential_id IS NOT DISTINCT FROM $7
         AND c.credential_auth_version=$8 AND c.disabled IS FALSE)",
    )
    .bind(&grant.address)
    .bind(grant.identity.generation_id)
    .bind(grant.identity.account_version)
    .bind(grant.identity.generation_version)
    .bind(grant.identity.activation_version)
    .bind(kind)
    .bind(id)
    .bind(grant.origin.version)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    if current {
        Ok(())
    } else {
        Err(SubmissionLimitError::InvalidOrigin)
    }
}

fn db_error(error: sqlx::Error) -> SubmissionLimitError {
    match error.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("54000") => SubmissionLimitError::Resource,
        Some("22023" | "22003") => SubmissionLimitError::InvalidState,
        _ => SubmissionLimitError::Unavailable,
    }
}

/// Some(the rule's notice flags) means the exact Source box/domain denial,
/// None means this scope passed or had no rule in the explicitly present,
/// enabled, validated policy.
async fn check_scope(
    tx: &mut Transaction<'_, Postgres>,
    identifier: &str,
    box_domain: Option<&str>,
    domain: bool,
    policy: &Policy<'_>,
    recipients: usize,
) -> Result<Option<NoticeFlags>, SubmissionLimitError> {
    let rule =
        if domain {
            sqlx::query(
            "SELECT identifier,day_limit,block,notify_admin,notify_domain_admin,false AS notify_box
             FROM rmail.smtp_submission_domain_limits_settings WHERE identifier=$1 OR identifier='*'
             ORDER BY CASE WHEN identifier=$1 THEN 0 ELSE 1 END LIMIT 1"
        ).bind(identifier).fetch_optional(&mut **tx).await.map_err(db_error)?
        } else {
            let wildcard = box_domain.map(|value| format!("*@{value}"));
            sqlx::query(
                "SELECT identifier,day_limit,block,notify_admin,notify_domain_admin,notify_box
             FROM rmail.smtp_submission_box_limits_settings
             WHERE identifier=$1 OR identifier=$2 OR identifier='*'
             ORDER BY CASE WHEN identifier=$1 THEN 0 WHEN identifier=$2 THEN 1 ELSE 2 END LIMIT 1",
            )
            .bind(identifier)
            .bind(wildcard)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_error)?
        };
    let flags = match &rule {
        Some(rule) => NoticeFlags {
            user: rule.try_get("notify_box").map_err(db_error)?,
            admin: rule.try_get("notify_admin").map_err(db_error)?,
            domain_admin: rule.try_get("notify_domain_admin").map_err(db_error)?,
        },
        None => NoticeFlags::ADMIN,
    };
    // Keep Source's asymmetric domain keys: read guard|domain here, while an
    // automatic domain block below writes guard|@domain.
    if guard_denies(tx, &format!("guard|{identifier}"), policy).await? {
        return Ok(Some(flags));
    }
    let Some(rule) = rule else {
        return Ok(None);
    };
    let target = if domain {
        format!("@{identifier}")
    } else {
        identifier.to_owned()
    };
    // clock_timestamp is deliberately evaluated for each actual scope, rather
    // than inventing a UTC/container-timezone fallback or reserving a day key.
    let counter: Option<Vec<u8>> = sqlx::query_scalar(
        "WITH stamp AS MATERIALIZED (
             SELECT to_char(clock_timestamp() AT TIME ZONE $2,'YYYYMMDD') AS day
         ) SELECT c.raw_value FROM stamp
         JOIN rmail.smtp_submission_counters_state c
         ON c.counter_key='limit|'||$1||'|'||stamp.day
         WHERE c.expires_at IS NULL OR c.expires_at>clock_timestamp()",
    )
    .bind(&target)
    .bind(policy.timezone)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    match numeric_gate(
        counter.as_deref(),
        rule.try_get("day_limit").map_err(db_error)?,
        recipients,
    )? {
        Gate::Pass => Ok(None),
        // Source returns before block/notice even when the selected rule has
        // automatic block enabled. Duplicate RCPT commands remain counted.
        Gate::EarlyReject => Ok(Some(flags)),
        Gate::SingleReject => {
            let selector: String = rule.try_get("identifier").map_err(db_error)?;
            let block: bool = rule.try_get("block").map_err(db_error)?;
            let kind = if domain { "domain" } else { "box" };
            let label = if domain { "domain" } else { "account" };
            let comment = format!("Hit {label}/{selector} relay limit");
            let _: bool = sqlx::query_scalar(
                "SELECT rmail.smtp_submission_limit_effect($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            )
            .bind(policy.version)
            .bind(selector)
            .bind(target)
            .bind(kind)
            .bind(block)
            // The current actor has no verified PTR observation. Missing
            // reverse stays NULL, never borrowed from client EHLO text.
            .bind(Option::<&str>::None)
            .bind(comment)
            .bind(flags.admin)
            .bind(flags.domain_admin)
            .bind(flags.user)
            .fetch_one(&mut **tx)
            .await
            .map_err(db_error)?;
            Ok(Some(flags))
        }
    }
}

/// true when an active unexpired guard blocks this key; records the hit.
async fn guard_denies(
    tx: &mut Transaction<'_, Postgres>,
    guard_key: &str,
    policy: &Policy<'_>,
) -> Result<bool, SubmissionLimitError> {
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT fields_json FROM rmail.smtp_submission_guards_state
         WHERE guard_key=$1 AND (expires_at IS NULL OR expires_at>clock_timestamp())",
    )
    .bind(guard_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    if let Some(raw) = raw {
        if raw.len() > 65_536 {
            return Err(SubmissionLimitError::Resource);
        }
        let fields = serde_json::from_str(&raw).map_err(|_| SubmissionLimitError::InvalidState)?;
        if guard_blocks(&fields)? {
            sqlx::query("SELECT rmail.smtp_submission_guard_hit($1,$2)")
                .bind(guard_key)
                .bind(policy.version)
                .execute(&mut **tx)
                .await
                .map_err(db_error)?;
            return Ok(true);
        }
    }
    Ok(false)
}
