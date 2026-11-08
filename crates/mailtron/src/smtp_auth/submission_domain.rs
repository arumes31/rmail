//! Actual local sender-domain observation for Source SRS's first branch.
use super::{CredentialSource, SmtpAuthError, SmtpAuthenticator};
use crate::{sender_normalization::punycode_to_ascii, submission::AuthenticatedSubmissionOrigin};
use sqlx::{Connection, PgConnection, Row};
use std::sync::Arc;
use tokio::time::{Instant, timeout_at};

impl SmtpAuthenticator {
    pub(crate) async fn submission_sender_domain_is_local(
        &self,
        origin: &AuthenticatedSubmissionOrigin,
        name: &str,
    ) -> Result<bool, SmtpAuthError> {
        let grant = origin.grant();
        if !origin.is_live() || !Arc::ptr_eq(&self.issuer, &grant.issuer) {
            return Err(SmtpAuthError::InvalidInput);
        }
        if name.len() > 1024 {
            return Err(SmtpAuthError::LimitExceeded);
        }
        let ace = punycode_to_ascii(name).map_err(|_| SmtpAuthError::InvalidInput)?;
        let _permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SmtpAuthError::Busy)?;
        let deadline = Instant::now() + self.policy.total_timeout;
        let (kind, id) = match grant.origin.source {
            CredentialSource::Main => ("main", None),
            CredentialSource::Session(id) => ("session", Some(id)),
        };
        timeout_at(deadline, async {
            let mut connection = PgConnection::connect_with(&self.options)
                .await
                .map_err(|_| SmtpAuthError::Unavailable)?;
            let row = sqlx::query(
                "SELECT EXISTS(SELECT 1 FROM mailtron.identity_smtp_credentials c
                WHERE c.address=$1 AND c.generation_id=$2 AND c.account_auth_version=$3
                AND c.generation_auth_version=$4 AND c.activation_auth_version=$5
                AND c.credential_kind=$6 AND c.credential_id IS NOT DISTINCT FROM $7
                AND c.credential_auth_version=$8 AND c.disabled IS FALSE) AS current,
                EXISTS(SELECT 1 FROM mailtron.identity_recipient_domains d WHERE d.generation_id=$2
                AND (d.name=$9 OR d.name=$10)) AS local",
            )
            .bind(&grant.address)
            .bind(grant.identity.generation_id)
            .bind(grant.identity.account_version)
            .bind(grant.identity.generation_version)
            .bind(grant.identity.activation_version)
            .bind(kind)
            .bind(id)
            .bind(grant.origin.version)
            .bind(name)
            .bind(ace)
            .fetch_one(&mut connection)
            .await
            .map_err(|_| SmtpAuthError::Unavailable)?;
            if !origin.is_live()
                || !row
                    .try_get::<bool, _>("current")
                    .map_err(|_| SmtpAuthError::Unavailable)?
            {
                return Err(SmtpAuthError::InvalidInput);
            }
            row.try_get("local").map_err(|_| SmtpAuthError::Unavailable)
        })
        .await
        .map_err(|_| SmtpAuthError::Timeout)?
    }
}
