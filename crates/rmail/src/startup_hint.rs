//! Startup error text an operator can act on: what failed, which file or
//! address, how to fix it and where the runbook says more
//! (`doc/operations.md`, section "Troubleshooting"). Never includes
//! credentials, database URLs or driver error text.

use std::net::SocketAddr;
use std::path::Path;
use std::time::SystemTime;

use rmail_config::TlsFiles;
use rmail_tls::TlsError;

const DOC: &str = "doc/operations.md";

fn see(anchor: &str) -> String {
    format!("see {DOC}#{anchor}")
}

/// `2026-12-03 09:02 UTC`.
pub fn utc_minute(at: SystemTime) -> String {
    let seconds = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    match time::OffsetDateTime::from_unix_timestamp(seconds) {
        Ok(t) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02} UTC",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute()
        ),
        Err(_) => "an unknown date".to_owned(),
    }
}

/// The warning printed when startup serves a certificate outside its
/// validity period.
pub fn expiry_warning(path: &Path, not_after: Option<SystemTime>) -> String {
    let when = match not_after {
        Some(at) if at > SystemTime::now() => format!(
            "is not valid before its start date (ends {})",
            utc_minute(at)
        ),
        Some(at) => format!("expired on {}", utc_minute(at)),
        None => "is outside its validity period".to_owned(),
    };
    format!(
        "warning: certificate {} {when} — serving it anyway (clients will warn); renew it, \
         rmail picks up the new files without a restart; {}",
        path.display(),
        see("expired-certificate")
    )
}

/// A fatal TLS material error, naming the file at fault where it can tell.
pub fn tls(error: TlsError, files: &TlsFiles) -> String {
    let cert = files.cert_file.display();
    let key = files.key_file.display();
    let cause = match error {
        TlsError::FileRead | TlsError::NotRegularFile | TlsError::FileTooLarge => {
            let unreadable = [
                Some(&files.cert_file),
                Some(&files.key_file),
                files.chain_file.as_ref(),
            ]
            .into_iter()
            .flatten()
            .find(|path| !std::fs::metadata(path).is_ok_and(|m| m.is_file()));
            match unreadable {
                Some(path) => format!(
                    "cannot read TLS file {} — check TLS_CERT_FILE / TLS_KEY_FILE / TLS_CHAIN_FILE \
                     and that the certificate directory is mounted",
                    path.display()
                ),
                None => format!(
                    "TLS files {cert} / {key} are unreadable or larger than 1 MiB — \
                     point TLS_CERT_FILE / TLS_KEY_FILE at regular PEM files"
                ),
            }
        }
        TlsError::FilesChanged => format!(
            "TLS files {cert} / {key} changed while being read — retry once the renewal has finished"
        ),
        TlsError::InvalidPem | TlsError::MissingCertificate | TlsError::InvalidCertificate => {
            format!(
                "{cert} holds no valid PEM certificate — replace it with the issued certificate"
            )
        }
        TlsError::MissingPrivateKey | TlsError::MultiplePrivateKeys => {
            format!(
                "{key} must hold exactly one PEM private key — use the key the certificate was issued for"
            )
        }
        TlsError::InvalidKeyOrMismatch => format!(
            "the private key {key} does not match the certificate {cert} — install the matching \
             key and certificate together"
        ),
        TlsError::InvalidChain => format!(
            "the certificate chain in {cert} is incomplete or out of order — use the full chain \
             (leaf first, then the intermediates)"
        ),
        TlsError::InvalidValidity => {
            format!("certificate {cert} is outside its validity period — renew it")
        }
        TlsError::InvalidPolicy => {
            "TLS_MIN_VERSION or TLS_CIPHER_SUITES names an unsupported setting — fix or remove it"
                .to_owned()
        }
    };
    format!("{cause}; {}", see("rmail-does-not-start"))
}

/// A configuration error from `Config::from_env`.
pub fn config(error: impl std::fmt::Display) -> String {
    format!(
        "configuration error: {error} — fix the setting in the environment (rmail.compose.env); {}",
        see("rmail-does-not-start")
    )
}

/// A listener that cannot be opened.
pub fn bind(what: &str, address: SocketAddr, error: &std::io::Error) -> String {
    match error.kind() {
        std::io::ErrorKind::AddrInUse => format!(
            "cannot open the {what} listener on {address}: the port is already in use — stop the \
             other service or change the bind setting; {}",
            see("port-already-in-use")
        ),
        std::io::ErrorKind::PermissionDenied => format!(
            "cannot open the {what} listener on {address}: permission denied — ports below 1024 \
             need the NET_BIND_SERVICE capability; {}",
            see("port-already-in-use")
        ),
        std::io::ErrorKind::AddrNotAvailable => format!(
            "cannot open the {what} listener on {address}: the address is not on this host — fix \
             the bind setting; {}",
            see("port-already-in-use")
        ),
        _ => format!(
            "cannot open the {what} listener on {address}; {}",
            see("port-already-in-use")
        ),
    }
}

/// Bind `address` for `what`, with an actionable error.
pub async fn listen(what: &str, address: SocketAddr) -> Result<tokio::net::TcpListener, String> {
    tokio::net::TcpListener::bind(address)
        .await
        .map_err(|error| bind(what, address, &error))
}

/// The database behind `setting` (e.g. `DATABASE_URL`) cannot be reached
/// or has the wrong schema.
pub fn database(what: &str, setting: &str, schema_mismatch: bool) -> String {
    if schema_mismatch {
        format!(
            "{what}: the database schema does not match this version — run `rmail migrate` \
             (the migrate service) and start again; {}",
            see("database-unreachable")
        )
    } else {
        format!(
            "{what}: the database is unreachable — check that PostgreSQL runs and {setting} \
             (host, password) is right; {}",
            see("database-unreachable")
        )
    }
}

/// Startup check of the serving database: a warning with the fix when it
/// cannot be reached or has another schema version (serving goes on; the
/// health routes report it).
pub async fn check_database(pool: sqlx::PgPool) {
    let version = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        sqlx::query_scalar::<_, i64>("SELECT version FROM rmail.runtime_schema").fetch_one(&pool),
    )
    .await;
    match version {
        Ok(Ok(version)) if version == crate::migration::RUNTIME_SCHEMA_CONTRACT_VERSION => {}
        Ok(Ok(_)) => eprintln!(
            "rmail: warning: {}",
            database("startup", "DATABASE_URL", true)
        ),
        _ => eprintln!(
            "rmail: warning: {}",
            database("startup", "DATABASE_URL", false)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(dir: &Path) -> TlsFiles {
        TlsFiles {
            cert_file: dir.join("fullchain.pem"),
            key_file: dir.join("privkey.pem"),
            chain_file: None,
            policy: rmail_config::TlsPolicy::default(),
        }
    }

    #[test]
    fn messages_name_the_file_the_fix_and_the_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let files = files(dir.path());
        std::fs::write(&files.cert_file, "x").unwrap();
        let missing = tls(TlsError::FileRead, &files);
        assert!(missing.contains("privkey.pem"));
        assert!(missing.ends_with("doc/operations.md#rmail-does-not-start"));
        let mismatch = tls(TlsError::InvalidKeyOrMismatch, &files);
        assert!(mismatch.contains("does not match"));

        let expired = expiry_warning(
            Path::new("/certs/fullchain.pem"),
            Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_577_836_800)),
        );
        assert!(expired.contains("/certs/fullchain.pem expired on 2020-01-01 00:00 UTC"));
        assert!(expired.ends_with("#expired-certificate"));

        let in_use = std::io::Error::from(std::io::ErrorKind::AddrInUse);
        let message = bind("IMAP", "0.0.0.0:143".parse().unwrap(), &in_use);
        assert!(message.contains("0.0.0.0:143") && message.contains("already in use"));
        assert!(message.ends_with("#port-already-in-use"));
        assert!(database("startup", "DATABASE_URL", true).contains("rmail migrate"));
        let dovecot = database("passdb", "DOVECOT_DATABASE_URL", false);
        assert!(dovecot.contains("DOVECOT_DATABASE_URL (host"));
        assert!(config("DATABASE_URL is required").contains("DATABASE_URL is required"));
    }
}
