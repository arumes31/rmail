//! Dedicated admin accounts (`rmail.admin_users`), separate from mailboxes.
//!
//! ```text
//! rmail admin add <username>      # password from stdin
//! rmail admin passwd <username>   # password from stdin
//! rmail admin disable <username>
//! rmail admin enable <username>
//! rmail admin delete <username>
//! rmail admin list
//! ```
//!
//! The CLI runs as the schema owner through `MIGRATION_DATABASE_URL`. The
//! serving process only reaches the table through the `admin_user_lookup` and
//! `admin_user_record_login` functions granted to `rmail_app`.

use std::ffi::OsString;
use std::io::{BufRead, Read, Write};
use std::time::Duration;

use sha_crypt::password_hash::CustomizedPasswordHasher;
use sha_crypt::{Params, ShaCrypt};
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions, Connection, PgConnection, PgPool};
use zeroize::Zeroizing;

use crate::admin_session::{AdminRecord, AdminUserLookup, LookupFuture, RecordFuture};

pub const USAGE: &str = "usage: rmail admin add <username> | passwd <username> | disable <username> | enable <username> | delete <username> | list";
/// SHA512-CRYPT rounds for new admin hashes; also the verification cap.
pub const HASH_ROUNDS: u32 = 100_000;
pub const MAX_USERNAME_BYTES: usize = 64;
pub const MIN_PASSWORD_BYTES: usize = 12;
pub const MAX_PASSWORD_BYTES: usize = 1024;
const SALT_BYTES: usize = 12;
const DB_TIMEOUT: Duration = Duration::from_secs(5);
const HASH_FAILED: &str = "cannot hash the admin password";

/// Lower-case and validate an admin username: 1-64 bytes of `[a-z0-9._-]`.
/// '@' is never allowed, so a username can never be a mailbox address.
pub fn normalize_username(username: &str) -> Option<String> {
    let username = username.to_ascii_lowercase();
    let valid = (1..=MAX_USERNAME_BYTES).contains(&username.len())
        && username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        });
    valid.then_some(username)
}

/// Policy for new or changed admin passwords.
pub fn check_new_password(password: &[u8]) -> Result<(), &'static str> {
    if (MIN_PASSWORD_BYTES..=MAX_PASSWORD_BYTES).contains(&password.len()) {
        Ok(())
    } else {
        Err("admin password must be 12 to 1024 bytes")
    }
}

/// SHA512-CRYPT hash with [`HASH_ROUNDS`] and a random salt.
pub fn hash_password(password: &[u8]) -> Result<String, &'static str> {
    hash_with_rounds(password, HASH_ROUNDS)
}

pub(crate) fn hash_with_rounds(password: &[u8], rounds: u32) -> Result<String, &'static str> {
    let mut salt = [0u8; SALT_BYTES];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut salt)
        .map_err(|_| HASH_FAILED)?;
    let params = Params::new(rounds).map_err(|_| HASH_FAILED)?;
    ShaCrypt::SHA512
        .hash_password_customized(password, &salt, None, None, params)
        .map(|hash| hash.to_string())
        .map_err(|_| HASH_FAILED)
}

/// Production lookup through the `rmail_app`-only SQL functions.
pub struct PgAdminUsers {
    pool: PgPool,
}

impl PgAdminUsers {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl AdminUserLookup for PgAdminUsers {
    fn lookup(&self, username: &str) -> LookupFuture<'_> {
        let username = username.to_owned();
        Box::pin(async move {
            let row: Option<(i64, String, bool)> = tokio::time::timeout(
                DB_TIMEOUT,
                sqlx::query_as("SELECT id,password_hash,disabled FROM rmail.admin_user_lookup($1)")
                    .bind(&username)
                    .fetch_optional(&self.pool),
            )
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
            Ok(row.map(|(id, password_hash, disabled)| AdminRecord {
                id,
                password_hash,
                disabled,
            }))
        })
    }

    fn record_login(&self, id: i64) -> RecordFuture<'_> {
        Box::pin(async move {
            // Best effort: a failed timestamp update never blocks a verified login.
            let _ = tokio::time::timeout(
                DB_TIMEOUT,
                sqlx::query("SELECT rmail.admin_user_record_login($1)")
                    .bind(id)
                    .execute(&self.pool),
            )
            .await;
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminCommand {
    Add(String),
    Passwd(String),
    Disable(String),
    Enable(String),
    Delete(String),
    List,
}

/// Parse the arguments after `admin` (including the literal `admin`).
pub fn parse(args: &[OsString]) -> Result<AdminCommand, String> {
    let words: Vec<&str> = args
        .iter()
        .map(|value| value.to_str().ok_or(USAGE))
        .collect::<Result<_, _>>()?;
    let name = |raw: &str| {
        normalize_username(raw).ok_or_else(|| {
            "invalid admin username: use 1-64 characters a-z 0-9 . _ - (no @)".to_owned()
        })
    };
    Ok(match words.as_slice() {
        ["admin", "list"] => AdminCommand::List,
        ["admin", "add", user] => AdminCommand::Add(name(user)?),
        ["admin", "passwd", user] => AdminCommand::Passwd(name(user)?),
        ["admin", "disable", user] => AdminCommand::Disable(name(user)?),
        ["admin", "enable", user] => AdminCommand::Enable(name(user)?),
        ["admin", "delete", user] => AdminCommand::Delete(name(user)?),
        _ => return Err(USAGE.to_owned()),
    })
}

pub async fn run(args: &[OsString]) -> Result<(), String> {
    let command = parse(args)?;
    // Read and hash before connecting; the password never touches argv or env.
    let hash = match &command {
        AdminCommand::Add(_) | AdminCommand::Passwd(_) => {
            let password = read_password()?;
            check_new_password(&password)?;
            Some(hash_password(&password)?)
        }
        _ => None,
    };
    let url = std::env::var("MIGRATION_DATABASE_URL")
        .map_err(|_| "MIGRATION_DATABASE_URL is required and must be valid Unicode")?;
    let options = url
        .parse::<PgConnectOptions>()
        .map_err(|_| "invalid migration database configuration")?
        .options([
            ("search_path", "rmail,pg_catalog"),
            ("statement_timeout", "10000"),
        ])
        .disable_statement_logging();
    let mut db = tokio::time::timeout(DB_TIMEOUT, PgConnection::connect_with(&options))
        .await
        .map_err(|_| "migration database connection timed out")?
        .map_err(|_| "migration database connection failed")?;
    let failed =
        |_| "admin user operation failed; run `rmail migrate` and check MIGRATION_DATABASE_URL";
    let mut out = std::io::stdout().lock();
    let changed = match &command {
        AdminCommand::List => {
            let rows: Vec<(String, bool, String, Option<String>)> = sqlx::query_as(
                "SELECT username,disabled,
                    to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                    to_char(last_login_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
                 FROM rmail.admin_users ORDER BY username",
            )
            .fetch_all(&mut db)
            .await
            .map_err(failed)?;
            writeln!(out, "username\tdisabled\tcreated\tlast_login").map_err(|_| "write failed")?;
            for (username, disabled, created, last_login) in rows {
                let last_login = last_login.unwrap_or_else(|| "-".to_owned());
                writeln!(out, "{username}\t{disabled}\t{created}\t{last_login}")
                    .map_err(|_| "write failed")?;
            }
            return Ok(());
        }
        AdminCommand::Add(user) => {
            let inserted = sqlx::query(
                "INSERT INTO rmail.admin_users(username,password_hash) VALUES($1,$2)
                 ON CONFLICT (username) DO NOTHING",
            )
            .bind(user)
            .bind(hash.as_deref())
            .execute(&mut db)
            .await
            .map_err(failed)?;
            if inserted.rows_affected() == 0 {
                return Err(format!("admin user {user} already exists"));
            }
            writeln!(out, "added admin user {user}")
        }
        AdminCommand::Passwd(user) => {
            update(&mut db, "UPDATE rmail.admin_users SET password_hash=$2,updated_at=clock_timestamp() WHERE username=$1", user, hash.as_deref()).await?;
            writeln!(out, "changed password of admin user {user}")
        }
        AdminCommand::Disable(user) => {
            update(&mut db, "UPDATE rmail.admin_users SET disabled=true,updated_at=clock_timestamp() WHERE username=$1", user, None).await?;
            writeln!(out, "disabled admin user {user}")
        }
        AdminCommand::Enable(user) => {
            update(&mut db, "UPDATE rmail.admin_users SET disabled=false,updated_at=clock_timestamp() WHERE username=$1", user, None).await?;
            writeln!(out, "enabled admin user {user}")
        }
        AdminCommand::Delete(user) => {
            let deleted = sqlx::query("DELETE FROM rmail.admin_users WHERE username=$1")
                .bind(user)
                .execute(&mut db)
                .await
                .map_err(failed)?;
            if deleted.rows_affected() == 0 {
                return Err(format!("no admin user {user}"));
            }
            writeln!(out, "deleted admin user {user}")
        }
    };
    changed.map_err(|_| "write failed".to_owned())
}

async fn update(
    db: &mut PgConnection,
    sql: &'static str,
    user: &str,
    hash: Option<&str>,
) -> Result<(), String> {
    let mut query = sqlx::query(sql).bind(user);
    if let Some(hash) = hash {
        query = query.bind(hash);
    }
    let updated = query.execute(db).await.map_err(|_| {
        "admin user operation failed; run `rmail migrate` and check MIGRATION_DATABASE_URL"
            .to_owned()
    })?;
    if updated.rows_affected() == 0 {
        return Err(format!("no admin user {user}"));
    }
    Ok(())
}

/// Read one password line from stdin. On a terminal the prompt goes to stderr
/// and echo is switched off with `stty`; the password is never echoed or logged.
fn read_password() -> Result<Zeroizing<Vec<u8>>, String> {
    use std::io::IsTerminal;
    let stdin = std::io::stdin();
    let terminal = stdin.is_terminal();
    if terminal {
        eprint!("Admin password: ");
        if !stty("-echo") {
            return Err("cannot disable terminal echo; pipe the password on stdin".to_owned());
        }
    }
    let mut line = Zeroizing::new(Vec::new());
    let read = stdin
        .lock()
        .take(MAX_PASSWORD_BYTES as u64 + 3)
        .read_until(b'\n', &mut line);
    if terminal {
        stty("echo");
        eprintln!();
    }
    read.map_err(|_| "cannot read the admin password from stdin")?;
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    Ok(line)
}

fn stty(mode: &str) -> bool {
    std::process::Command::new("stty")
        .arg(mode)
        .stdin(std::process::Stdio::inherit())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames_are_lowercase_bounded_and_never_addresses() {
        assert_eq!(
            normalize_username("Ops.Admin_1-x").as_deref(),
            Some("ops.admin_1-x")
        );
        assert_eq!(
            normalize_username(&"a".repeat(64)).as_deref(),
            Some(&*"a".repeat(64))
        );
        for bad in [
            "",
            "admin@example.test",
            "@",
            "a b",
            " admin",
            "admin\n",
            "ädmin",
            "admin+x",
            &"a".repeat(65),
        ] {
            assert_eq!(normalize_username(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn new_password_policy_is_12_to_1024_bytes() {
        assert!(check_new_password(&[b'x'; 11]).is_err());
        assert!(check_new_password(&[b'x'; 12]).is_ok());
        assert!(check_new_password(&[b'x'; 1024]).is_ok());
        assert!(check_new_password(&[b'x'; 1025]).is_err());
    }

    #[test]
    fn created_hashes_round_trip_through_password_verify() {
        let hash = hash_password(b"correct horse battery").unwrap();
        assert!(hash.starts_with("$6$rounds=100000$"), "{hash}");
        let prepared = crate::password_verify::prepare_sha512(&hash, HASH_ROUNDS).unwrap();
        assert_eq!(prepared.rounds(), HASH_ROUNDS);
        assert_eq!(prepared.verify(b"correct horse battery"), Ok(true));
        assert_eq!(prepared.verify(b"correct horse batter"), Ok(false));
        // Salts are random.
        assert_ne!(
            hash_with_rounds(b"x", 1_000).unwrap(),
            hash_with_rounds(b"x", 1_000).unwrap()
        );
    }

    #[test]
    fn cli_parses_commands_and_rejects_mailbox_names() {
        let args = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(parse(&args(&["admin", "list"])), Ok(AdminCommand::List));
        assert_eq!(
            parse(&args(&["admin", "add", "Root"])),
            Ok(AdminCommand::Add("root".into()))
        );
        assert_eq!(
            parse(&args(&["admin", "delete", "ops"])),
            Ok(AdminCommand::Delete("ops".into()))
        );
        assert!(parse(&args(&["admin", "add", "root@example.test"])).is_err());
        assert!(parse(&args(&["admin", "add", "root", "password"])).is_err());
        assert!(parse(&args(&["admin"])).is_err());
    }
}
