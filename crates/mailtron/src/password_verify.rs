//! Bounded SHA512-CRYPT verification of preserved legacy password hashes.

use sha_crypt::{PasswordHashRef, PasswordVerifier, ShaCrypt};

const DEFAULT_ROUNDS: u32 = 5_000;
const MAX_ROUNDS: u32 = 1_000_000;
// Includes space for a 10-digit rounds field and the longest supported salt.
const MAX_RAW_HASH_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PasswordError {
    Unsupported,
    Malformed,
    CostExceeded,
}

pub(crate) struct PreparedHash<'a> {
    hash: &'a PasswordHashRef,
    rounds: u32,
}

pub(crate) fn prepare_sha512(
    hash: &str,
    max_rounds: u32,
) -> Result<PreparedHash<'_>, PasswordError> {
    // Strip at most one explicit Dovecot scheme. CRYPT is supported only when
    // its inner identifier selects SHA512-CRYPT, never arbitrary libc schemes.
    let raw = hash
        .strip_prefix("{SHA512-CRYPT}")
        .or_else(|| hash.strip_prefix("{CRYPT}"))
        .unwrap_or(hash);
    let fields = raw.strip_prefix("$6$").ok_or(PasswordError::Unsupported)?;
    if raw.len() > MAX_RAW_HASH_BYTES {
        return Err(PasswordError::Malformed);
    }

    let mut fields = fields.split('$');
    let first = fields.next().ok_or(PasswordError::Malformed)?;
    let (rounds, salt) = if let Some(decimal) = first.strip_prefix("rounds=") {
        if decimal.is_empty() || !decimal.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(PasswordError::Malformed);
        }
        let rounds = decimal
            .parse::<u32>()
            .map_err(|_| PasswordError::CostExceeded)?;
        if rounds < 1_000 {
            return Err(PasswordError::Malformed);
        }
        (rounds, fields.next().ok_or(PasswordError::Malformed)?)
    } else {
        (DEFAULT_ROUNDS, first)
    };
    if rounds > MAX_ROUNDS || rounds > max_rounds {
        return Err(PasswordError::CostExceeded);
    }
    if salt.is_empty() || salt.len() > 16 || !salt.bytes().all(is_crypt_character) {
        return Err(PasswordError::Malformed);
    }

    let checksum = fields.next().ok_or(PasswordError::Malformed)?;
    if fields.next().is_some()
        || checksum.len() != 86
        || !checksum.bytes().all(is_crypt_character)
        // SHA-crypt base64 is little-endian. Only two significant bits remain
        // in the last character of an encoded 64-byte checksum.
        || !matches!(checksum.as_bytes().last(), Some(b'.' | b'/' | b'0' | b'1'))
    {
        return Err(PasswordError::Malformed);
    }

    let hash = PasswordHashRef::new(raw).map_err(|_| PasswordError::Malformed)?;
    Ok(PreparedHash { hash, rounds })
}

fn is_crypt_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'/')
}

impl PreparedHash<'_> {
    pub(crate) fn rounds(&self) -> u32 {
        self.rounds
    }

    /// The caller must bound password length before scheduling hashing work.
    /// Password bytes are passed unchanged to the library's constant-time verifier.
    pub(crate) fn verify(&self, password: &[u8]) -> Result<bool, PasswordError> {
        match ShaCrypt::SHA512.verify_password(password, self.hash) {
            Ok(()) => Ok(true),
            Err(sha_crypt::password_hash::Error::PasswordInvalid) => Ok(false),
            Err(_) => Err(PasswordError::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Public synthetic fixture also exercised against Dovecot in dovecot_identity.rs.
    const PASSWORD: &[u8] = b"Mailtron-synthetic-login-42";
    const HASH: &str = "$6$MailtronTest$CDf1EsS1JQHCMCbqPlUbCYMDvVHvCbIo02hJ7CCAeX10fLrxtIekp8Q65jIo2hNeOYHzMcjUDELXa1.Dwn8s60";
    const CHECKSUM: &str =
        "CDf1EsS1JQHCMCbqPlUbCYMDvVHvCbIo02hJ7CCAeX10fLrxtIekp8Q65jIo2hNeOYHzMcjUDELXa1.Dwn8s60";

    fn assert_error(hash: &str, limit: u32, expected: PasswordError) {
        assert!(matches!(prepare_sha512(hash, limit), Err(error) if error == expected));
    }

    #[test]
    fn known_dovecot_password_and_supported_prefixes_verify() {
        for prefix in ["", "{SHA512-CRYPT}", "{CRYPT}"] {
            let hash = format!("{prefix}{HASH}");
            let prepared = prepare_sha512(&hash, 5_000).unwrap();
            assert_eq!(prepared.rounds(), 5_000);
            assert_eq!(prepared.verify(PASSWORD), Ok(true));
            assert_eq!(prepared.verify(b"wrong-password"), Ok(false));
        }
    }

    #[test]
    fn password_bytes_are_not_trimmed_or_truncated() {
        let prepared = prepare_sha512(HASH, 5_000).unwrap();
        for password in [
            b" Mailtron-synthetic-login-42".as_slice(),
            b"Mailtron-synthetic-login-42 ",
            b"Mailtron-synthetic-login-42\n",
            b"Mailtron-synthetic-login-42\0",
            b"Mailtron-synthetic-login-42\xff",
            b"",
        ] {
            assert_eq!(prepared.verify(password), Ok(false));
        }
    }

    #[test]
    fn explicit_rounds_match_upstream_known_vector() {
        let hash = "$6$rounds=5000$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1";
        let prepared = prepare_sha512(hash, 5_000).unwrap();
        assert_eq!(prepared.rounds(), 5_000);
        assert_eq!(prepared.verify(b"Hello world!"), Ok(true));
    }

    #[test]
    fn rejects_other_schemes_and_never_recursively_strips_prefixes() {
        for hash in [
            "{PLAIN}password",
            "$5$salt$checksum",
            "{SHA512-CRYPT}$5$salt$checksum",
            "{CRYPT}$1$salt$checksum",
            "{SHA512-CRYPT}{CRYPT}$6$salt$checksum",
            "{sha512-crypt}$6$salt$checksum",
            "",
        ] {
            assert_error(hash, 1_000_000, PasswordError::Unsupported);
        }
    }

    #[test]
    fn rejects_invalid_structure_salt_and_checksum_before_work() {
        for hash in [
            format!("{HASH}$"),
            format!("{HASH}$extra"),
            format!("$6$$peek${CHECKSUM}"),
            format!("$6$${CHECKSUM}"),
            format!("$6$abcdefghijklmnopq${CHECKSUM}"),
            format!("$6$salt+${CHECKSUM}"),
            format!("$6$sält${CHECKSUM}"),
            format!("$6$salt\0${CHECKSUM}"),
            "$6$salt".to_owned(),
            "$6$salt$".to_owned(),
            format!("$6$salt${}", &CHECKSUM[..85]),
            format!("$6$salt${CHECKSUM}."),
            format!("$6$salt$+{}", &CHECKSUM[1..]),
            format!("$6$salt${}z", &CHECKSUM[..85]),
            format!("$6$rounds=+5000$salt${CHECKSUM}"),
            format!("$6$rounds=-5000$salt${CHECKSUM}"),
            format!("$6$rounds=$salt${CHECKSUM}"),
            format!("$6$rounds=5x00$salt${CHECKSUM}"),
            format!("$6$rounds=999$salt${CHECKSUM}"),
        ] {
            assert_error(&hash, 1_000_000, PasswordError::Malformed);
        }
    }

    #[test]
    fn bounds_explicit_default_and_overflowing_rounds_before_verification() {
        assert_error(HASH, 4_999, PasswordError::CostExceeded);
        for rounds in ["1000001", "999999999", "4294967296"] {
            let hash = format!("$6$rounds={rounds}$salt${CHECKSUM}");
            assert_error(&hash, u32::MAX, PasswordError::CostExceeded);
        }
        let hash = format!("$6$rounds=6000$salt${CHECKSUM}");
        assert_error(&hash, 5_000, PasswordError::CostExceeded);
        for rounds in [1_000, 1_000_000] {
            let hash = format!("$6$rounds={rounds}$salt${CHECKSUM}");
            assert_eq!(prepare_sha512(&hash, rounds).unwrap().rounds(), rounds);
        }
    }
}
