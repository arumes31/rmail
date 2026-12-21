//! Encryption at rest for secrets the server must read back (relay
//! passwords, TOTP seeds). AES-256-GCM with the key from the file named by
//! `RMAIL_SECRET_KEY_FILE` (32 raw bytes, or base64 of 32 bytes:
//! `openssl rand -base64 32`).
//!
//! Stored form: `v1:` + base64(nonce | ciphertext+tag). The `context` string
//! is bound as associated data, so a value sealed for one purpose cannot be
//! replayed as another. Values without the prefix are legacy plaintext and
//! pass through [`open`] unchanged; without a key file [`seal`] stores
//! plaintext (the server starts without one only with
//! `RMAIL_ALLOW_PLAINTEXT_SECRETS=true`). Once a key is configured,
//! [`legacy_plaintext`] seals what was stored before.

use std::path::Path;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

pub const KEY_FILE_ENV: &str = "RMAIL_SECRET_KEY_FILE";
const PREFIX: &str = "v1:";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretError {
    /// A sealed value but no (readable) key file.
    NoKey,
    /// Bad key, bad encoding, wrong key or tampered value.
    Invalid,
    Random,
    /// The key file is readable or writable by group or others.
    Permissive,
}

impl std::fmt::Display for SecretError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::NoKey => "secret key file missing or unreadable",
            Self::Invalid => "secret value or key is invalid",
            Self::Random => "random number generator failed",
            Self::Permissive => "secret key file is accessible by group or others (chmod 600)",
        })
    }
}

impl std::error::Error for SecretError {}

pub struct SecretBox {
    key: LessSafeKey,
    /// Root of the MAC keys of [`mac_key`], kept apart from the cipher key.
    mac: ring::hmac::Key,
}

impl SecretBox {
    pub fn from_key_bytes(bytes: &[u8]) -> Result<Self, SecretError> {
        let key = UnboundKey::new(&AES_256_GCM, bytes).map_err(|_| SecretError::Invalid)?;
        Ok(Self {
            key: LessSafeKey::new(key),
            mac: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, bytes),
        })
    }

    pub fn from_key_file(path: &Path) -> Result<Self, SecretError> {
        use std::io::Read as _;
        let file = std::fs::File::open(path).map_err(|_| SecretError::NoKey)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = file
                .metadata()
                .map_err(|_| SecretError::NoKey)?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(SecretError::Permissive);
            }
        }
        let mut raw = Zeroizing::new(Vec::new());
        file.take(4096)
            .read_to_end(&mut raw)
            .map_err(|_| SecretError::NoKey)?;
        if raw.len() == 32 {
            return Self::from_key_bytes(&raw);
        }
        let text = std::str::from_utf8(&raw).map_err(|_| SecretError::Invalid)?;
        let key = Zeroizing::new(
            STANDARD
                .decode(text.trim())
                .map_err(|_| SecretError::Invalid)?,
        );
        Self::from_key_bytes(&key)
    }

    pub fn seal(&self, context: &str, plain: &str) -> Result<String, SecretError> {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| SecretError::Random)?;
        let mut body = Zeroizing::new(plain.as_bytes().to_vec());
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context.as_bytes()),
                &mut *body,
            )
            .map_err(|_| SecretError::Invalid)?;
        let mut sealed = Vec::with_capacity(NONCE_LEN + body.len());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&body);
        Ok(format!("{PREFIX}{}", STANDARD.encode(sealed)))
    }

    /// Decrypt a sealed value; legacy plaintext (no `v1:`) passes through.
    pub fn open(&self, context: &str, stored: &str) -> Result<String, SecretError> {
        let Some(encoded) = stored.strip_prefix(PREFIX) else {
            return Ok(stored.to_owned());
        };
        let mut bytes = Zeroizing::new(STANDARD.decode(encoded).map_err(|_| SecretError::Invalid)?);
        if bytes.len() < NONCE_LEN + AES_256_GCM.tag_len() {
            return Err(SecretError::Invalid);
        }
        let (nonce, body) = bytes.split_at_mut(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| SecretError::Invalid)?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(context.as_bytes()), body)
            .map_err(|_| SecretError::Invalid)?;
        String::from_utf8(plain.to_vec()).map_err(|_| SecretError::Invalid)
    }
}

/// True for values in the sealed format.
pub fn is_sealed(stored: &str) -> bool {
    stored.starts_with(PREFIX)
}

static GLOBAL: OnceLock<Result<Option<SecretBox>, SecretError>> = OnceLock::new();

fn global() -> Result<Option<&'static SecretBox>, SecretError> {
    GLOBAL
        .get_or_init(
            || match std::env::var_os(KEY_FILE_ENV).filter(|v| !v.is_empty()) {
                Some(path) => SecretBox::from_key_file(Path::new(&path)).map(Some),
                None => Ok(None),
            },
        )
        .as_ref()
        .map(Option::as_ref)
        .map_err(|error| *error)
}

/// Load the key at startup: `Ok(false)` when no key file is configured, an
/// error when one is configured but unusable.
pub fn configured() -> Result<bool, SecretError> {
    global().map(|key| key.is_some())
}

/// Seal with the configured key; without one, return the plaintext.
pub fn seal(context: &str, plain: &str) -> Result<String, SecretError> {
    match global()? {
        Some(key) => key.seal(context, plain),
        None => Ok(plain.to_owned()),
    }
}

impl SecretBox {
    /// An HMAC-SHA256 key for `context` (HMAC of the root key over the
    /// context): every purpose gets its own key, none is the cipher key.
    pub fn mac_key(&self, context: &str) -> ring::hmac::Key {
        let derived = ring::hmac::sign(&self.mac, format!("rmail mac\0{context}").as_bytes());
        ring::hmac::Key::new(ring::hmac::HMAC_SHA256, derived.as_ref())
    }
}

/// [`SecretBox::mac_key`] of the configured key; `Ok(None)` without one.
pub fn mac_key(context: &str) -> Result<Option<ring::hmac::Key>, SecretError> {
    Ok(global()?.map(|key| key.mac_key(context)))
}

/// How many stored secrets are plaintext (written before a key was
/// configured): admin two-factor seeds, relay passwords and the VAPID
/// private key. With `seal` and a configured key they are sealed in place
/// first; running it again finds none. Counts only: no value is returned or
/// logged.
pub async fn legacy_plaintext(pool: &sqlx::PgPool, seal: bool) -> Result<usize, &'static str> {
    let key = match seal {
        true => global().map_err(|_| "the secret key is unusable")?,
        false => None,
    };
    legacy_plaintext_with(pool, key).await
}

/// [`legacy_plaintext`] sealing with `key` (none: count only).
pub async fn legacy_plaintext_with(
    pool: &sqlx::PgPool,
    key: Option<&SecretBox>,
) -> Result<usize, &'static str> {
    Ok(crate::admin_users::legacy_totp(pool, key).await?
        + crate::relay_admin::legacy_passwords(pool, key).await?
        + crate::jmap::legacy_vapid(pool, key).await?
        + crate::webmail::push::legacy_endpoints(pool, key).await?)
}

/// Open a stored value (sealed or legacy plaintext).
pub fn open(context: &str, stored: &str) -> Result<String, SecretError> {
    match global()? {
        Some(key) => key.open(context, stored),
        None if is_sealed(stored) => Err(SecretError::NoKey),
        None => Ok(stored.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SecretBox {
        SecretBox::from_key_bytes(&[7u8; 32]).unwrap()
    }

    #[test]
    fn roundtrip_with_fresh_nonces() {
        let key = key();
        let first = key.seal("relay", "hunter2").unwrap();
        let second = key.seal("relay", "hunter2").unwrap();
        assert!(first.starts_with("v1:") && first != second);
        assert!(!first.contains("hunter2"));
        assert_eq!(key.open("relay", &first).unwrap(), "hunter2");
        assert_eq!(
            key.open("relay", &key.seal("relay", "").unwrap()).unwrap(),
            ""
        );
    }

    #[test]
    fn tampering_wrong_key_and_wrong_context_are_refused() {
        let key = key();
        let sealed = key.seal("relay", "hunter2").unwrap();
        let mut bytes = STANDARD.decode(&sealed[3..]).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let tampered = format!("v1:{}", STANDARD.encode(bytes));
        assert_eq!(key.open("relay", &tampered), Err(SecretError::Invalid));
        assert_eq!(key.open("totp", &sealed), Err(SecretError::Invalid));
        let other = SecretBox::from_key_bytes(&[8u8; 32]).unwrap();
        assert_eq!(other.open("relay", &sealed), Err(SecretError::Invalid));
        assert_eq!(key.open("relay", "v1:AAAA"), Err(SecretError::Invalid));
        assert_eq!(key.open("relay", "v1:!!"), Err(SecretError::Invalid));
    }

    #[test]
    fn legacy_plaintext_passes_through() {
        assert_eq!(key().open("relay", "plain-old").unwrap(), "plain-old");
        assert!(!is_sealed("plain-old"));
    }

    #[test]
    fn key_files_accept_raw_or_base64_and_refuse_short_keys() {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("raw");
        std::fs::write(&raw, [9u8; 32]).unwrap();
        let encoded = dir.path().join("b64");
        std::fs::write(&encoded, format!("{}\n", STANDARD.encode([9u8; 32]))).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |path: &Path, mode| {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
            };
            mode(&raw, 0o640);
            assert_eq!(
                SecretBox::from_key_file(&raw).err(),
                Some(SecretError::Permissive)
            );
            mode(&raw, 0o400);
            mode(&encoded, 0o600);
        }
        let sealed = SecretBox::from_key_file(&raw)
            .unwrap()
            .seal("x", "v")
            .unwrap();
        assert_eq!(
            SecretBox::from_key_file(&encoded)
                .unwrap()
                .open("x", &sealed)
                .unwrap(),
            "v"
        );
        let short = dir.path().join("short");
        std::fs::write(&short, STANDARD.encode([1u8; 16])).unwrap();
        assert!(SecretBox::from_key_file(&short).is_err());
        assert_eq!(
            SecretBox::from_key_file(&dir.path().join("missing")).err(),
            Some(SecretError::NoKey)
        );
    }
}
