//! Bounded, I/O-free Sender Rewriting Scheme (SRS) for envelope senders.
//!
//! This module implements the guarded SRS0/SRS1 wire forms produced by
//! libsrs2 and `Mail::SRS::Guarded`, including their HMAC-SHA1-based hash and
//! two-character base32 timestamp. It performs no DNS, network, filesystem,
//! clock or SMTP I/O: the caller supplies the current Unix time and decides
//! when forwarding or reversal is appropriate.
//!
//! # Supported wire forms
//!
//! ```text
//! SRS0=<hash>=<timestamp>=<original-domain>=<original-local>@<forwarder-domain>
//! SRS1=<hash>=<prior-forwarder-domain>=<preserved-srs0-local-part>@<forwarder-domain>
//! ```
//!
//! - The tag is `SRS0` or `SRS1`, matched case-insensitively, and is mandatory.
//!   Legacy untagged addresses and the `SRS0+`/`SRS0-` separator variants are
//!   not accepted; the separator is always `=`.
//! - The hash is the leading `hash_length` characters (default 4) of the
//!   standard base64 encoding of `HMAC-SHA1`. Each hashed string is ASCII
//!   lowercased first, and the strings are concatenated without separators, as
//!   in libsrs2 and `Mail::SRS`. Four characters provide 24 bits.
//! - The timestamp is exactly two base32 characters (`A`-`Z`, `2`-`7`) holding
//!   `floor(unix_seconds / 86400) mod 1024`, most significant character first.
//!   `SRS0` carries a timestamp; `SRS1` does not.
//! - `SRS1` preserves an already-rewritten local part. When wrapping an
//!   `SRS0` address, the original local part after the `SRS0` tag (including
//!   its leading `=`) is stored as the `SRS1` user field, and the `SRS1` host
//!   is the prior forwarder's domain (the domain of the `SRS0` address), not
//!   the original sender's domain. This is why a double `=` appears in the
//!   common form. Reversing `SRS1` returns the prior hop's `SRS0` address, not
//!   the original sender; the caller relays that address and the prior
//!   forwarder performs the final reversal.
//!
//! # Deliberate limitations
//!
//! - ASCII only. SMTPUTF8 local parts, internationalized domains, quoted
//!   local parts, comments, display names, angle brackets and source routes
//!   are rejected. This is an envelope mailbox module, not a general RFC 5322
//!   address parser.
//! - Exactly one `@` is accepted, and it must be the local/domain separator.
//!   A local part may not contain `@`.
//! - Original local parts are limited to 64 bytes and domains to 255 bytes.
//!   Rewritten local parts may be up to 768 bytes and complete addresses up
//!   to 1024 bytes, which bounds all parsing work.
//! - Only the guarded strategy is implemented. The older `Mail::SRS::Shortcut`
//!   re-compaction of an `SRS0` address into another `SRS0` address is not
//!   performed; an already-rewritten sender is wrapped as `SRS1`.
//! - Forwarding always rewrites. libsrs2's optional same-domain shortcut is a
//!   caller policy decision; this module does not silently return the input.
//! - A local part beginning with `SRS0=` or `SRS1=` is interpreted as an
//!   already-rewritten address. An original local part with that exact prefix
//!   is indistinguishable and may be rejected as malformed.
//! - Reversal does not know or verify the forwarder domain in the address.
//!   The caller must only pass addresses received for its own SRS domain.
//! - Reversal of `SRS1` verifies only the current hop's hash. It intentionally
//!   does not inspect or verify the preserved inner `SRS0` hash and timestamp,
//!   because that address belongs to a different forwarder and secret.
//! - SHA-1 and HMAC-SHA1 are provided solely for SRS wire compatibility. They
//!   are not a recommendation for new cryptographic protocols.
//!
//! # Security properties
//!
//! - Secrets are bounded to 16..=128 bytes, at most [`MAX_SECRETS`] are kept,
//!   and the buffer is zeroized on drop. The primary (first) secret signs new
//!   addresses; every configured secret is tried during verification so
//!   rotation does not invalidate in-flight bounces.
//! - Timestamps outside `0..=max_age_days` are rejected. A near-future
//!   timestamp appears as a large ring age and is rejected; the 1024-slot ring
//!   cannot distinguish a slot more than half a cycle ahead from an old slot.
//!   The configured maximum is bounded by [`MAX_MAX_AGE_DAYS`].
//! - Hash comparison is case-insensitive for interoperability and examines
//!   every byte and every configured secret without early exit. Input length
//!   limits are checked first; lengths themselves are not secret.
//! - All errors are typed values. No failure returns a partially rewritten or
//!   unverified address.

use std::fmt;

use zeroize::Zeroize;

/// Default number of days an `SRS0` timestamp remains valid.
pub const DEFAULT_MAX_AGE_DAYS: u16 = 21;
/// Maximum accepted `max_age_days` configuration value.
pub const MAX_MAX_AGE_DAYS: u16 = 365;
/// Default number of base64 characters in the wire hash (24 bits).
pub const DEFAULT_HASH_LENGTH: usize = 4;
/// Minimum supported wire hash length in base64 characters.
pub const MIN_HASH_LENGTH: usize = 4;
/// Maximum supported wire hash length in base64 characters.
pub const MAX_HASH_LENGTH: usize = 16;
/// Minimum accepted secret length in bytes.
pub const MIN_SECRET_BYTES: usize = 16;
/// Maximum accepted secret length in bytes.
pub const MAX_SECRET_BYTES: usize = 128;
/// Maximum number of retained secrets, including the signing secret.
pub const MAX_SECRETS: usize = 8;
/// Maximum original local-part length in bytes.
pub const MAX_LOCAL_PART_BYTES: usize = 64;
/// Maximum domain length in bytes.
pub const MAX_DOMAIN_BYTES: usize = 255;
/// Maximum length of a rewritten (SRS) local part in bytes.
pub const MAX_SRS_LOCAL_BYTES: usize = 768;
/// Maximum complete address length accepted or produced, in bytes.
pub const MAX_ADDRESS_BYTES: usize = 1024;
/// Seconds in one SRS timestamp tick.
pub const SECONDS_PER_DAY: u64 = 86_400;
/// Number of distinct two-character base32 timestamp slots.
pub const TIMESTAMP_SLOTS: u16 = 1024;

const TIMESTAMP_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Which SRS wire form was produced or consumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SrsKind {
    /// A single-hop rewrite containing the original sender.
    Srs0,
    /// A guarded rewrite containing a prior hop's `SRS0` address.
    Srs1,
}

impl SrsKind {
    /// Lowercase wire tag without the separator.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Srs0 => "srs0",
            Self::Srs1 => "srs1",
        }
    }
}

impl fmt::Display for SrsKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Srs0 => "SRS0",
            Self::Srs1 => "SRS1",
        })
    }
}

/// Validated bounds and hash policy.
///
/// Use [`SrsConfig::default`] for libsrs2-compatible defaults: 4 base64 hash
/// characters, minimum 4, and a 21-day maximum age.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SrsConfig {
    /// Maximum accepted timestamp age in days. `0` accepts only the current day.
    pub max_age_days: u16,
    /// Number of base64 hash characters emitted on forward.
    pub hash_length: usize,
    /// Minimum accepted wire hash length on reverse (at most `hash_length`).
    pub hash_min: usize,
}

impl Default for SrsConfig {
    fn default() -> Self {
        Self {
            max_age_days: DEFAULT_MAX_AGE_DAYS,
            hash_length: DEFAULT_HASH_LENGTH,
            hash_min: DEFAULT_HASH_LENGTH,
        }
    }
}

impl SrsConfig {
    /// Validate all bounds before they are installed in an [`Srs`] instance.
    pub fn validate(&self) -> Result<(), SrsError> {
        if self.max_age_days > MAX_MAX_AGE_DAYS {
            return Err(SrsError::InvalidMaxAge {
                days: self.max_age_days,
            });
        }
        if !(MIN_HASH_LENGTH..=MAX_HASH_LENGTH).contains(&self.hash_length) {
            return Err(SrsError::InvalidHashLength {
                length: self.hash_length,
            });
        }
        if self.hash_min < MIN_HASH_LENGTH || self.hash_min > self.hash_length {
            return Err(SrsError::InvalidHashMin {
                minimum: self.hash_min,
                hash_length: self.hash_length,
            });
        }
        Ok(())
    }
}

/// Typed SRS failure. No variant carries an unverified rewritten address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SrsError {
    /// No secrets were supplied.
    NoSecrets,
    /// A secret is outside [`MIN_SECRET_BYTES`]..=[`MAX_SECRET_BYTES`].
    SecretLength { len: usize },
    /// More than [`MAX_SECRETS`] secrets were supplied.
    TooManySecrets,
    /// `max_age_days` exceeds [`MAX_MAX_AGE_DAYS`].
    InvalidMaxAge { days: u16 },
    /// `hash_length` is outside [`MIN_HASH_LENGTH`]..=[`MAX_HASH_LENGTH`].
    InvalidHashLength { length: usize },
    /// `hash_min` is below [`MIN_HASH_LENGTH`] or above `hash_length`.
    InvalidHashMin { minimum: usize, hash_length: usize },
    /// The address was empty.
    AddressEmpty,
    /// The address exceeded [`MAX_ADDRESS_BYTES`].
    AddressTooLong { len: usize },
    /// The address contained a control, space or non-ASCII byte.
    AddressNotAscii,
    /// The address had no `@`.
    AddressMissingAt,
    /// The address had more than one `@`.
    AddressMultipleAt,
    /// The local part was empty.
    EmptyLocalPart,
    /// The local part exceeded its permitted length.
    LocalPartTooLong { len: usize },
    /// The original local part was not a supported ASCII dot-atom.
    LocalPartInvalid,
    /// The domain was empty.
    EmptyDomain,
    /// The domain exceeded [`MAX_DOMAIN_BYTES`].
    DomainTooLong { len: usize },
    /// The domain was not an ASCII hostname-like name.
    DomainInvalid,
    /// The forwarding alias was not a bare domain.
    InvalidAliasDomain,
    /// The local part did not begin with an `SRS0=` or `SRS1=` tag.
    NotSrsAddress,
    /// An `SRS0` local part was missing a mandatory field.
    MalformedSrs0,
    /// An `SRS1` local part was missing a mandatory field or user field form.
    MalformedSrs1,
    /// A wire hash was not base64 or was outside the supported length bounds.
    InvalidHashToken,
    /// A timestamp was not exactly two base32 characters.
    BadTimestamp,
    /// A timestamp was outside the configured maximum age window.
    TimestampOutOfWindow { age_days: u16, max_age_days: u16 },
    /// The hash did not verify under any configured secret.
    HashMismatch,
    /// A produced or recovered address exceeded [`MAX_ADDRESS_BYTES`].
    AddressOutputTooLong { len: usize },
}

impl fmt::Display for SrsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSecrets => formatter.write_str("at least one SRS secret is required"),
            Self::SecretLength { len } => write!(
                formatter,
                "SRS secret length {len} is outside {MIN_SECRET_BYTES}..={MAX_SECRET_BYTES} bytes"
            ),
            Self::TooManySecrets => {
                write!(formatter, "at most {MAX_SECRETS} SRS secrets are supported")
            }
            Self::InvalidMaxAge { days } => write!(
                formatter,
                "SRS max age {days} is outside 0..={MAX_MAX_AGE_DAYS} days"
            ),
            Self::InvalidHashLength { length } => write!(
                formatter,
                "SRS hash length {length} is outside {MIN_HASH_LENGTH}..={MAX_HASH_LENGTH}"
            ),
            Self::InvalidHashMin {
                minimum,
                hash_length,
            } => write!(
                formatter,
                "SRS hash minimum {minimum} is outside {MIN_HASH_LENGTH}..={hash_length}"
            ),
            Self::AddressEmpty => formatter.write_str("address is empty"),
            Self::AddressTooLong { len } => {
                write!(
                    formatter,
                    "address length {len} exceeds {MAX_ADDRESS_BYTES} bytes"
                )
            }
            Self::AddressNotAscii => {
                formatter.write_str("address contains a control, space or non-ASCII byte")
            }
            Self::AddressMissingAt => formatter.write_str("address has no @ separator"),
            Self::AddressMultipleAt => formatter.write_str("address has more than one @ separator"),
            Self::EmptyLocalPart => formatter.write_str("address local part is empty"),
            Self::LocalPartTooLong { len } => write!(
                formatter,
                "address local part length {len} exceeds {MAX_LOCAL_PART_BYTES} bytes"
            ),
            Self::LocalPartInvalid => formatter.write_str("address local part is not valid"),
            Self::EmptyDomain => formatter.write_str("address domain is empty"),
            Self::DomainTooLong { len } => {
                write!(
                    formatter,
                    "address domain length {len} exceeds {MAX_DOMAIN_BYTES} bytes"
                )
            }
            Self::DomainInvalid => formatter.write_str("address domain is not valid"),
            Self::InvalidAliasDomain => {
                formatter.write_str("forwarding alias must be a bare valid domain")
            }
            Self::NotSrsAddress => formatter.write_str("address is not an SRS0 or SRS1 address"),
            Self::MalformedSrs0 => formatter.write_str("malformed SRS0 local part"),
            Self::MalformedSrs1 => formatter.write_str("malformed SRS1 local part"),
            Self::InvalidHashToken => formatter.write_str("invalid SRS hash token"),
            Self::BadTimestamp => formatter.write_str("invalid SRS timestamp"),
            Self::TimestampOutOfWindow {
                age_days,
                max_age_days,
            } => write!(
                formatter,
                "SRS timestamp age {age_days} is outside the {max_age_days}-day window"
            ),
            Self::HashMismatch => formatter.write_str("SRS hash does not match"),
            Self::AddressOutputTooLong { len } => {
                write!(
                    formatter,
                    "resulting address length {len} exceeds {MAX_ADDRESS_BYTES} bytes"
                )
            }
        }
    }
}

impl std::error::Error for SrsError {}

/// Evidence returned by [`Srs::forward`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forwarded {
    /// The complete rewritten address.
    pub address: String,
    /// `Srs0` for a new rewrite, `Srs1` when wrapping an SRS address.
    pub kind: SrsKind,
    /// Timestamp slot for `Srs0`; `None` for `Srs1`.
    pub timestamp_days: Option<u16>,
    /// Two-character timestamp token for `Srs0`; `None` for `Srs1`.
    pub timestamp_token: Option<String>,
    /// The truncated base64 wire hash included in `address`.
    pub short_hash: String,
}

/// Evidence returned by [`Srs::reverse`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reversed {
    /// The recovered address: the original sender for `Srs0`, or the prior
    /// hop's `SRS0` address for `Srs1`.
    pub address: String,
    /// The verified input form.
    pub kind: SrsKind,
    /// Timestamp slot for `Srs0`; `None` for `Srs1`.
    pub timestamp_days: Option<u16>,
    /// Two-character timestamp token for `Srs0`; `None` for `Srs1`.
    pub timestamp_token: Option<String>,
    /// Verified timestamp age for `Srs0`; `None` for `Srs1`.
    pub age_days: Option<u16>,
    /// The verified base64 wire hash.
    pub short_hash: String,
}

/// A configured SRS rewriting engine.
///
/// Secrets are retained in the order supplied. The first signs new addresses;
/// all of them are accepted by [`Srs::reverse`] for rotation.
pub struct Srs {
    secrets: Vec<Vec<u8>>,
    config: SrsConfig,
}

impl fmt::Debug for Srs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Srs")
            .field("secret_count", &self.secrets.len())
            .field("config", &self.config)
            .finish()
    }
}

impl Drop for Srs {
    fn drop(&mut self) {
        for secret in &mut self.secrets {
            secret.zeroize();
        }
    }
}

impl Srs {
    /// Create an engine with one secret and default policy.
    pub fn new(secret: &str) -> Result<Self, SrsError> {
        Self::with_config(secret, SrsConfig::default())
    }

    /// Create an engine with one secret and an explicit policy.
    pub fn with_config(secret: &str, config: SrsConfig) -> Result<Self, SrsError> {
        Self::with_secrets([secret], config)
    }

    /// Create an engine with one or more secrets and an explicit policy.
    ///
    /// The first secret signs new addresses; every secret verifies.
    pub fn with_secrets<I, S>(secrets: I, config: SrsConfig) -> Result<Self, SrsError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        config.validate()?;
        let mut stored = Vec::new();
        for secret in secrets {
            if stored.len() == MAX_SECRETS {
                return Err(SrsError::TooManySecrets);
            }
            let secret = secret.as_ref();
            validate_secret(secret)?;
            stored.push(secret.as_bytes().to_vec());
        }
        if stored.is_empty() {
            return Err(SrsError::NoSecrets);
        }
        Ok(Self {
            secrets: stored,
            config,
        })
    }

    /// Append a rotation secret. New addresses continue to use the first one.
    pub fn add_secret(&mut self, secret: &str) -> Result<(), SrsError> {
        if self.secrets.len() == MAX_SECRETS {
            return Err(SrsError::TooManySecrets);
        }
        validate_secret(secret)?;
        self.secrets.push(secret.as_bytes().to_vec());
        Ok(())
    }

    /// Current policy.
    pub fn config(&self) -> SrsConfig {
        self.config
    }

    /// Number of retained secrets, without revealing their contents.
    pub fn secret_count(&self) -> usize {
        self.secrets.len()
    }

    /// Rewrite `sender` for forwarding through `alias_domain`.
    ///
    /// A regular sender becomes `SRS0`; a sender whose local part is already
    /// `SRS0` or `SRS1` becomes `SRS1`. `now_unix_secs` is only used for a new
    /// `SRS0` timestamp. The alias must be a bare ASCII domain.
    pub fn forward(
        &self,
        sender: &str,
        alias_domain: &str,
        now_unix_secs: u64,
    ) -> Result<Forwarded, SrsError> {
        validate_alias_domain(alias_domain)?;
        let mailbox = split_mailbox(sender, MAX_SRS_LOCAL_BYTES)?;

        match srs_tag(mailbox.local) {
            Some(SrsKind::Srs0) => {
                parse_srs0_fields(mailbox.local)?;
                // The prior hop's hash is deliberately not verified; it belongs
                // to the prior forwarder's secret. Preserve the local part after
                // "SRS0", including its leading separator.
                let preserved_user = &mailbox.local["SRS0".len()..];
                let hash = self.hash_token(&[mailbox.domain, preserved_user]);
                let local = format!("SRS1={hash}={}={preserved_user}", mailbox.domain);
                self.finish_forward(local, alias_domain, SrsKind::Srs1, hash, None, None)
            }
            Some(SrsKind::Srs1) => {
                let inner = parse_srs1_fields(mailbox.local)?;
                // Re-sign the preserved host/user pair for this hop. This is
                // the guarded flattening performed by Mail::SRS::Guarded.
                let hash = self.hash_token(&[inner.host, inner.user]);
                let local = format!("SRS1={hash}={}={}", inner.host, inner.user);
                self.finish_forward(local, alias_domain, SrsKind::Srs1, hash, None, None)
            }
            None => {
                validate_original_local(mailbox.local)?;
                let timestamp_days = day_slot(now_unix_secs);
                let timestamp_token = encode_timestamp_slot(timestamp_days);
                let hash =
                    self.hash_token(&[timestamp_token.as_str(), mailbox.domain, mailbox.local]);
                let local = format!(
                    "SRS0={hash}={timestamp_token}={}={}",
                    mailbox.domain, mailbox.local
                );
                self.finish_forward(
                    local,
                    alias_domain,
                    SrsKind::Srs0,
                    hash,
                    Some(timestamp_days),
                    Some(timestamp_token),
                )
            }
        }
    }

    /// Verify and reverse one SRS hop.
    ///
    /// `SRS0` yields the original sender after checking its timestamp and hash.
    /// `SRS1` yields the prior hop's `SRS0` address after checking only this
    /// hop's hash. The address domain is not checked against a configured
    /// forwarder domain; callers must scope input to their own domain.
    pub fn reverse(&self, address: &str, now_unix_secs: u64) -> Result<Reversed, SrsError> {
        let mailbox = split_mailbox(address, MAX_SRS_LOCAL_BYTES)?;

        match srs_tag(mailbox.local) {
            Some(SrsKind::Srs0) => {
                let inner = parse_srs0_fields(mailbox.local)?;
                let age_days = self.check_timestamp(inner.timestamp, now_unix_secs)?;
                if !self.verify_hash(inner.hash, &[inner.timestamp, inner.domain, inner.local]) {
                    return Err(SrsError::HashMismatch);
                }
                let recovered = format!("{}@{}", inner.local, inner.domain);
                ensure_address_bound(&recovered)?;
                Ok(Reversed {
                    address: recovered,
                    kind: SrsKind::Srs0,
                    timestamp_days: Some(decode_timestamp(inner.timestamp)?),
                    timestamp_token: Some(inner.timestamp.to_string()),
                    age_days: Some(age_days),
                    short_hash: inner.hash.to_string(),
                })
            }
            Some(SrsKind::Srs1) => {
                let inner = parse_srs1_fields(mailbox.local)?;
                if !self.verify_hash(inner.hash, &[inner.host, inner.user]) {
                    return Err(SrsError::HashMismatch);
                }
                // The user field starts with '=', so this reconstructs a valid
                // SRS0 local part for the prior forwarder.
                let recovered = format!("SRS0{}@{}", inner.user, inner.host);
                ensure_address_bound(&recovered)?;
                Ok(Reversed {
                    address: recovered,
                    kind: SrsKind::Srs1,
                    timestamp_days: None,
                    timestamp_token: None,
                    age_days: None,
                    short_hash: inner.hash.to_string(),
                })
            }
            None => Err(SrsError::NotSrsAddress),
        }
    }

    fn finish_forward(
        &self,
        local: String,
        alias_domain: &str,
        kind: SrsKind,
        short_hash: String,
        timestamp_days: Option<u16>,
        timestamp_token: Option<String>,
    ) -> Result<Forwarded, SrsError> {
        let address = format!("{local}@{alias_domain}");
        ensure_address_bound(&address)?;
        Ok(Forwarded {
            address,
            kind,
            timestamp_days,
            timestamp_token,
            short_hash,
        })
    }

    fn hash_token(&self, parts: &[&str]) -> String {
        hash_token(&self.secrets[0], parts, self.config.hash_length)
    }

    fn verify_hash(&self, wire_hash: &str, parts: &[&str]) -> bool {
        if !is_valid_hash_token(wire_hash, self.config.hash_min, MAX_HASH_LENGTH) {
            return false;
        }
        // libsrs2 compares min(wire length, configured length) characters and
        // accepts wire hashes from hash_min upward. Generated tokens always use
        // the configured length.
        let compare_len = wire_hash.len().min(self.config.hash_length);
        let wire = wire_hash.as_bytes();
        let mut valid = false;
        for secret in &self.secrets {
            let expected = hash_token(secret, parts, self.config.hash_length);
            valid |= constant_time_eq_ignore_ascii_case(
                &wire[..compare_len],
                &expected.as_bytes()[..compare_len],
            );
        }
        valid
    }

    fn check_timestamp(&self, token: &str, now_unix_secs: u64) -> Result<u16, SrsError> {
        let then = decode_timestamp(token)?;
        let now = day_slot(now_unix_secs);
        // Normalize into the current ring cycle. A timestamp ahead of "now"
        // becomes a large age and is therefore rejected by a sane max age.
        let mut normalized = now;
        while normalized < then {
            normalized += TIMESTAMP_SLOTS;
        }
        let age = normalized - then;
        if age > self.config.max_age_days {
            return Err(SrsError::TimestampOutOfWindow {
                age_days: age,
                max_age_days: self.config.max_age_days,
            });
        }
        Ok(age)
    }
}

/// Return the timestamp slot for a Unix time.
pub fn day_slot(unix_seconds: u64) -> u16 {
    ((unix_seconds / SECONDS_PER_DAY) % u64::from(TIMESTAMP_SLOTS)) as u16
}

/// Return the two-character base32 token for a Unix time.
pub fn timestamp_token(unix_seconds: u64) -> String {
    encode_timestamp_slot(day_slot(unix_seconds))
}

/// Encode a timestamp slot as two uppercase base32 characters.
///
/// The slot is reduced modulo [`TIMESTAMP_SLOTS`].
pub fn encode_timestamp_slot(slot: u16) -> String {
    let slot = slot % TIMESTAMP_SLOTS;
    let high = usize::from(slot >> 5);
    let low = usize::from(slot & 0x1f);
    let mut output = String::with_capacity(2);
    output.push(char::from(TIMESTAMP_ALPHABET[high]));
    output.push(char::from(TIMESTAMP_ALPHABET[low]));
    output
}

/// Decode a two-character base32 timestamp token, case-insensitively.
pub fn decode_timestamp(token: &str) -> Result<u16, SrsError> {
    let bytes = token.as_bytes();
    if bytes.len() != 2 {
        return Err(SrsError::BadTimestamp);
    }
    let high = decode_base32(bytes[0])?;
    let low = decode_base32(bytes[1])?;
    Ok((u16::from(high) << 5) | u16::from(low))
}

/// Whether `address` is a bounded, structurally recognizable `SRS0`/`SRS1`
/// address. This does not verify its hash or timestamp.
pub fn is_srs_address(address: &str) -> bool {
    let Ok(mailbox) = split_mailbox(address, MAX_SRS_LOCAL_BYTES) else {
        return false;
    };
    match srs_tag(mailbox.local) {
        Some(SrsKind::Srs0) => parse_srs0_fields(mailbox.local).is_ok(),
        Some(SrsKind::Srs1) => parse_srs1_fields(mailbox.local).is_ok(),
        None => false,
    }
}

/// SHA-1 digest for SRS's HMAC-SHA1 compatibility requirement.
///
/// SHA-1 is not used here for collision resistance. This function exists so
/// the SRS wire format and its HMAC can be reproduced and tested without an
/// external dependency.
pub fn sha1_digest(input: &[u8]) -> [u8; 20] {
    const INITIAL: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];

    let mut state = INITIAL;
    let (blocks, remainder) = input.as_chunks::<64>();
    for block in blocks {
        sha1_compress(&mut state, block);
    }

    let mut tail = Vec::with_capacity(128);
    tail.extend_from_slice(remainder);
    tail.push(0x80);
    while tail.len() % 64 != 56 {
        tail.push(0);
    }
    tail.extend_from_slice(&(input.len() as u64).wrapping_mul(8).to_be_bytes());
    let (tail_blocks, tail_remainder) = tail.as_chunks::<64>();
    debug_assert!(tail_remainder.is_empty());
    for block in tail_blocks {
        sha1_compress(&mut state, block);
    }

    let mut digest = [0u8; 20];
    for (chunk, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// HMAC-SHA1 (RFC 2104) for the SRS hash.
pub fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > key_block.len() {
        let digest = sha1_digest(key);
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(key_block.len() + message.len());
    inner.extend(key_block.iter().map(|byte| byte ^ 0x36));
    inner.extend_from_slice(message);
    let inner_digest = sha1_digest(&inner);

    let mut outer = Vec::with_capacity(key_block.len() + inner_digest.len());
    outer.extend(key_block.iter().map(|byte| byte ^ 0x5c));
    outer.extend_from_slice(&inner_digest);
    let digest = sha1_digest(&outer);

    key_block.zeroize();
    inner.zeroize();
    outer.zeroize();
    digest
}

fn sha1_compress(state: &mut [u32; 5], block: &[u8]) {
    let mut words = [0u32; 80];
    for (index, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        words[index] = u32::from_be_bytes(*chunk);
    }
    for index in 16..80 {
        words[index] =
            (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                .rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (index, word) in words.iter().enumerate() {
        let (function, constant) = match index {
            0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
            20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
            _ => (b ^ c ^ d, 0xca62_c1d6),
        };
        let temporary = a
            .rotate_left(5)
            .wrapping_add(function)
            .wrapping_add(e)
            .wrapping_add(constant)
            .wrapping_add(*word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temporary;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

fn hash_token(secret: &[u8], parts: &[&str], hash_length: usize) -> String {
    let message_len = parts.iter().map(|part| part.len()).sum::<usize>();
    let mut message = Vec::with_capacity(message_len);
    for part in parts {
        message.extend(part.bytes().map(|byte| byte.to_ascii_lowercase()));
    }
    let digest = hmac_sha1(secret, &message);
    let mut token = base64_encode(&digest);
    token.truncate(hash_length);
    token
}

fn base64_encode(input: &[u8]) -> String {
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(BASE64_ALPHABET[usize::from(first >> 2)]));
        output.push(char::from(
            BASE64_ALPHABET[usize::from((first & 0x03) << 4 | second >> 4)],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                BASE64_ALPHABET[usize::from((second & 0x0f) << 2 | third >> 6)],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(BASE64_ALPHABET[usize::from(third & 0x3f)]));
        }
    }
    output
}

fn constant_time_eq_ignore_ascii_case(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left_byte, right_byte) in left.iter().zip(right) {
        difference |= left_byte.to_ascii_lowercase() ^ right_byte.to_ascii_lowercase();
    }
    difference == 0
}

fn decode_base32(byte: u8) -> Result<u8, SrsError> {
    match byte.to_ascii_uppercase() {
        value @ b'A'..=b'Z' => Ok(value - b'A'),
        value @ b'2'..=b'7' => Ok(value - b'2' + 26),
        _ => Err(SrsError::BadTimestamp),
    }
}

fn validate_secret(secret: &str) -> Result<(), SrsError> {
    if !(MIN_SECRET_BYTES..=MAX_SECRET_BYTES).contains(&secret.len()) {
        return Err(SrsError::SecretLength { len: secret.len() });
    }
    Ok(())
}

struct Mailbox<'a> {
    local: &'a str,
    domain: &'a str,
}

fn split_mailbox(input: &str, max_local: usize) -> Result<Mailbox<'_>, SrsError> {
    if input.is_empty() {
        return Err(SrsError::AddressEmpty);
    }
    if input.len() > MAX_ADDRESS_BYTES {
        return Err(SrsError::AddressTooLong { len: input.len() });
    }
    if !input.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(SrsError::AddressNotAscii);
    }
    let Some((local, domain)) = input.split_once('@') else {
        return Err(SrsError::AddressMissingAt);
    };
    if domain.contains('@') {
        return Err(SrsError::AddressMultipleAt);
    }
    if local.is_empty() {
        return Err(SrsError::EmptyLocalPart);
    }
    if local.len() > max_local {
        return Err(SrsError::LocalPartTooLong { len: local.len() });
    }
    if domain.is_empty() {
        return Err(SrsError::EmptyDomain);
    }
    validate_domain(domain)?;
    Ok(Mailbox { local, domain })
}

fn validate_original_local(local: &str) -> Result<(), SrsError> {
    if local.is_empty() {
        return Err(SrsError::EmptyLocalPart);
    }
    if local.len() > MAX_LOCAL_PART_BYTES {
        return Err(SrsError::LocalPartTooLong { len: local.len() });
    }
    if !local.bytes().all(is_atext) {
        return Err(SrsError::LocalPartInvalid);
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err(SrsError::LocalPartInvalid);
    }
    Ok(())
}

fn is_atext(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || byte == b'.'
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

fn validate_domain(domain: &str) -> Result<(), SrsError> {
    if domain.is_empty() {
        return Err(SrsError::EmptyDomain);
    }
    if domain.len() > MAX_DOMAIN_BYTES {
        return Err(SrsError::DomainTooLong { len: domain.len() });
    }
    if !domain
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'@' && byte != b'=')
    {
        return Err(SrsError::DomainInvalid);
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(SrsError::DomainInvalid);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(SrsError::DomainInvalid);
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(SrsError::DomainInvalid);
        }
    }
    Ok(())
}

fn validate_alias_domain(domain: &str) -> Result<(), SrsError> {
    if domain.contains('@') {
        return Err(SrsError::InvalidAliasDomain);
    }
    validate_domain(domain).map_err(|_| SrsError::InvalidAliasDomain)
}

fn ensure_address_bound(address: &str) -> Result<(), SrsError> {
    if address.len() > MAX_ADDRESS_BYTES {
        return Err(SrsError::AddressOutputTooLong { len: address.len() });
    }
    Ok(())
}

fn srs_tag(local: &str) -> Option<SrsKind> {
    if strip_tag(local, "SRS0=").is_some() {
        Some(SrsKind::Srs0)
    } else if strip_tag(local, "SRS1=").is_some() {
        Some(SrsKind::Srs1)
    } else {
        None
    }
}

fn strip_tag<'a>(local: &'a str, tag: &str) -> Option<&'a str> {
    let prefix = local.get(..tag.len())?;
    if prefix.eq_ignore_ascii_case(tag) {
        local.get(tag.len()..)
    } else {
        None
    }
}

struct Srs0Fields<'a> {
    hash: &'a str,
    timestamp: &'a str,
    domain: &'a str,
    local: &'a str,
}

fn parse_srs0_fields(local: &str) -> Result<Srs0Fields<'_>, SrsError> {
    let remainder = strip_tag(local, "SRS0=").ok_or(SrsError::MalformedSrs0)?;
    let mut fields = remainder.splitn(4, '=');
    let hash = fields.next().ok_or(SrsError::MalformedSrs0)?;
    let timestamp = fields.next().ok_or(SrsError::MalformedSrs0)?;
    let domain = fields.next().ok_or(SrsError::MalformedSrs0)?;
    let user = fields.next().ok_or(SrsError::MalformedSrs0)?;
    if hash.is_empty() || timestamp.is_empty() || domain.is_empty() || user.is_empty() {
        return Err(SrsError::MalformedSrs0);
    }
    if !is_valid_hash_token(hash, MIN_HASH_LENGTH, MAX_HASH_LENGTH) {
        return Err(SrsError::InvalidHashToken);
    }
    decode_timestamp(timestamp)?;
    validate_domain(domain)?;
    validate_original_local(user)?;
    Ok(Srs0Fields {
        hash,
        timestamp,
        domain,
        local: user,
    })
}

struct Srs1Fields<'a> {
    hash: &'a str,
    host: &'a str,
    user: &'a str,
}

fn parse_srs1_fields(local: &str) -> Result<Srs1Fields<'_>, SrsError> {
    let remainder = strip_tag(local, "SRS1=").ok_or(SrsError::MalformedSrs1)?;
    let mut fields = remainder.splitn(3, '=');
    let hash = fields.next().ok_or(SrsError::MalformedSrs1)?;
    let host = fields.next().ok_or(SrsError::MalformedSrs1)?;
    let user = fields.next().ok_or(SrsError::MalformedSrs1)?;
    if hash.is_empty() || host.is_empty() || user.is_empty() {
        return Err(SrsError::MalformedSrs1);
    }
    if !is_valid_hash_token(hash, MIN_HASH_LENGTH, MAX_HASH_LENGTH) {
        return Err(SrsError::InvalidHashToken);
    }
    validate_domain(host)?;
    if user.len() > MAX_SRS_LOCAL_BYTES {
        return Err(SrsError::MalformedSrs1);
    }
    if !user
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'@')
    {
        return Err(SrsError::MalformedSrs1);
    }
    // Guarded SRS1 preserves the SRS0 local part after its tag, so the user
    // field begins with the preserved separator. This form is what makes the
    // recovered prior-hop address a valid SRS0 local part.
    if !user.starts_with('=') {
        return Err(SrsError::MalformedSrs1);
    }
    Ok(Srs1Fields { hash, host, user })
}

fn is_valid_hash_token(token: &str, minimum: usize, maximum: usize) -> bool {
    (minimum..=maximum).contains(&token.len())
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            output.push(char::from_digit(u32::from(byte >> 4), 16).unwrap());
            output.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap());
        }
        output
    }

    #[test]
    fn sha1_known_vectors() {
        assert_eq!(
            hex(&sha1_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex(&sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1_digest(b"The quick brown fox jumps over the lazy dog")),
            "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
        );
    }

    #[test]
    fn hmac_sha1_rfc2202_vectors() {
        assert_eq!(
            hex(&hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        assert_eq!(
            hex(&hmac_sha1(&[0xaa; 20], &[0xdd; 50])),
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3"
        );
        assert_eq!(
            hex(&hmac_sha1(&[0x0c; 20], b"Test With Truncation")),
            "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04"
        );
        assert_eq!(
            hex(&hmac_sha1(
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112"
        );
    }

    #[test]
    fn timestamp_slots_are_big_endian_base32() {
        assert_eq!(encode_timestamp_slot(0), "AA");
        assert_eq!(encode_timestamp_slot(1), "AB");
        assert_eq!(encode_timestamp_slot(31), "A7");
        assert_eq!(encode_timestamp_slot(32), "BA");
        assert_eq!(encode_timestamp_slot(1023), "77");
        assert_eq!(encode_timestamp_slot(1024), "AA");
        assert_eq!(decode_timestamp("aa").unwrap(), 0);
        assert_eq!(decode_timestamp("g3").unwrap(), 219);
        assert_eq!(decode_timestamp("77").unwrap(), 1023);
        assert_eq!(decode_timestamp("A").unwrap_err(), SrsError::BadTimestamp);
        assert_eq!(decode_timestamp("A1").unwrap_err(), SrsError::BadTimestamp);
        assert_eq!(decode_timestamp("A8").unwrap_err(), SrsError::BadTimestamp);
    }

    #[test]
    fn base64_encoding_matches_reference_prefixes() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg");
        assert_eq!(base64_encode(b"fo"), "Zm8");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn hash_token_known_value() {
        let secret = b"0123456789abcdef0123456789abcdef";
        assert_eq!(
            hash_token(secret, &["G3", "example.com", "alice"], 4),
            "OLIT"
        );
    }
}
