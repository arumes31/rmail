//! Time-based one-time passwords (RFC 6238: HMAC-SHA1, 30-second steps,
//! 6 digits) for admin two-factor sign-in. Secrets are base32 (RFC 4648),
//! as authenticator apps expect.

const STEP_SECS: u64 = 30;
const DIGITS: u32 = 6;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

pub fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let value = ALPHABET
            .iter()
            .position(|a| char::from(*a) == c.to_ascii_uppercase())? as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Canonical base32 TOTP secret (16–64 chars of `[A-Z2-7]`, matching schema).
pub fn valid_secret(secret_b32: &str) -> bool {
    (16..=64).contains(&secret_b32.len())
        && secret_b32
            .bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
}

/// A new random 160-bit secret, base32.
pub fn generate_secret() -> Option<String> {
    let mut raw = [0u8; 20];
    crate::util::fill_random(&mut raw)?;
    Some(base32_encode(&raw))
}

pub(crate) fn code_at(secret: &[u8], counter: u64) -> u32 {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let digest = ring::hmac::sign(&key, &counter.to_be_bytes());
    let digest = digest.as_ref();
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let value = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    value % 10u32.pow(DIGITS)
}

/// Whether `code` is valid for `secret` at `now` (one step of clock skew either way).
pub fn verify(secret_b32: &str, code: &str, now_unix: u64) -> bool {
    verify_step(secret_b32, code, now_unix).is_some()
}

/// The time step `code` matches at `now` (one step of skew either way), so
/// callers can refuse a step that already signed in (replay).
pub fn verify_step(secret_b32: &str, code: &str, now_unix: u64) -> Option<u64> {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let wanted = code.parse::<u32>().ok()?;
    let secret = base32_decode(secret_b32).filter(|s| s.len() >= 10)?;
    let step = now_unix / STEP_SECS;
    [step.saturating_sub(1), step, step + 1]
        .into_iter()
        .find(|counter| code_at(&secret, *counter) == wanted)
}

/// `otpauth://` URI for authenticator apps (shown as text / QR elsewhere).
pub fn otpauth_uri(issuer: &str, account: &str, secret_b32: &str) -> String {
    let encode = |value: &str| {
        value
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect::<String>()
    };
    format!(
        "otpauth://totp/{}:{}?secret={secret_b32}&issuer={}&algorithm=SHA1&digits=6&period=30",
        encode(issuer),
        encode(account),
        encode(issuer)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vectors() {
        // RFC 6238 Appendix B, SHA1 secret "12345678901234567890", 8-digit
        // values truncated to the last 6 digits.
        let secret = b"12345678901234567890";
        assert_eq!(code_at(secret, 59 / 30), 287_082);
        assert_eq!(code_at(secret, 1_111_111_109 / 30), 81_804);
        assert_eq!(code_at(secret, 1_234_567_890 / 30), 5_924);
        let b32 = base32_encode(secret);
        assert_eq!(b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode(&b32).unwrap(), secret);
        assert!(verify(&b32, "287082", 59));
        assert!(verify(&b32, "287082", 59 + 30), "one step of skew");
        assert!(!verify(&b32, "287082", 59 + 120));
        assert!(!verify(&b32, "28708", 59));
        assert!(!verify(&b32, "abcdef", 59));
        // The matched step is reported for replay protection.
        assert_eq!(verify_step(&b32, "287082", 59), Some(1));
        assert_eq!(verify_step(&b32, "287082", 59 + 30), Some(1));
        assert_eq!(verify_step(&b32, "000000", 59), None);
        let generated = generate_secret().unwrap();
        assert_eq!(base32_decode(&generated).unwrap().len(), 20);
        assert!(valid_secret(&generated));
        assert!(!valid_secret("short"));
        assert!(!valid_secret("gezdgnbvgy3tqojq"));
        assert!(!valid_secret("GEZDGNBVGY3TQOJQ="));
        assert!(!valid_secret(&"A".repeat(65)));
        assert!(
            otpauth_uri("Rmail", "ops", &generated).starts_with("otpauth://totp/Rmail:ops?secret=")
        );
    }
}
