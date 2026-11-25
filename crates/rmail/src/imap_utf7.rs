//! Modified UTF-7 mailbox names (RFC 3501 5.1.3, RFC 9051 Appendix A.1).
//!
//! Folder names are stored as modified UTF-7 (ASCII, as Dovecot keeps them on
//! disk). A session that enabled UTF8=ACCEPT or IMAP4rev2 talks UTF-8, so its
//! names are converted at the protocol edge with [`encode`] and [`decode`].

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

/// UTF-8 name to modified UTF-7.
pub fn encode(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut pending: Vec<u16> = Vec::new();
    for character in name.chars() {
        if (' '..='~').contains(&character) {
            flush(&mut out, &mut pending);
            if character == '&' {
                out.push_str("&-");
            } else {
                out.push(character);
            }
        } else {
            let mut units = [0u16; 2];
            pending.extend_from_slice(character.encode_utf16(&mut units));
        }
    }
    flush(&mut out, &mut pending);
    out
}

fn flush(out: &mut String, pending: &mut Vec<u16>) {
    if pending.is_empty() {
        return;
    }
    let bytes: Vec<u8> = pending.iter().flat_map(|unit| unit.to_be_bytes()).collect();
    out.push('&');
    for chunk in bytes.chunks(3) {
        let value = chunk.iter().enumerate().fold(0u32, |acc, (index, byte)| {
            acc | u32::from(*byte) << (16 - 8 * index)
        });
        // 1 byte -> 2 sextets, 2 -> 3, 3 -> 4; no padding.
        for index in 0..=chunk.len() {
            out.push(char::from(
                ALPHABET[((value >> (18 - 6 * index)) & 0x3f) as usize],
            ));
        }
    }
    out.push('-');
    pending.clear();
}

/// Modified UTF-7 name to UTF-8, or `None` when it is not valid modified
/// UTF-7 (such a name is then shown as stored).
pub fn decode(name: &str) -> Option<String> {
    let bytes = name.as_bytes();
    let mut out = String::with_capacity(name.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if !(0x20..=0x7e).contains(&byte) {
            return None;
        }
        if byte != b'&' {
            out.push(char::from(byte));
            index += 1;
            continue;
        }
        let end = index + 1 + bytes[index + 1..].iter().position(|b| *b == b'-')?;
        let encoded = &bytes[index + 1..end];
        index = end + 1;
        if encoded.is_empty() {
            out.push('&');
            continue;
        }
        let mut bits = 0u32;
        let mut count = 0u32;
        let mut units = Vec::new();
        for symbol in encoded {
            let value = ALPHABET.iter().position(|a| a == symbol)? as u32;
            bits = bits << 6 | value;
            count += 6;
            if count >= 16 {
                count -= 16;
                units.push((bits >> count) as u16);
                bits &= (1 << count) - 1;
            }
        }
        // Leftover bits must be zero padding of less than one sextet's worth.
        if count >= 6 || bits != 0 || units.is_empty() {
            return None;
        }
        let text = String::from_utf16(&units).ok()?;
        // Printable ASCII must not be encoded (no alternate spellings).
        if text.chars().any(|c| (' '..='~').contains(&c)) {
            return None;
        }
        out.push_str(&text);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_the_rfc_examples() {
        assert_eq!(
            encode("~peter/mail/台北/日本語"),
            "~peter/mail/&U,BTFw-/&ZeVnLIqe-"
        );
        assert_eq!(
            decode("~peter/mail/&U,BTFw-/&ZeVnLIqe-").as_deref(),
            Some("~peter/mail/台北/日本語")
        );
        assert_eq!(encode("台北日本語"), "&U,BTF2XlZyyKng-");
        assert_eq!(encode("R&D"), "R&-D");
        assert_eq!(decode("R&-D").as_deref(), Some("R&D"));
        assert_eq!(encode("Entwürfe"), "Entw&APw-rfe");
        assert_eq!(decode("Entw&APw-rfe").as_deref(), Some("Entwürfe"));
        // Characters outside the BMP use surrogate pairs.
        assert_eq!(decode(&encode("Mail 📬")).as_deref(), Some("Mail 📬"));
        for name in ["INBOX", "a b", "Ünïcödé/子", "&", "x&y&-z"] {
            assert_eq!(decode(&encode(name)).as_deref(), Some(name), "{name}");
        }
    }

    #[test]
    fn rejects_malformed_names() {
        assert_eq!(decode("&Jjo!"), None);
        assert_eq!(decode("&AGE-"), None); // encoded "a"
        assert_eq!(decode("&U,BTFw"), None);
        assert_eq!(decode("&A-"), None);
        assert_eq!(decode("caf\u{e9}"), None);
    }
}
