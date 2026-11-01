//! Compatibility adapter for the copied Haraka parser's non-ASCII domain path.
//!
//! Algorithm and fixed ContextJ lists adapted from Ada bundled with Node
//! v24.22.1 (MIT, Copyright 2023 Yagiz Nizipli and Daniel Lemire).
//! Source SHA256: 1c722f8f5355d6bf2bf3601870684edc875aa8f56b4d4735440d96263dd0207c.
//! Unicode mapping/NFC use pinned idna_adapter 1.2.1 data;
//! those data are a differential-test dependency, not assumed identical Ada data.
//! ContextJ, Bidi and mark data come from the source's checked table blob.
//! This deliberately retains Ada's first-joiner return and label-local Bidi.

#[path = "envelope_idna_tables.rs"]
mod tables;

use idna_adapter::Adapter;

const MAX_DOMAIN_BYTES: usize = 255;
const MAX_MAPPED_BYTES: usize = 16_384;
const MAX_LABEL_SCALARS: usize = 1_024;

/// Requires an already grammar-checked, non-ASCII mail domain (not a literal).
/// ASCII mail domains must retain the parser's separate IDNA bypass.
pub(super) fn to_ascii(domain: &str) -> Option<String> {
    if domain.is_empty() || domain.is_ascii() || domain.len() > MAX_DOMAIN_BYTES {
        return None;
    }
    let adapter = Adapter::new();
    let mut mapped = String::new();
    for ch in adapter.map_normalize(domain.chars()) {
        if ch == '\u{fffd}' || mapped.len() + ch.len_utf8() > MAX_MAPPED_BYTES {
            return None;
        }
        mapped.push(ch);
    }
    let mut output = String::new();
    for (index, label) in mapped.split('.').enumerate() {
        if index != 0 {
            append(&mut output, ".")?;
        }
        if label.is_empty() {
            continue;
        }
        if let Some(encoded) = label.strip_prefix("xn--") {
            if !label.is_ascii() {
                return None;
            }
            // Ada removes the last delimiter even when it is the first byte;
            // the public Rust codec intentionally treats that case differently.
            let encoded = if encoded.rfind('-') == Some(0) {
                &encoded[1..]
            } else {
                encoded
            };
            let decoded = idna::punycode::decode_to_string(encoded)?;
            if decoded.is_ascii() || decoded.starts_with("xn--") {
                return None;
            }
            // An ACE label must already be mapping- and NFC-stable. Ignored
            // characters become replacement characters during this check.
            if adapter
                .normalize_validate(decoded.chars())
                .any(|ch| ch == '\u{fffd}')
                || !adapter
                    .normalize_validate(decoded.chars())
                    .eq(decoded.chars())
                || !label_valid(&decoded)
            {
                return None;
            }
            append(&mut output, label)?;
        } else if label.is_ascii() {
            // Ada's mapped-ASCII branch bypasses Unicode label validation.
            append(&mut output, label)?;
        } else {
            if !label_valid(label) {
                return None;
            }
            append(&mut output, "xn--")?;
            append(&mut output, &idna::punycode::encode_str(label)?)?;
        }
    }
    if output.is_empty() || output.bytes().any(forbidden) {
        return None;
    }
    if ends_in_number(&output) {
        // Applying Rust URL/IDNA to every ACE domain would revalidate and reject
        // the Ada compatibility cases above. Use it solely for numeric hosts.
        match url::Host::parse(&output).ok()? {
            url::Host::Ipv4(address) => Some(address.to_string()),
            _ => None,
        }
    } else {
        Some(output)
    }
}

fn append(output: &mut String, value: &str) -> Option<()> {
    if value.len() > MAX_MAPPED_BYTES - output.len() {
        return None;
    }
    output.push_str(value);
    Some(())
}

fn forbidden(byte: u8) -> bool {
    byte <= b' '
        || byte >= 0x7f
        || matches!(
            byte,
            b'%' | b'#'
                | b'/'
                | b':'
                | b'<'
                | b'>'
                | b'?'
                | b'@'
                | b'['
                | b'\\'
                | b']'
                | b'^'
                | b'|'
        )
}

/// Ada's lowercase-ASCII numeric-host dispatch, including a trailing root dot.
fn ends_in_number(input: &str) -> bool {
    let input = input.strip_suffix('.').unwrap_or(input);
    let Some(last) = input.bytes().last() else {
        return false;
    };
    if !(last.is_ascii_digit() || (b'a'..=b'f').contains(&last) || last == b'x') {
        return false;
    }
    let label = input.rsplit('.').next().unwrap_or_default();
    if label.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    label
        .strip_prefix("0x")
        .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn contains(sorted: &[u32], ch: char) -> bool {
    sorted.binary_search(&(ch as u32)).is_ok()
}

fn label_valid(label: &str) -> bool {
    let chars: Vec<char> = label.chars().take(MAX_LABEL_SCALARS + 1).collect();
    if chars.is_empty() {
        return true;
    }
    if chars.len() > MAX_LABEL_SCALARS || is_mark(chars[0]) {
        return false;
    }
    // Preserve the pinned source's immediate return on its first joiner. This
    // also skips subsequent joiners and the Bidi code below when it succeeds.
    for (index, &ch) in chars.iter().enumerate() {
        if ch != '\u{200c}' && ch != '\u{200d}' {
            continue;
        }
        if index > 0 && contains(tables::VIRAMA, chars[index - 1]) {
            return true;
        }
        if ch == '\u{200d}' || index == 0 || index + 1 == chars.len() {
            return false;
        }
        return chars[..index]
            .iter()
            .any(|&c| contains(tables::L, c) || contains(tables::D, c))
            && chars[index + 1..]
                .iter()
                .any(|&c| contains(tables::R, c) || contains(tables::D, c));
    }
    let Some(last_index) = chars
        .iter()
        .rposition(|&ch| direction(ch) != Direction::Nsm)
    else {
        return false;
    };
    if !chars.iter().any(|&ch| direction(ch).is_rtl()) {
        return true;
    }
    let first = direction(chars[0]);
    let last = direction(chars[last_index]);
    if first == Direction::L {
        chars[..=last_index]
            .iter()
            .all(|&ch| direction(ch).is_ltr_middle())
            && matches!(last, Direction::L | Direction::En)
    } else {
        if !matches!(first, Direction::R | Direction::Al) {
            return false;
        }
        let mut european = false;
        let mut arabic = false;
        for &ch in &chars[..=last_index] {
            let class = direction(ch);
            european |= class == Direction::En;
            arabic |= class == Direction::An;
            if (european && arabic) || !class.is_rtl_middle() {
                return false;
            }
        }
        matches!(
            last,
            Direction::R | Direction::Al | Direction::En | Direction::An
        )
    }
}

fn is_mark(ch: char) -> bool {
    let scalar = ch as u32;
    let index = tables::COMBINING_RANGES.partition_point(|&(_, end)| end < scalar);
    tables::COMBINING_RANGES
        .get(index)
        .is_some_and(|&(start, _)| start <= scalar)
}

fn direction(ch: char) -> Direction {
    let scalar = ch as u32;
    let index = tables::DIR_RANGES.partition_point(|&(_, end, _)| end < scalar);
    match tables::DIR_RANGES.get(index) {
        Some(&(start, _, code)) if start <= scalar => Direction::from_code(code),
        _ => Direction::None,
    }
}

/// Numeric values follow the pinned Ada `direction : uint8_t` enumeration.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Direction {
    None = 0,
    Bn = 1,
    Cs = 2,
    Es = 3,
    On = 4,
    En = 5,
    L = 6,
    R = 7,
    Nsm = 8,
    Al = 9,
    An = 10,
    Et = 11,
    Ws = 12,
    Rlo = 13,
    Lro = 14,
    Pdf = 15,
    Rle = 16,
    Rli = 17,
    Fsi = 18,
    Pdi = 19,
    Lri = 20,
    B = 21,
    S = 22,
    Lre = 23,
}

impl Direction {
    fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Bn,
            2 => Self::Cs,
            3 => Self::Es,
            4 => Self::On,
            5 => Self::En,
            6 => Self::L,
            7 => Self::R,
            8 => Self::Nsm,
            9 => Self::Al,
            10 => Self::An,
            11 => Self::Et,
            12 => Self::Ws,
            13 => Self::Rlo,
            14 => Self::Lro,
            15 => Self::Pdf,
            16 => Self::Rle,
            17 => Self::Rli,
            18 => Self::Fsi,
            19 => Self::Pdi,
            20 => Self::Lri,
            21 => Self::B,
            22 => Self::S,
            23 => Self::Lre,
            _ => Self::None,
        }
    }

    fn is_rtl(self) -> bool {
        matches!(self, Self::R | Self::Al | Self::An)
    }

    fn is_ltr_middle(self) -> bool {
        matches!(
            self,
            Self::L | Self::En | Self::Es | Self::Cs | Self::Et | Self::On | Self::Bn | Self::Nsm
        )
    }

    fn is_rtl_middle(self) -> bool {
        matches!(
            self,
            Self::R
                | Self::Al
                | Self::An
                | Self::En
                | Self::Es
                | Self::Cs
                | Self::Et
                | Self::On
                | Self::Bn
                | Self::Nsm
        )
    }
}
