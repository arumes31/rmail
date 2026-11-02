//! Exact libqp 2.1.3 one-shot operations; separate from RFC2047 header Q.
//! Adapted from libqp 2.1.3 (MIT); see LICENSES/libqp2-MIT.txt.
use super::BodyError;

fn hex(u: u16) -> Option<u8> {
    match u {
        48..=57 => Some((u - 48) as u8),
        65..=70 => Some((u - 65 + 10) as u8),
        97..=102 => Some((u - 97 + 10) as u8),
        _ => None,
    }
}
pub(super) fn qp_decode(input: &[u16], cap: usize) -> Result<Vec<u8>, BodyError> {
    let mut cleaned = Vec::new();
    cleaned
        .try_reserve_exact(input.len())
        .map_err(|_| BodyError::Resource)?;
    let mut i = 0;
    while i < input.len() {
        if input[i] == 32 || input[i] == 9 {
            let start = i;
            while i < input.len() && (input[i] == 32 || input[i] == 9) {
                i += 1;
            }
            if i < input.len() && !matches!(input[i], 10 | 13 | 0x2028 | 0x2029) {
                cleaned.extend_from_slice(&input[start..i]);
            }
        } else {
            cleaned.push(input[i]);
            i += 1;
        }
    }
    let mut stripped = Vec::new();
    stripped
        .try_reserve_exact(cleaned.len())
        .map_err(|_| BodyError::Resource)?;
    i = 0;
    while i < cleaned.len() {
        if cleaned[i] == 61 {
            if i + 1 == cleaned.len() {
                i += 1;
                continue;
            }
            if cleaned.get(i + 1) == Some(&10) {
                i += 2;
                continue;
            }
            if cleaned.get(i + 1) == Some(&13) && cleaned.get(i + 2) == Some(&10) {
                i += 3;
                continue;
            }
        }
        stripped.push(cleaned[i]);
        i += 1;
    }
    let mut length = 0usize;
    i = 0;
    while i < stripped.len() {
        let escaped = stripped[i] == 61
            && i + 2 < stripped.len()
            && hex(stripped[i + 1]).is_some()
            && hex(stripped[i + 2]).is_some();
        i += if escaped { 3 } else { 1 };
        length += 1;
    }
    if length > cap {
        return Err(BodyError::Resource);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(length)
        .map_err(|_| BodyError::Resource)?;
    i = 0;
    while i < stripped.len() {
        if stripped[i] == 61
            && i + 2 < stripped.len()
            && let (Some(hi), Some(lo)) = (hex(stripped[i + 1]), hex(stripped[i + 2]))
        {
            out.push(hi * 16 + lo);
            i += 3;
            continue;
        }
        out.push(stripped[i] as u8);
        i += 1;
    }
    Ok(out)
}
fn usable(bytes: &[u8], i: usize) -> bool {
    let b = bytes[i];
    let allowed = matches!(b,9|10|13|32..=60|62..=126);
    allowed
        && !((b == 32 || b == 9) && (i + 1 == bytes.len() || matches!(bytes[i + 1], 10 | 13)))
        && !(b == 45 && (i == 0 || bytes[i - 1] == 10))
}
pub(super) fn qp_encode(bytes: &[u8], cap: usize) -> Result<Vec<u8>, BodyError> {
    let length = (0..bytes.len()).try_fold(0usize, |n, i| {
        n.checked_add(if usable(bytes, i) { 1 } else { 3 })
            .filter(|&n| n <= cap)
            .ok_or(BodyError::Resource)
    })?;
    let mut out = Vec::new();
    out.try_reserve_exact(length)
        .map_err(|_| BodyError::Resource)?;
    for (i, &b) in bytes.iter().enumerate() {
        if usable(bytes, i) {
            out.push(b);
        } else {
            out.extend_from_slice(&[
                b'=',
                b"0123456789ABCDEF"[(b >> 4) as usize],
                b"0123456789ABCDEF"[(b & 15) as usize],
            ]);
        }
    }
    Ok(out)
}
fn encoded_suffix(line: &[u8], minimum: usize, maximum: usize) -> Option<usize> {
    for digits in minimum..=maximum {
        if line.len() > digits
            && line[line.len() - digits - 1] == b'='
            && line[line.len() - digits..]
                .iter()
                .all(|&b| hex(u16::from(b)).is_some())
        {
            return Some(digits + 1);
        }
    }
    None
}
fn all_encoded(line: &[u8]) -> bool {
    !line.is_empty()
        && line.len() <= 12
        && line.len().is_multiple_of(3)
        && line.as_chunks::<3>().0.iter().all(|c| {
            c[0] == b'=' && hex(u16::from(c[1])).is_some() && hex(u16::from(c[2])).is_some()
        })
}
pub(super) fn qp_wrap(input: &[u8], cap: usize) -> Result<Vec<u8>, BodyError> {
    let mut out = Vec::new();
    let append = |out: &mut Vec<u8>, bytes: &[u8]| -> Result<(), BodyError> {
        let len = out
            .len()
            .checked_add(bytes.len())
            .filter(|&n| n <= cap)
            .ok_or(BodyError::Resource)?;
        out.try_reserve_exact(len - out.len())
            .map_err(|_| BodyError::Resource)?;
        out.extend_from_slice(bytes);
        Ok(())
    };
    if input.len() <= 76 {
        append(&mut out, input)?;
        return Ok(out);
    }
    let mut pos = 0;
    let mut soft = false;
    while pos < input.len() {
        let mut max = 76;
        if soft {
            soft = false;
            if input[pos] == b'-' {
                append(&mut out, b"=2D")?;
                pos += 1;
                max -= 3;
            }
        }
        let segment = &input[pos..(pos + max).min(input.len())];
        let mut len = segment.len();
        if let Some(crlf) = segment.windows(2).position(|c| c == b"\r\n") {
            len = crlf + 2;
            append(&mut out, &segment[..len])?;
            pos += len;
            continue;
        }
        if segment.last() == Some(&b'\n') {
            append(&mut out, segment)?;
            pos += len;
            continue;
        }
        let margin = segment.len().saturating_sub(25);
        let tail = &segment[margin..];
        // JS /\n.*?$/ excludes CR/LF/LS/PS in its dot. QP output is ASCII.
        if let Some(newline) = tail
            .iter()
            .rposition(|&b| b == b'\n')
            .filter(|&at| !tail[at + 1..].contains(&b'\r'))
        {
            len = margin + newline + 1;
            append(&mut out, &segment[..len])?;
            pos += len;
            continue;
        }
        if len > max - 25 {
            if let Some(space) = tail
                .iter()
                .rposition(|&b| matches!(b, b' ' | b'\t' | b'.' | b',' | b'!' | b'?'))
            {
                len = margin + space + 1;
            } else if encoded_suffix(&segment[..len], 0, 2).is_some() {
                if let Some(suffix) = encoded_suffix(&segment[..len], 0, 1) {
                    len -= suffix;
                }
                while len > 3
                    && len < input.len() - pos
                    && !all_encoded(&segment[..len])
                    && encoded_suffix(&segment[..len], 2, 2).is_some()
                {
                    let code = hex(u16::from(segment[len - 2])).expect("hex") * 16
                        + hex(u16::from(segment[len - 1])).expect("hex");
                    if code < 128 {
                        break;
                    }
                    len -= 3;
                    if code >= 0xc0 {
                        break;
                    }
                }
            }
        } else if encoded_suffix(&segment[..len], 0, 2).is_some() {
            if let Some(suffix) = encoded_suffix(&segment[..len], 0, 1) {
                len -= suffix;
            }
            while len > 3
                && len < input.len() - pos
                && !all_encoded(&segment[..len])
                && encoded_suffix(&segment[..len], 2, 2).is_some()
            {
                let code = hex(u16::from(segment[len - 2])).expect("hex") * 16
                    + hex(u16::from(segment[len - 1])).expect("hex");
                if code < 128 {
                    break;
                }
                len -= 3;
                if code >= 0xc0 {
                    break;
                }
            }
        }
        if pos + len < input.len() && segment.get(len.wrapping_sub(1)) != Some(&b'\n') {
            if len == max {
                len -= if encoded_suffix(&segment[..len], 2, 2).is_some() {
                    3
                } else {
                    1
                };
            }
            if len == 0 {
                return Err(BodyError::Resource);
            }
            append(&mut out, &segment[..len])?;
            append(&mut out, b"=\r\n")?;
            pos += len;
            soft = true;
        } else {
            append(&mut out, &segment[..len])?;
            pos += len;
        }
    }
    Ok(out)
}
