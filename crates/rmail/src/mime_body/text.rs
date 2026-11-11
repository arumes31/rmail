use super::BodyError;

pub(super) fn whitespace(unit: u16) -> bool {
    crate::ecma_string::is_whitespace(u32::from(unit))
}
pub(super) fn trim(mut units: &[u16]) -> &[u16] {
    while units.first().is_some_and(|&u| whitespace(u)) {
        units = &units[1..];
    }
    while units.last().is_some_and(|&u| whitespace(u)) {
        units = &units[..units.len() - 1];
    }
    units
}
pub(super) fn ascii_eq(unit: u16, byte: u8) -> bool {
    unit <= 127 && (unit as u8).eq_ignore_ascii_case(&byte)
}
pub(super) fn starts(units: &[u16], text: &[u8]) -> bool {
    units.len() >= text.len() && units.iter().zip(text).all(|(&u, &b)| ascii_eq(u, b))
}
pub(super) fn contains(units: &[u16], text: &[u8]) -> bool {
    units.windows(text.len()).any(|part| starts(part, text))
}
pub(super) fn literal(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}
pub(super) fn utf8_units_length(mut bytes: &[u8]) -> usize {
    let mut length = 0;
    loop {
        match std::str::from_utf8(bytes) {
            Ok(s) => {
                length += s.chars().map(char::len_utf16).sum::<usize>();
                break;
            }
            Err(e) => {
                let valid =
                    std::str::from_utf8(&bytes[..e.valid_up_to()]).expect("validated prefix");
                length += valid.chars().map(char::len_utf16).sum::<usize>() + 1;
                let consumed =
                    e.valid_up_to() + e.error_len().unwrap_or(bytes.len() - e.valid_up_to());
                bytes = &bytes[consumed..];
            }
        }
    }
    length
}
pub(super) fn utf8_units(mut bytes: &[u8]) -> Result<Vec<u16>, BodyError> {
    let mut out = Vec::new();
    out.try_reserve_exact(utf8_units_length(bytes))
        .map_err(|_| BodyError::Resource)?;
    loop {
        match std::str::from_utf8(bytes) {
            Ok(s) => {
                out.extend(s.encode_utf16());
                break;
            }
            Err(e) => {
                let valid =
                    std::str::from_utf8(&bytes[..e.valid_up_to()]).expect("validated prefix");
                out.extend(valid.encode_utf16());
                out.push(0xfffd);
                let consumed =
                    e.valid_up_to() + e.error_len().unwrap_or(bytes.len() - e.valid_up_to());
                bytes = &bytes[consumed..];
            }
        }
    }
    Ok(out)
}
pub(super) fn utf8_len(units: &[u16]) -> Result<usize, BodyError> {
    char::decode_utf16(units.iter().copied()).try_fold(0usize, |n, c| {
        n.checked_add(c.unwrap_or(char::REPLACEMENT_CHARACTER).len_utf8())
            .ok_or(BodyError::Resource)
    })
}
pub(super) fn utf8(units: &[u16]) -> Result<Vec<u8>, BodyError> {
    let mut out = Vec::new();
    out.try_reserve_exact(utf8_len(units)?)
        .map_err(|_| BodyError::Resource)?;
    for c in char::decode_utf16(units.iter().copied()) {
        let mut bytes = [0; 4];
        out.extend_from_slice(
            c.unwrap_or(char::REPLACEMENT_CHARACTER)
                .encode_utf8(&mut bytes)
                .as_bytes(),
        );
    }
    Ok(out)
}
pub(super) fn lower(units: &[u16]) -> Result<Vec<u16>, BodyError> {
    // Each isolated surrogate breaks Unicode casing context, just as a JS
    // string unit of General_Category=Surrogate does. Valid runs retain sigma.
    let mut out = Vec::new();
    out.try_reserve_exact(units.len().checked_mul(3).ok_or(BodyError::Resource)?)
        .map_err(|_| BodyError::Resource)?;
    let mut begin = 0;
    let mut i = 0;
    while i < units.len() {
        let high = (0xd800..=0xdbff).contains(&units[i]);
        if high
            && units
                .get(i + 1)
                .is_some_and(|u| (0xdc00..=0xdfff).contains(u))
        {
            i += 2;
            continue;
        }
        if (0xd800..=0xdfff).contains(&units[i]) {
            let s = String::from_utf16(&units[begin..i]).expect("valid run");
            out.extend(crate::ecma_string::lowercase(&s).encode_utf16());
            out.push(units[i]);
            i += 1;
            begin = i;
        } else {
            i += 1;
        }
    }
    let s = String::from_utf16(&units[begin..]).expect("valid run");
    out.extend(crate::ecma_string::lowercase(&s).encode_utf16());
    Ok(out)
}
pub(super) enum Boundary {
    Open,
    Close,
}
pub(super) fn boundary(line: &[u16], value: &[u16]) -> Option<Boundary> {
    if value.is_empty() || !line.starts_with(&[45, 45]) || !line[2..].starts_with(value) {
        return None;
    }
    let mut tail = &line[2 + value.len()..];
    let close = tail.starts_with(&[45, 45]);
    if close {
        tail = &tail[2..];
    }
    while tail.first().is_some_and(|&u| u == 32 || u == 9) {
        tail = &tail[1..];
    }
    if tail.first() == Some(&13) {
        tail = &tail[1..];
    }
    if tail.first() == Some(&10) {
        tail = &tail[1..];
    }
    tail.is_empty().then_some(if close {
        Boundary::Close
    } else {
        Boundary::Open
    })
}
pub(super) fn parameter<'a>(units: &'a [u16], key: &[u8]) -> Option<&'a [u16]> {
    for i in 0..units.len() {
        if !starts(&units[i..], key) {
            continue;
        }
        let mut eq = i + key.len();
        while units.get(eq).is_some_and(|&u| whitespace(u)) {
            eq += 1;
        }
        if units.get(eq) != Some(&61) {
            continue;
        }
        let start = eq + 1;
        let mut value = start;
        while units.get(value).is_some_and(|&u| whitespace(u)) {
            value += 1;
        }
        if units.get(value) == Some(&34)
            && let Some(end) = units[value + 1..].iter().position(|&u| u == 34)
            && end > 0
        {
            return Some(&units[value + 1..value + 1 + end]);
        }
        // The second regex alternative retries its greedy whitespace when
        // the capture needs a character, including a whitespace character.
        loop {
            let capture = value + usize::from(units.get(value) == Some(&34));
            let mut end = capture;
            while units.get(end).is_some_and(|&u| u != 34 && u != 59) {
                end += 1;
            }
            if end > capture {
                return Some(&units[capture..end]);
            }
            if value == start {
                break;
            }
            value -= 1;
        }
    }
    None
}
fn word(u: u16) -> bool {
    u <= 127 && ((u as u8).is_ascii_alphanumeric() || u == 95)
}
pub(super) fn charset(ct: &[u16]) -> &[u16] {
    const KEY: &[u16] = &[99, 104, 97, 114, 115, 101, 116];
    for i in 0..ct.len() {
        if (i > 0 && word(ct[i - 1])) || !ct[i..].starts_with(KEY) {
            continue;
        }
        let mut p = i + KEY.len();
        while ct.get(p).is_some_and(|&u| whitespace(u)) {
            p += 1;
        }
        if ct.get(p) != Some(&61) {
            continue;
        }
        p += 1;
        while ct.get(p).is_some_and(|&u| whitespace(u)) {
            p += 1;
        }
        if ct.get(p).is_some_and(|&u| u == 34 || u == 39) {
            p += 1;
        } else if ct[p..].starts_with(&[51, 68]) {
            p += 2;
        }
        let begin = p;
        while ct.get(p).is_some_and(|&u| word(u) || u == 45) {
            p += 1;
        }
        return &ct[begin..p];
    }
    &[]
}
