//! Explicit redirect-list comparison profiles, not send-as authorization.
//!
//! Doctrine's simple_array stores comma-separated values without quoting,
//! trimming or escaping. Legacy's direct-alias lookup additionally uses SQLite
//! LIKE patterns. These profiles intentionally preserve that distinction.
//! A caller must validate identity, the exact alias address, current policy and
//! all other acceptance gates. No profile is implicitly selected here.

const MAX_RAW_BYTES: usize = 65_536;
const MAX_TARGET_BYTES: usize = 320;
const MAX_LIKE_WORK: usize = 8_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchProfile {
    /// Binary equality, then the three unescaped SQLite LIKE list predicates.
    /// LIKE folds ASCII only; `%` and `_` retain their pattern meaning.
    LegacySqliteLike,
    /// Exact comma-delimited member equality, without trim or case folding.
    Literal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchError {
    InvalidTarget,
    LimitExceeded,
}

/// Compare a preserved raw list using an explicitly selected profile.
///
/// Targets must be 1..=320 UTF-8 bytes without ASCII controls. Raw lists are
/// limited to 64 KiB before any NUL handling. LIKE evaluation has a shared
/// eight-million-cell work budget across its three predicates. Exhaustion is
/// an error, never a non-membership result. These are operational bounds, not
/// a claim that every SQLite TEXT value is admissible SMTP input.
pub fn matches_redirect(
    raw: Option<&str>,
    target: &str,
    profile: MatchProfile,
) -> Result<bool, MatchError> {
    if target.is_empty()
        || target.len() > MAX_TARGET_BYTES
        || target.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(MatchError::InvalidTarget);
    }
    let Some(raw) = raw else {
        return Ok(false);
    };
    if raw.len() > MAX_RAW_BYTES {
        return Err(MatchError::LimitExceeded);
    }
    if profile == MatchProfile::Literal {
        return Ok(raw.split(',').any(|member| member == target));
    }
    // SQLite binary equality sees the complete TEXT, whereas its default LIKE
    // implementation stops at the first NUL. Keep these operations separate.
    if raw == target {
        return Ok(true);
    }
    let text: Vec<char> = raw.chars().take_while(|&ch| ch != '\0').collect();
    let mut work_left = MAX_LIKE_WORK;
    for pattern in [
        format!("{target},%"),
        format!("%,{target},%"),
        format!("%,{target}"),
    ] {
        if sqlite_like(&text, &pattern, &mut work_left)? {
            return Ok(true);
        }
    }
    Ok(false)
}

// Two rolling rows avoid recursive/backtracking expansion. Each state compares
// Unicode scalar values so '_' consumes one character, including non-ASCII.
// Backslash is an ordinary character: the reference SQL has no ESCAPE clause.
fn sqlite_like(text: &[char], pattern: &str, work_left: &mut usize) -> Result<bool, MatchError> {
    let mut previous = vec![false; text.len() + 1];
    let mut current = vec![false; text.len() + 1];
    previous[0] = true;
    for token in pattern.chars() {
        *work_left = work_left
            .checked_sub(text.len())
            .ok_or(MatchError::LimitExceeded)?;
        current[0] = token == '%' && previous[0];
        for (index, ch) in text.iter().enumerate() {
            current[index + 1] = match token {
                '%' => previous[index + 1] || current[index],
                '_' => previous[index],
                _ => previous[index] && token.eq_ignore_ascii_case(ch),
            };
        }
        std::mem::swap(&mut previous, &mut current);
    }
    Ok(previous[text.len()])
}
