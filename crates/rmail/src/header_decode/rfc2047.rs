//! UTF16 RFC2047 scanner adapted from haraka-email-message 1.4.4 (MIT).
//! See LICENSES/haraka-email-message-MIT.txt. Source rfc2047.js SHA256:
//! 3b6770bb7caad067b818b70c22820671c02451a502f78c73bc23aec4affbb1db.
//! No codec, header session, policy or completion is implemented here.

use super::{HeaderDecodeError, budget::DecodeBudget};
use crate::ecma_string;
use std::ops::Range;

const MAX_PARTS: usize = 65_536;

pub(super) enum WordEncoding {
    B,
    Q,
}

pub(super) enum Piece {
    Literal(Range<usize>),
    Word {
        charset: Range<usize>,
        encoding: WordEncoding,
        text: Range<usize>,
    },
}

struct Word {
    charset: Range<usize>,
    encoding: WordEncoding,
    text: Range<usize>,
    end: usize,
}

pub(super) fn plan(
    input: &[u16],
    budget: &mut DecodeBudget,
) -> Result<Vec<Piece>, HeaderDecodeError> {
    budget.checked_value_len(0, input.len())?;
    budget.charge(32 * input.len() as u64 + 32)?;
    let mut pieces = Vec::new();
    let mut cursor = 0;
    let mut literal_start = 0;
    let mut last_was_word = false;
    let mut gap_whitespace = true;
    while cursor < input.len() {
        let word = if input[cursor] == 0x3d && input.get(cursor + 1) == Some(&0x3f) {
            parse_word(input, cursor)
        } else {
            None
        };
        if let Some(word) = word {
            if !(last_was_word && gap_whitespace) && cursor > literal_start {
                push(&mut pieces, Piece::Literal(literal_start..cursor), budget)?;
            }
            let end = word.end;
            push(
                &mut pieces,
                Piece::Word {
                    charset: word.charset,
                    encoding: word.encoding,
                    text: word.text,
                },
                budget,
            )?;
            cursor = end;
            literal_start = cursor;
            last_was_word = true;
            gap_whitespace = true;
            continue;
        }
        if !ecma_string::is_whitespace(u32::from(input[cursor])) {
            gap_whitespace = false;
        }
        cursor += 1;
    }
    if cursor > literal_start {
        push(&mut pieces, Piece::Literal(literal_start..cursor), budget)?;
    }
    Ok(pieces)
}

fn push(
    pieces: &mut Vec<Piece>,
    piece: Piece,
    budget: &mut DecodeBudget,
) -> Result<(), HeaderDecodeError> {
    if pieces.len() == MAX_PARTS {
        return Err(HeaderDecodeError::LimitExceeded);
    }
    budget.charge(64)?;
    pieces
        .try_reserve(1)
        .map_err(|_| HeaderDecodeError::LimitExceeded)?;
    pieces.push(piece);
    Ok(())
}

fn token(unit: u16) -> bool {
    matches!(unit, 0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a | 0x5f | 0x2d)
}

fn parse_word(input: &[u16], start: usize) -> Option<Word> {
    let mut cursor = start + 2;
    let charset_start = cursor;
    while input.get(cursor).is_some_and(|&unit| token(unit)) {
        cursor += 1;
    }
    if cursor == charset_start {
        return None;
    }
    let charset = charset_start..cursor;
    if input.get(cursor) == Some(&0x2a) {
        cursor += 1;
        let language_start = cursor;
        while input.get(cursor).is_some_and(|&unit| token(unit)) {
            cursor += 1;
        }
        if cursor == language_start {
            return None;
        }
    }
    if input.get(cursor) != Some(&0x3f) {
        return None;
    }
    cursor += 1;
    let encoding = match input.get(cursor)? {
        0x42 | 0x62 => WordEncoding::B,
        0x51 | 0x71 => WordEncoding::Q,
        _ => return None,
    };
    cursor += 1;
    if input.get(cursor) != Some(&0x3f) {
        return None;
    }
    cursor += 1;
    let text_start = cursor;
    while input
        .get(cursor)
        .is_some_and(|&unit| unit != 0x3f && !ecma_string::is_whitespace(u32::from(unit)))
    {
        cursor += 1;
    }
    if input.get(cursor) != Some(&0x3f) || input.get(cursor + 1) != Some(&0x3d) {
        return None;
    }
    Some(Word {
        charset,
        encoding,
        text: text_start..cursor,
        end: cursor + 2,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header_decode::{HeaderDecodeError, HeaderDecodeLimits, budget::DecodeBudget};

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn budget() -> DecodeBudget {
        DecodeBudget::new(HeaderDecodeLimits::default()).expect("valid static scanner limits")
    }

    // Test-only comparable representation; production Piece need not expose Debug.
    fn projection(input: &[u16]) -> Vec<(u8, Vec<u16>, Vec<u16>)> {
        plan(input, &mut budget())
            .expect("bounded source scanner case")
            .into_iter()
            .map(|piece| match piece {
                Piece::Literal(range) => (0, input[range].to_vec(), vec![]),
                Piece::Word {
                    charset,
                    encoding,
                    text,
                } => (
                    match encoding {
                        WordEncoding::B => 1,
                        WordEncoding::Q => 2,
                    },
                    input[charset].to_vec(),
                    input[text].to_vec(),
                ),
            })
            .collect()
    }

    fn literal(value: &str) -> (u8, Vec<u16>, Vec<u16>) {
        (0, units(value), vec![])
    }

    fn word(kind: u8, charset: &str, text: &str) -> (u8, Vec<u16>, Vec<u16>) {
        (kind, units(charset), units(text))
    }

    #[test]
    fn words_keep_charset_case_language_grammar_and_exact_transfer_text() {
        assert_eq!(
            projection(&units("pre=?uTf-8*eN-uS?q?a_b?=post")),
            vec![literal("pre"), word(2, "uTf-8", "a_b"), literal("post"),]
        );
        assert_eq!(
            projection(&units("=?_--9?b?YQ==?=")),
            vec![word(1, "_--9", "YQ==")]
        );
        assert_eq!(
            projection(&units("=?UTF8?Q?%41?=")),
            vec![word(2, "UTF8", "%41")]
        );
        for invalid in [
            "=?*en?Q?a?=",
            "=?UTF8*?Q?a?=",
            "=?UTF.8?Q?a?=",
            "=?UTF8?QQ?a?=",
            "=?UTF8?X?a?=",
            "=?UTF8?Q?a b?=",
            "=?UTF8?Q?a\u{feff}b?=",
            "=?UTF8?Q?a?x",
        ] {
            assert_eq!(projection(&units(invalid)), vec![literal(invalid)]);
        }
    }

    #[test]
    fn empty_words_and_only_interword_whitespace_are_elided() {
        assert_eq!(
            projection(&units("=?UTF8?B??= \t =?latin1?Q??=")),
            vec![word(1, "UTF8", ""), word(2, "latin1", ""),]
        );
        let whitespace = " \t\n\u{000b}\u{000c}\r\u{a0}\u{1680}\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}";
        let input = format!("=?UTF8?B??={whitespace}=?UTF8?Q??={whitespace}");
        assert_eq!(
            projection(&units(&input)),
            vec![
                word(1, "UTF8", ""),
                word(2, "UTF8", ""),
                literal(whitespace),
            ]
        );
        assert_eq!(
            projection(&units(" =?UTF8?B??= ")),
            vec![literal(" "), word(1, "UTF8", ""), literal(" "),]
        );
        assert_eq!(
            projection(&units("=?UTF8?B??=\u{85}=?UTF8?Q??=")),
            vec![word(1, "UTF8", ""), literal("\u{85}"), word(2, "UTF8", ""),]
        );
    }

    #[test]
    fn malformed_candidate_is_literal_and_later_words_still_match() {
        assert_eq!(
            projection(&units("=?bad?X?=?UTF8?B?QQ==?=")),
            vec![literal("=?bad?X?"), word(1, "UTF8", "QQ=="),]
        );
        assert_eq!(
            projection(&units("=?UTF8?B??= =?bad?X?a?= =?UTF8?Q?z?=")),
            vec![
                word(1, "UTF8", ""),
                literal(" =?bad?X?a?= "),
                word(2, "UTF8", "z"),
            ]
        );
        assert!(projection(&[]).is_empty());
        assert_eq!(
            projection(&units("no encoded word")),
            vec![literal("no encoded word")]
        );
    }

    #[test]
    fn unicode_transfer_payload_and_literal_surrogates_are_never_lossy() {
        let mut input = vec![0xdc00];
        input.extend(units("=?UTF8?Q?"));
        input.push(0xd800);
        input.extend(units("?="));
        assert_eq!(
            projection(&input),
            vec![(0, vec![0xdc00], vec![]), (2, units("UTF8"), vec![0xd800]),]
        );
        assert_eq!(
            projection(&units("=?UTF8?Q?é😀?=")),
            vec![word(2, "UTF8", "é😀")]
        );
    }

    #[test]
    fn exhausted_work_and_value_bound_fail_before_a_plan_is_returned() {
        let limits = HeaderDecodeLimits {
            work_units: 1,
            ..HeaderDecodeLimits::default()
        };
        let mut limited = DecodeBudget::new(limits).expect("nonzero configured work");
        assert!(matches!(
            plan(&units("=?UTF8?B??="), &mut limited),
            Err(HeaderDecodeError::LimitExceeded)
        ));
        let limits = HeaderDecodeLimits {
            max_value_units: 3,
            ..HeaderDecodeLimits::default()
        };
        let mut limited = DecodeBudget::new(limits).expect("nonzero configured value bound");
        assert!(matches!(
            plan(&units("four"), &mut limited),
            Err(HeaderDecodeError::LimitExceeded)
        ));
    }

    #[test]
    fn word_part_ceiling_fails_instead_of_returning_a_truncated_plan() {
        let limits = HeaderDecodeLimits {
            max_value_units: 1_048_576,
            ..HeaderDecodeLimits::default()
        };
        let mut limited = DecodeBudget::new(limits).expect("valid hard value ceiling");
        let input = units(&"=?x?B??=".repeat(65_537));
        assert!(input.len() < 1_048_576);
        assert!(matches!(
            plan(&input, &mut limited),
            Err(HeaderDecodeError::LimitExceeded)
        ));
    }
}
