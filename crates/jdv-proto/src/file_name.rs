//! Basename rules: the one name check jdvd and the agent call. The browser's copy is
//! tested against the same `tests/vectors/file_names.json`.

/// Longest file name in bytes, for every check of one.
pub const MAX_FILE_NAME_BYTES: usize = 255;

/// The rule a name breaks. [`check`] tests them in this order and reports the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// Zero bytes.
    Empty,
    /// More than [`MAX_FILE_NAME_BYTES`] bytes.
    TooLong,
    /// Contains `/`.
    Slash,
    /// Contains `\`.
    Backslash,
    /// Contains `..`.
    DotDot,
    /// Contains a `char::is_control()` character (Cc: U+0000–U+001F, U+007F–U+009F).
    Control,
    /// Contains U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069, U+2028 or U+2029.
    Bidi,
    /// Contains a format character (a fixed list of Unicode 15.0's Cf) that isn't `Bidi`.
    Invisible,
    /// Contains any of `< > : " | ? *`.
    Forbidden,
    /// Starts with `.`, a space, `-` or a no-break space (U+00A0, U+2007, U+202F).
    Leading,
    /// Ends with a space, `.` or a no-break space.
    Trailing,
    /// Its stem (before the first `.`, trailing spaces dropped) is a Windows device name.
    Reserved,
}

/// The no-break spaces a name can't start or end with.
const NBSP: [char; 3] = ['\u{A0}', '\u{2007}', '\u{202F}'];

/// The format characters: a fixed list, not a Unicode table, so the page's copy can't drift.
fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

fn is_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

fn is_reserved(stem: &str) -> bool {
    let stem = stem.trim_end_matches(' ');
    if stem.eq_ignore_ascii_case("CONIN$") || stem.eq_ignore_ascii_case("CONOUT$") {
        return true;
    }
    // `get` is `None` when byte 3 is inside a character, so a non-ASCII stem never panics here.
    let (Some(head), Some(tail)) = (stem.get(..3), stem.get(3..)) else {
        return false;
    };
    let is = |w: &str| head.eq_ignore_ascii_case(w);
    match tail {
        "" => is("CON") || is("PRN") || is("AUX") || is("NUL"),
        "\u{B9}" | "\u{B2}" | "\u{B3}" => is("COM") || is("LPT"),
        t if t.len() == 1 && t.as_bytes()[0].is_ascii_digit() => is("COM") || is("LPT"),
        _ => false,
    }
}

/// Checks `name` against every [`NameError`] rule.
pub fn check(name: &str) -> Result<(), NameError> {
    use NameError::*;
    let fails = [
        (Empty, name.is_empty()),
        (TooLong, name.len() > MAX_FILE_NAME_BYTES),
        (Slash, name.contains('/')),
        (Backslash, name.contains('\\')),
        (DotDot, name.contains("..")),
        (Control, name.chars().any(char::is_control)),
        (Bidi, name.chars().any(is_bidi)),
        (Invisible, name.chars().any(is_format)),
        (
            Forbidden,
            name.contains(['<', '>', ':', '"', '|', '?', '*']),
        ),
        (
            Leading,
            name.starts_with(['.', ' ', '-']) || name.starts_with(NBSP),
        ),
        (Trailing, name.ends_with([' ', '.']) || name.ends_with(NBSP)),
        (
            Reserved,
            is_reserved(name.split('.').next().unwrap_or(name)),
        ),
    ];
    match fails.into_iter().find(|&(_, f)| f) {
        Some((e, _)) => Err(e),
        None => Ok(()),
    }
}

/// `<stem> (n).<ext>`, the extension being after the last `.` (a leading `.` starts no extension), or
/// `None` when the result would pass [`MAX_FILE_NAME_BYTES`] bytes. The 1–99 range of `n` is the caller's to apply.
pub fn suffixed(name: &str, n: u32) -> Option<String> {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    let out = format!("{stem} ({n}){ext}");
    (out.len() <= MAX_FILE_NAME_BYTES).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn vector_text() -> String {
        let p = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/file_names.json");
        std::fs::read_to_string(p).unwrap()
    }

    /// Non-printable characters are written as JSON `\u` escapes, never raw. The file is printable
    /// ASCII plus newlines, so no invisible (bidi, separator, control) character can hide in it.
    #[test]
    fn vector_file_escapes_non_printable() {
        for (line, text) in vector_text().lines().enumerate() {
            for c in text.chars() {
                assert!(
                    c.is_ascii() && !c.is_ascii_control(),
                    "line {}: raw U+{:04X}, write it as a \\u escape",
                    line + 1,
                    c as u32
                );
            }
        }
    }

    fn rule(e: NameError) -> &'static str {
        use NameError::*;
        match e {
            Empty => "empty",
            TooLong => "too_long",
            Slash => "slash",
            Backslash => "backslash",
            DotDot => "dot_dot",
            Control => "control",
            Bidi => "bidi",
            Invisible => "invisible",
            Forbidden => "forbidden",
            Leading => "leading",
            Trailing => "trailing",
            Reserved => "reserved",
        }
    }

    #[test]
    fn every_vector_entry() {
        let v: serde_json::Value = serde_json::from_str(&vector_text()).unwrap();
        let accept = v["accept"].as_array().unwrap();
        for n in accept {
            let n = n.as_str().unwrap();
            assert_eq!(check(n), Ok(()), "{n:?}");
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut too_long = Vec::new();
        for e in v["refuse"].as_array().unwrap() {
            let n = e["name"].as_str().unwrap();
            let got = check(n).map_err(rule);
            assert_eq!(got, Err(e["rule"].as_str().unwrap()), "{n:?}");
            seen.insert(got.unwrap_err());
            if got == Err("too_long") {
                too_long.push(n.len());
            }
        }
        assert_eq!(seen.len(), 12, "one refused name per rule: {seen:?}");
        assert!(
            accept
                .iter()
                .any(|n| n.as_str().unwrap().len() == MAX_FILE_NAME_BYTES)
        );
        assert!(too_long.contains(&(MAX_FILE_NAME_BYTES + 1)));
    }

    #[test]
    fn multi_byte_char_straddling_255_bytes() {
        let n = "a".repeat(254) + "\u{E9}";
        assert_eq!(n.len(), 256);
        assert_eq!(check(&n), Err(NameError::TooLong));
        assert_eq!(check(&n[1..]), Ok(()));
    }

    #[test]
    fn suffixed_examples() {
        assert_eq!(suffixed("a.txt", 1).as_deref(), Some("a (1).txt"));
        assert_eq!(
            suffixed("archive.tar.gz", 2).as_deref(),
            Some("archive.tar (2).gz")
        );
        assert_eq!(suffixed("README", 1).as_deref(), Some("README (1)"));
    }

    #[test]
    fn suffixed_over_255_bytes_is_none() {
        let n = "a".repeat(251) + ".txt";
        assert_eq!(suffixed(&n, 1), None);
        let fits = "a".repeat(247) + ".txt";
        assert_eq!(
            suffixed(&fits, 1).map(|s| s.len()),
            Some(MAX_FILE_NAME_BYTES)
        );
    }

    /// The Cf ranges, inclusive.
    const CF: [(u32, u32); 21] = [
        (0xAD, 0xAD),
        (0x600, 0x605),
        (0x61C, 0x61C),
        (0x6DD, 0x6DD),
        (0x70F, 0x70F),
        (0x890, 0x891),
        (0x8E2, 0x8E2),
        (0x180E, 0x180E),
        (0x200B, 0x200F),
        (0x202A, 0x202E),
        (0x2060, 0x2064),
        (0x2066, 0x206F),
        (0xFEFF, 0xFEFF),
        (0xFFF9, 0xFFFB),
        (0x110BD, 0x110BD),
        (0x110CD, 0x110CD),
        (0x13430, 0x1343F),
        (0x1BCA0, 0x1BCA3),
        (0x1D173, 0x1D17A),
        (0xE0001, 0xE0001),
        (0xE0020, 0xE007F),
    ];

    /// Each Cf range's first and last code point is refused, as `Bidi` when it is a bidi control.
    #[test]
    fn format_characters_are_invisible() {
        for (a, b) in CF {
            for cp in [a, b] {
                let c = char::from_u32(cp).unwrap();
                let want = if is_bidi(c) {
                    NameError::Bidi
                } else {
                    NameError::Invisible
                };
                assert_eq!(check(&format!("a{c}b.txt")), Err(want), "U+{cp:04X}");
            }
        }
        assert_eq!(check("a\u{200E}b"), Err(NameError::Bidi));
    }

    /// A no-break space at either end, or a leading `-`.
    #[test]
    fn edge_no_break_spaces_and_dash() {
        for c in ['\u{A0}', '\u{2007}', '\u{202F}'] {
            assert_eq!(check(&format!("{c}a.txt")), Err(NameError::Leading));
            assert_eq!(check(&format!("a.txt{c}")), Err(NameError::Trailing));
            assert_eq!(check(&format!("a{c}b.txt")), Ok(()));
        }
        assert_eq!(check("-x"), Err(NameError::Leading));
        assert_eq!(check("-rf"), Err(NameError::Leading));
        assert_eq!(check("a-b.txt"), Ok(()));
        assert_eq!(check("a-"), Ok(()));
    }

    /// CONIN$, CONOUT$ and stems with trailing spaces.
    #[test]
    fn console_names_and_spaced_stems_are_reserved() {
        for n in [
            "CONIN$",
            "conout$.txt",
            "CON .txt",
            "nul  .txt",
            "Conin$.log",
        ] {
            assert_eq!(check(n), Err(NameError::Reserved), "{n:?}");
        }
        for n in ["CONSOLE.txt", "con$.txt", "CONIN", "conout.txt", " CON.txt"] {
            assert_ne!(check(n), Err(NameError::Reserved), "{n:?}");
        }
        assert_eq!(check("CONSOLE.txt"), Ok(()));
        assert_eq!(check("con$.txt"), Ok(()));
    }

    fn name() -> impl Strategy<Value = String> {
        let c = prop_oneof![
            any::<char>(),
            prop::sample::select(vec![
                '/', '\\', '.', '\0', '\n', '\u{85}', ' ', 'a', '\u{E9}'
            ]),
        ];
        prop::collection::vec(c, 0..300).prop_map(|v| v.into_iter().collect())
    }

    proptest! {
        #[test]
        fn check_never_panics_or_accepts_separators(n in name()) {
            if check(&n).is_ok() {
                prop_assert!(!n.contains(['/', '\\']));
                prop_assert!(!n.contains(".."));
                prop_assert!(!n.chars().any(char::is_control));
            }
        }
    }
}
