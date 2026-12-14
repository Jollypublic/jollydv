//! The clipboard's text rules on a Windows host.
//!
//! No OS call. [`to_clipboard`] and [`from_clipboard`] convert between the stream's UTF-8 with LF and
//! `CF_UNICODETEXT`'s NUL-terminated UTF-16 with CR-LF; [`Retry`] spaces the opens of a clipboard another window
//! holds; [`is_offered`] says whether a change may cross.

use std::error::Error;
use std::fmt;
use std::time::Duration;

/// Largest text either way, in bytes of UTF-8 (ADR-004 decision 4; spec/protocol.md §4.1).
pub const MAX_TEXT: usize = 16 * 1024 * 1024;

/// Opens of a held clipboard, and the wait between two.
// draft: gate: PA-49
pub const OPENS: u32 = 5;
// draft: gate: PA-49
pub const APART: Duration = Duration::from_millis(5);

/// The only input desktop text crosses on (ADR-004 Amendment 2 rule 1).
const DEFAULT: &str = "Default";

/// Why text was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextError {
    /// The text holds a NUL: refused, not truncated.
    Nul,
    /// Above [`MAX_TEXT`] bytes of UTF-8.
    TooLarge,
}

impl fmt::Display for TextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Nul => "text holds a NUL",
            Self::TooLarge => "text over 16 MiB",
        })
    }
}

impl Error for TextError {}

/// The text to place as `CF_UNICODETEXT`: UTF-16 ending in one NUL, with every LF that has no CR before it turned
/// into CR-LF. The buffer is sized exactly before it is filled, so for n bytes of UTF-8 it holds at most 2n + 1
/// units, 4n + 2 bytes.
pub fn to_clipboard(utf8: &str) -> Result<Vec<u16>, TextError> {
    if utf8.len() > MAX_TEXT {
        return Err(TextError::TooLarge);
    }
    if utf8.contains('\0') {
        return Err(TextError::Nul);
    }
    let mut units = Vec::with_capacity(placed(utf8).count() + 1);
    units.extend(placed(utf8));
    units.push(0);
    Ok(units)
}

/// `utf8` as UTF-16, a CR put before each LF that has none.
fn placed(utf8: &str) -> impl Iterator<Item = u16> + '_ {
    let mut previous = None;
    utf8.chars().flat_map(move |c| {
        let cr = (c == '\n' && previous != Some('\r')).then_some(u16::from(b'\r'));
        previous = Some(c);
        let mut buffer = [0; 2];
        let len = c.encode_utf16(&mut buffer).len();
        cr.into_iter().chain(buffer.into_iter().take(len))
    })
}

/// The text read from `CF_UNICODETEXT`: up to the slice's end or its first NUL, whichever comes first, never past
/// the slice; CR-LF becomes LF and an unpaired surrogate U+FFFD. Refused once it passes [`MAX_TEXT`] bytes.
pub fn from_clipboard(units: &[u16]) -> Result<String, TextError> {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    let mut text = String::new();
    for c in char::decode_utf16(units[..end].iter().copied()) {
        let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
        if c == '\n' && text.ends_with('\r') {
            text.pop();
        }
        text.push(c);
        if text.len() > MAX_TEXT {
            return Err(TextError::TooLarge);
        }
    }
    Ok(text)
}

/// What to do before the next `OpenClipboard`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Open after this wait.
    Open { after: Duration },
    /// [`OPENS`] opens have failed: the transfer is "not owned".
    NotOwned,
}

/// The opens of one transfer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Retry {
    tried: u32,
}

impl Retry {
    pub fn new() -> Self {
        Self::default()
    }

    /// The first open is at once, each later one [`APART`] after the last, and none after the [`OPENS`]th.
    pub fn next_open(&mut self) -> Next {
        if self.tried >= OPENS {
            return Next::NotOwned;
        }
        let after = if self.tried == 0 {
            Duration::ZERO
        } else {
            APART
        };
        self.tried += 1;
        Next::Open { after }
    }
}

/// Whether a clipboard change is offered to the client: never the agent's own write, and nothing while
/// the input desktop is not `Default`.
// gate: PA-47, PA-50, PA-98
pub fn is_offered(owner_is_self: bool, input_desktop: &str) -> bool {
    !owner_is_self && input_desktop == DEFAULT
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// (the stream's text, what is placed without its NUL, what reads back).
    const VECTORS: &[(&str, &str, &str)] = &[
        ("", "", ""),
        ("a", "a", "a"),
        ("a\nb", "a\r\nb", "a\nb"),
        ("\n\n", "\r\n\r\n", "\n\n"),
        ("a\r\nb", "a\r\nb", "a\nb"),
        ("\r\r\n", "\r\r\n", "\r\n"),
        ("a\rb", "a\rb", "a\rb"),
        ("é😀\n", "é😀\r\n", "é😀\n"),
    ];

    fn placed(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    #[test]
    fn lf_becomes_cr_lf_once() {
        for &(text, want, back) in VECTORS {
            let units = to_clipboard(text);
            assert_eq!(units, Ok(placed(want)), "{text:?}");
            assert_eq!(
                from_clipboard(&placed(want)).as_deref(),
                Ok(back),
                "{text:?}"
            );
        }
    }

    #[test]
    fn cr_lf_is_not_doubled() {
        let once = to_clipboard("a\r\nb\n").unwrap();
        assert_eq!(once, placed("a\r\nb\r\n"));
        let back = from_clipboard(&once).unwrap();
        assert_eq!(to_clipboard(&back).unwrap(), once);
    }

    #[test]
    fn a_nul_is_refused() {
        assert_eq!(to_clipboard("a\0b"), Err(TextError::Nul));
        assert_eq!(to_clipboard("\0"), Err(TextError::Nul));
    }

    #[test]
    fn text_above_16_mib_is_refused() {
        let max = "a".repeat(MAX_TEXT);
        assert_eq!(to_clipboard(&max).map(|u| u.len()), Ok(MAX_TEXT + 1));
        assert_eq!(to_clipboard(&format!("{max}a")), Err(TextError::TooLarge));
        let units = vec![u16::from(b'a'); MAX_TEXT + 1];
        assert_eq!(
            from_clipboard(&units[..MAX_TEXT]).map(|t| t.len()),
            Ok(MAX_TEXT)
        );
        assert_eq!(from_clipboard(&units), Err(TextError::TooLarge));
    }

    proptest! {
        #[test]
        fn the_allocation_is_at_most_4n_plus_2(text in "[a\n\r\u{e9}\u{20ac}\u{1f600}]{0,64}|\\PC{0,64}") {
            prop_assume!(!text.contains('\0'));
            let units = to_clipboard(&text).unwrap();
            prop_assert!(units.capacity() * 2 <= 4 * text.len() + 2);
            prop_assert_eq!(units.last(), Some(&0));
        }
    }

    #[test]
    fn a_read_stops_at_the_slice_not_past_it() {
        let buffer = placed("abcdef");
        assert_eq!(from_clipboard(&buffer[..3]).as_deref(), Ok("abc"));
        assert_eq!(from_clipboard(&buffer[..0]).as_deref(), Ok(""));
        // No NUL in the slice: all of it, and nothing after.
        assert_eq!(from_clipboard(&buffer[..6]).as_deref(), Ok("abcdef"));
        // A NUL inside the slice ends it.
        assert_eq!(from_clipboard(&placed("ab\0cd")).as_deref(), Ok("ab"));
    }

    #[test]
    fn an_unpaired_surrogate_is_replaced() {
        let units = [u16::from(b'a'), 0xD800, u16::from(b'b'), 0xDC00];
        assert_eq!(from_clipboard(&units).as_deref(), Ok("a\u{FFFD}b\u{FFFD}"));
    }

    #[test]
    fn the_sixth_open_is_not_tried() {
        let mut retry = Retry::new();
        assert_eq!(
            retry.next_open(),
            Next::Open {
                after: Duration::ZERO
            }
        );
        for _ in 1..OPENS {
            assert_eq!(retry.next_open(), Next::Open { after: APART });
        }
        assert_eq!(retry.next_open(), Next::NotOwned);
        assert_eq!(retry.next_open(), Next::NotOwned);
        assert_eq!((OPENS, APART), (5, Duration::from_millis(5)));
    }

    #[test]
    fn the_agents_own_write_is_not_offered() {
        assert!(!is_offered(true, "Default"));
        assert!(is_offered(false, "Default"));
    }

    #[test]
    fn nothing_is_offered_on_winlogon() {
        for desktop in ["Winlogon", "Screen-saver", "default", ""] {
            assert!(!is_offered(false, desktop), "{desktop}");
            assert!(!is_offered(true, desktop), "{desktop}");
        }
    }
}
