//! The line grammar of the selftest's and the Windows probe's report lines, `<word> <name> PASS|FAIL <detail>`,
//! written once with the first word as a parameter: `SELFTEST` for the selftest, `PROBE` for the probe.

use std::fmt;
use std::marker::PhantomData;

/// A check's verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
}

/// The first word of a line.
pub trait Word {
    const WORD: &'static str;
}

/// `SELFTEST`, the selftest's word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelftestWord;

impl Word for SelftestWord {
    const WORD: &'static str = "SELFTEST";
}

/// `PROBE`, the Windows probe's word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeWord;

impl Word for ProbeWord {
    const WORD: &'static str = "PROBE";
}

/// One `<word> <name> PASS|FAIL <detail>` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line<W> {
    pub name: String,
    pub verdict: Verdict,
    pub detail: String,
    word: PhantomData<W>,
}

impl<W: Word> Line<W> {
    /// A line, or `None` if `name` is outside `[a-z0-9.-]{1,40}`; the detail is [`sanitise`]d.
    pub fn new(name: &str, verdict: Verdict, detail: &str) -> Option<Self> {
        let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-';
        let valid = (1..=40).contains(&name.len()) && name.bytes().all(ok);
        valid.then(|| Line {
            name: name.to_owned(),
            verdict,
            detail: sanitise(detail),
            word: PhantomData,
        })
    }

    /// The inverse of `Display`: `None` for anything that isn't a line `new` could have made.
    pub fn parse(text: &str) -> Option<Self> {
        let (name, rest) = text
            .strip_prefix(W::WORD)?
            .strip_prefix(' ')?
            .split_once(' ')?;
        let (verdict, detail) = match rest.split_once(' ')? {
            ("PASS", detail) => (Verdict::Pass, detail),
            ("FAIL", detail) => (Verdict::Fail, detail),
            _ => return None,
        };
        Self::new(name, verdict, detail).filter(|line| line.detail == detail)
    }
}

impl<W: Word> fmt::Display for Line<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let verdict = match self.verdict {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
        };
        write!(f, "{} {} {verdict} {}", W::WORD, self.name, self.detail)
    }
}

/// `detail` as printable ASCII: each control character a space, each other non-ASCII character
/// `?`, and over 160 characters cut to 160 ending `...`.
pub fn sanitise(detail: &str) -> String {
    let printable = |c: char| match c {
        c if c.is_control() => ' ',
        c if !c.is_ascii() => '?',
        c => c,
    };
    let mut out: String = detail.chars().map(printable).collect();
    // Every character is ASCII now, so bytes and characters agree.
    if out.len() > 160 {
        out.truncate(157);
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn both(name: &str, verdict: Verdict, detail: &str) -> (String, String) {
        let selftest = Line::<SelftestWord>::new(name, verdict, detail).expect("a valid name");
        let probe = Line::<ProbeWord>::new(name, verdict, detail).expect("a valid name");
        (selftest.to_string(), probe.to_string())
    }

    #[test]
    fn each_word_starts_its_lines() {
        assert_eq!(
            both("console", Verdict::Pass, "session 1"),
            (
                "SELFTEST console PASS session 1".into(),
                "PROBE console PASS session 1".into()
            )
        );
        assert_eq!(
            both("x.0-1", Verdict::Fail, "a\nb"),
            (
                "SELFTEST x.0-1 FAIL a b".into(),
                "PROBE x.0-1 FAIL a b".into()
            )
        );
    }

    #[test]
    fn a_line_parses_under_its_own_word_only() {
        let selftest = Line::<SelftestWord>::new("gdi", Verdict::Pass, "ok").unwrap();
        let probe = Line::<ProbeWord>::new("gdi", Verdict::Pass, "ok").unwrap();
        assert_eq!(Line::parse(&selftest.to_string()), Some(selftest.clone()));
        assert_eq!(Line::parse(&probe.to_string()), Some(probe.clone()));
        assert_eq!(Line::<ProbeWord>::parse(&selftest.to_string()), None);
        assert_eq!(Line::<SelftestWord>::parse(&probe.to_string()), None);
        for text in [
            "SELFTESTgdi PASS ok",
            "PROBEgdi PASS ok",
            "PROBE  gdi PASS ok",
            "PROBE gdi OK ok",
        ] {
            assert_eq!(Line::<SelftestWord>::parse(text), None, "{text:?}");
            assert_eq!(Line::<ProbeWord>::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn both_words_refuse_the_same_names() {
        let long = "a".repeat(41);
        for bad in ["", "Session", "a b", "a_b", "é", long.as_str()] {
            assert_eq!(
                Line::<SelftestWord>::new(bad, Verdict::Pass, "x"),
                None,
                "{bad:?}"
            );
            assert_eq!(
                Line::<ProbeWord>::new(bad, Verdict::Pass, "x"),
                None,
                "{bad:?}"
            );
        }
    }
}
