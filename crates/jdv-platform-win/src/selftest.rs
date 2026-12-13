//! The selftest's lines and its report.
//!
//! A line is [`line_grammar`](crate::line_grammar)'s with the word `SELFTEST`, the grammar the probe's lines use with
//! the word `PROBE`.

use crate::line_grammar::SelftestWord;
// The grammar's items under their old paths, kept for their users.
pub use crate::line_grammar::{Verdict, sanitise};

/// The most lines a run prints, the `overflow` line included.
pub const MAX_LINES: usize = 40;

/// One `SELFTEST <name> PASS|FAIL <detail>` line.
pub type Line = crate::line_grammar::Line<SelftestWord>;

/// The lines of a run, at most [`MAX_LINES`].
#[derive(Clone, Debug, Default)]
pub struct Report {
    lines: Vec<Line>,
    overflowed: bool,
}

impl Report {
    /// Adds `line`. The 41st line replaces the 40th with `SELFTEST overflow FAIL`; later ones are dropped.
    pub fn push(&mut self, line: Line) {
        if self.overflowed {
            return;
        }
        if self.lines.len() == MAX_LINES {
            self.overflowed = true;
            let overflow =
                Line::new("overflow", Verdict::Fail, "more than 40 lines").expect("a valid name");
            self.lines[MAX_LINES - 1] = overflow;
        } else {
            self.lines.push(line);
        }
    }

    /// The lines held.
    pub fn lines(&self) -> &[Line] {
        &self.lines
    }

    /// 0 when no line failed, 1 otherwise; never 3010, which would reboot the box.
    pub fn exit_code(&self) -> u32 {
        if self.lines.iter().any(|l| l.verdict == Verdict::Fail) {
            1
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass(name: &str) -> Line {
        Line::new(name, Verdict::Pass, "ok").unwrap()
    }

    #[test]
    fn a_line_prints_in_the_fixed_form() {
        let line = Line::new("console", Verdict::Pass, "session 1").unwrap();
        assert_eq!(line.to_string(), "SELFTEST console PASS session 1");
        let line = Line::new("launch", Verdict::Fail, "no").unwrap();
        assert_eq!(line.to_string(), "SELFTEST launch FAIL no");
    }

    #[test]
    fn parse_inverts_display() {
        let line = Line::new("child.dxgi.0.1", Verdict::Fail, "lost\nagain").unwrap();
        assert_eq!(line.to_string(), "SELFTEST child.dxgi.0.1 FAIL lost again");
        assert_eq!(Line::parse(&line.to_string()), Some(line));
        let empty = Line::new("gdi", Verdict::Pass, "").unwrap();
        assert_eq!(Line::parse(&empty.to_string()), Some(empty));
        let long = format!("SELFTEST x PASS {}", "d".repeat(161));
        let grammar = [
            "",
            "SELFTEST",
            "SELFTEST x",
            "SELFTEST x PASS",
            "SELFTEST x OK d",
        ];
        let names = [
            "selftest x PASS d",
            "SELFTEST X PASS d",
            "SELFTEST  x PASS d",
        ];
        let details = ["SELFTEST x PASS a\tb", "SELFTEST x PASS é", long.as_str()];
        for text in grammar.into_iter().chain(names).chain(details) {
            assert_eq!(Line::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_long_detail_is_cut_to_160_characters() {
        assert_eq!(sanitise(&"y".repeat(160)), "y".repeat(160));
        let cut = format!("{}...", "y".repeat(157));
        assert_eq!(sanitise(&"y".repeat(161)), cut);
        assert_eq!(
            sanitise(&"é".repeat(161)),
            format!("{}...", "?".repeat(157))
        );
    }

    #[test]
    fn a_newline_in_a_detail_is_a_space() {
        // The probe's vector (its `main.rs`): DEL and C1 controls are spaces too.
        assert_eq!(sanitise("a\tb\nc\r\u{7f}d é…\u{85}x"), "a b c  d ?? x");
        let line = Line::new("x", Verdict::Pass, "a\nb").unwrap();
        assert_eq!(line.detail, "a b");
    }

    #[test]
    fn a_bad_name_is_refused() {
        let (long, longest) = ("a".repeat(41), "a".repeat(40));
        for bad in ["", "Session", "a b", "a_b", "é", long.as_str()] {
            assert_eq!(Line::new(bad, Verdict::Pass, "x"), None, "{bad:?}");
        }
        assert!(Line::new("after-sas.output.0.1", Verdict::Pass, "x").is_some());
        assert!(Line::new(&longest, Verdict::Pass, "x").is_some());
    }

    #[test]
    fn a_41st_line_becomes_overflow_fail() {
        let mut report = Report::default();
        for i in 0..40 {
            report.push(pass(&format!("c{i}")));
        }
        assert_eq!(report.lines().len(), 40);
        assert_eq!(report.exit_code(), 0);
        report.push(pass("c40"));
        report.push(pass("c41"));
        // Never more than 40 lines: the overflow line takes the 40th place.
        assert_eq!(report.lines().len(), MAX_LINES);
        assert_eq!(report.lines()[38].name, "c38");
        let last = report.lines().last().unwrap();
        assert_eq!(
            (last.name.as_str(), last.verdict),
            ("overflow", Verdict::Fail)
        );
        assert!(last.to_string().starts_with("SELFTEST overflow FAIL"));
        assert_eq!(report.exit_code(), 1);
    }

    #[test]
    fn one_fail_gives_a_non_zero_exit_that_is_not_3010() {
        let mut report = Report::default();
        assert_eq!(report.exit_code(), 0);
        report.push(pass("a"));
        report.push(Line::new("b", Verdict::Fail, "x").unwrap());
        assert_ne!(report.exit_code(), 0);
        assert_ne!(report.exit_code(), 3010);
    }
}
