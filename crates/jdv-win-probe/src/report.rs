//! The probe's lines, and its summary and exit codes.
//!
//! A line is `jdv_platform_win::line_grammar`'s with the word `PROBE`.

use Verdict::{Fail, Pass};
use jdv_platform_win::line_grammar::ProbeWord;
pub use jdv_platform_win::line_grammar::Verdict;
#[cfg(test)]
pub use jdv_platform_win::line_grammar::sanitise;

/// One `PROBE <name> PASS|FAIL <detail>` line.
pub type Line = jdv_platform_win::line_grammar::Line<ProbeWord>;

/// The count of the lines before the summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub passed: usize,
    pub failed: usize,
}

impl Summary {
    /// Counts `line`.
    pub fn add(&mut self, line: &Line) {
        match line.verdict {
            Verdict::Pass => self.passed += 1,
            Verdict::Fail => self.failed += 1,
        }
    }

    /// `PROBE summary PASS|FAIL passed=<n> failed=<n>`.
    pub fn line(&self) -> Line {
        let verdict = if self.failed == 0 { Pass } else { Fail };
        let detail = format!("passed={} failed={}", self.passed, self.failed);
        Line::new("summary", verdict, &detail).expect("a valid name")
    }

    /// 0 when every line passed, 1 otherwise.
    pub fn exit_code(&self) -> u8 {
        if self.failed == 0 { 0 } else { 1 }
    }
}
