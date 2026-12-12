//! A throttle for repeated log lines: either the first line in full and then a count, or one summary line per
//! window, so that a flood of one refusal writes a bounded number of lines.
