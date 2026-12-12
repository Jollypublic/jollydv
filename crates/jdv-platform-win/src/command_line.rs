//! A Windows command line, quoted so the C runtime's parser gives each argument back unchanged ("Parsing C++
//! command-line arguments", Microsoft Learn). Built on every target and tested on Linux; `launch` passes it to
//! `CreateProcessAsUserW`.

const QUOTE: u16 = b'"' as u16;
const BACKSLASH: u16 = b'\\' as u16;

/// The program in quotes, then each argument, separated by spaces and ending in a NUL; `None` if any of them holds a
/// NUL, or the program a quote, which the runtime's rule for the first token (up to the next quote) can't carry.
pub fn command_line(program: &[u16], args: &[&[u16]]) -> Option<Vec<u16>> {
    let nul = |a: &[u16]| a.contains(&0);
    if program.contains(&QUOTE) || nul(program) || args.iter().any(|a| nul(a)) {
        return None;
    }
    let mut line = [&[QUOTE], program, &[QUOTE]].concat();
    for arg in args {
        line.push(u16::from(b' '));
        push_arg(&mut line, arg);
    }
    line.push(0);
    Some(line)
}

/// One argument: as it is when it is neither empty nor holds a space, tab or quote; otherwise in quotes, with each
/// quote escaped and each run of backslashes before a quote, or before the closing one, doubled.
fn push_arg(line: &mut Vec<u16>, arg: &[u16]) {
    let special = |c: &u16| [u16::from(b' '), u16::from(b'\t'), QUOTE].contains(c);
    if !arg.is_empty() && !arg.iter().any(special) {
        line.extend_from_slice(arg);
        return;
    }
    line.push(QUOTE);
    let mut backslashes = 0;
    for &c in arg {
        if c == BACKSLASH {
            backslashes += 1;
            continue;
        }
        // 2n + 1 backslashes and a quote read as n backslashes and the quote; n before anything else stay n.
        if c == QUOTE {
            backslashes = 2 * backslashes + 1;
        }
        line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
        line.push(c);
        backslashes = 0;
    }
    line.extend(std::iter::repeat_n(BACKSLASH, 2 * backslashes));
    line.push(QUOTE);
}

#[cfg(test)]
mod tests {
    use super::command_line;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn each_argument_is_quoted_only_when_it_needs_it() {
        let cases = [
            ("--child", "--child"),
            ("", r#""""#),
            ("a b", r#""a b""#),
            ("c\td", "\"c\td\""),
            (r#"say "hi""#, r#""say \"hi\"""#),
            // Backslashes are literal unless a quote follows them.
            (r"C:\dir\", r"C:\dir\"),
            (r"a\\b c", r#""a\\b c""#),
            // A trailing run is doubled before the closing quote; a run before a quote becomes 2n + 1.
            (r"C:\my dir\", r#""C:\my dir\\""#),
            (r#"a\"b"#, r#""a\\\"b""#),
        ];
        // The program is always quoted, so its space needs nothing more.
        let program = wide(r"C:\jdv probe\prog.exe");
        for (arg, quoted) in cases {
            let line = command_line(&program, &[&wide(arg), &wide("8")]).expect(arg);
            let expected = format!("\"C:\\jdv probe\\prog.exe\" {quoted} 8\0");
            assert_eq!(String::from_utf16(&line).unwrap(), expected, "{arg}");
        }
        assert_eq!(command_line(&wide("p"), &[]), Some(wide("\"p\"\0")));
    }

    #[test]
    fn a_nul_or_a_quote_in_the_program_is_refused() {
        let program = wide("prog.exe");
        assert_eq!(command_line(&wide("pr\"og.exe"), &[]), None);
        assert_eq!(command_line(&wide("prog\0.exe"), &[]), None);
        assert_eq!(command_line(&program, &[&wide("a\0b")]), None);
        assert!(command_line(&program, &[&wide(r#"a"b"#)]).is_some());
    }
}
