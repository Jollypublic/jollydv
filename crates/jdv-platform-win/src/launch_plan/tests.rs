use std::cell::Cell;

use super::*;

const AGENT: &str = r"C:\Program Files\jdv\jdv-agent.exe";
const PIPES: Pipes = Pipes {
    read: 0x1a4,
    write: 0x1b8,
    stderr: 0x1c0,
};

const OPENH264: &str = r"C:\Program Files\jdv\openh264.dll";

fn host() -> Host {
    let vars = [
        ("SystemRoot", r"C:\Windows"),
        ("windir", r"C:\Windows"),
        ("SystemDrive", "C:"),
        ("TEMP", r"C:\Windows\TEMP"),
        ("TMP", r"C:\Windows\TEMP"),
        ("PATH", r"C:\Users\mallory\bin;C:\Windows\system32"),
        ("USERPROFILE", r"C:\Users\mallory"),
        ("COMSPEC", r"C:\Users\mallory\cmd.exe"),
    ];
    Host {
        vars: vars
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        system_dir: r"C:\Windows\system32".into(),
    }
}

fn text(w: &[u16]) -> String {
    String::from_utf16(w).unwrap()
}

/// The block's entries, without their NULs.
fn entries(p: &Plan) -> Vec<String> {
    let s = text(&p.environment);
    assert!(s.ends_with("\0\0"), "{s:?}");
    s.trim_end_matches('\0')
        .split('\0')
        .map(str::to_owned)
        .collect()
}

fn ok() -> Plan {
    plan(AGENT, PIPES, 3, &host(), OPENH264, None).unwrap()
}

#[test]
fn the_path_is_the_application_name_and_is_absolute() {
    let p = ok();
    assert_eq!(text(&p.application), format!("{AGENT}\0"));
    assert_eq!(text(&p.desktop), "winsta0\\default\0");
    assert_eq!(text(&p.current_dir), "C:\\Program Files\\jdv\0");
    let root = plan(r"C:\jdv-agent.exe", PIPES, 3, &host(), OPENH264, None).unwrap();
    assert_eq!(text(&root.current_dir), "C:\\\0");
    assert!(
        plan(
            r"\\host\share\jdv-agent.exe",
            PIPES,
            3,
            &host(),
            OPENH264,
            None
        )
        .is_ok()
    );
    for relative in [
        "jdv-agent.exe",
        r"jdv\jdv-agent.exe",
        r"C:jdv-agent.exe",
        r"\jdv\jdv-agent.exe",
        "",
    ] {
        assert_eq!(
            plan(relative, PIPES, 3, &host(), OPENH264, None),
            Err(PlanError::Relative),
            "{relative}"
        );
    }
}

#[test]
fn a_path_with_spaces_is_quoted_once() {
    let line = text(&ok().command_line);
    let want = format!("\"{AGENT}\" --read 420 --write 440 --openh264-path \"{OPENH264}\"\0");
    assert_eq!(line, want);
    assert_eq!(line.matches('"').count(), 4);
    assert!(!text(&ok().application).contains('"'));
    assert_eq!(
        plan(r#"C:\a"b.exe"#, PIPES, 3, &host(), OPENH264, None),
        Err(PlanError::Unquotable)
    );
}

#[test]
fn the_command_line_names_read_write_and_openh264_path_in_that_order() {
    let p = plan(AGENT, PIPES, 3, &host(), r"C:\jdv\openh264.dll", None).unwrap();
    let want =
        format!("\"{AGENT}\" --read 420 --write 440 --openh264-path C:\\jdv\\openh264.dll\0");
    assert_eq!(text(&p.command_line), want);
}

#[test]
fn a_library_path_with_spaces_is_one_argument() {
    let line = text(&ok().command_line);
    assert!(line.ends_with(" --openh264-path \"C:\\Program Files\\jdv\\openh264.dll\"\0"));
}

#[test]
fn a_trailing_backslash_does_not_eat_the_closing_quote() {
    let p = plan(AGENT, PIPES, 3, &host(), r"C:\Open H264\", None).unwrap();
    let line = text(&p.command_line);
    assert!(
        line.ends_with(" --openh264-path \"C:\\Open H264\\\\\"\0"),
        "{line}"
    );
}

#[test]
fn an_empty_path_is_an_empty_argument() {
    let p = plan(AGENT, PIPES, 3, &host(), "", None).unwrap();
    assert!(text(&p.command_line).ends_with(" --openh264-path \"\"\0"));
}

#[test]
fn the_display_mode_follows_openh264_path() {
    let mode = Mode::parse("1920x1080");
    assert!(mode.is_some());
    let p = plan(AGENT, PIPES, 3, &host(), OPENH264, mode).unwrap();
    let line = text(&p.command_line);
    let want = format!(
        "\"{AGENT}\" --read 420 --write 440 --openh264-path \"{OPENH264}\" --display-mode 1920x1080\0"
    );
    assert_eq!(line, want);
    let flags = ["--read", "--write", "--openh264-path", "--display-mode"];
    let at: Vec<usize> = flags.iter().map(|f| line.find(f).unwrap()).collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "{line}");
    assert_eq!(line.matches("--").count(), flags.len(), "{line}");
    // An empty library path stays its own argument before it.
    let empty = plan(AGENT, PIPES, 3, &host(), "", mode).unwrap();
    assert!(
        text(&empty.command_line).ends_with(" --openh264-path \"\" --display-mode 1920x1080\0")
    );
    // Only the command line differs from a launch without the mode.
    let without = ok();
    assert!(!text(&without.command_line).contains("--display-mode"));
    let rest = Plan {
        command_line: without.command_line.clone(),
        ..p
    };
    assert_eq!(rest, without);
}

#[test]
fn the_flags_are_exactly_the_four_named() {
    assert_eq!(
        ok().flags,
        [
            Flag::ExtendedStartupinfoPresent,
            Flag::CreateNoWindow,
            Flag::CreateUnicodeEnvironment,
            Flag::CreateSuspended
        ]
    );
}

/// A stand-in for `ResumeThread`: counts its calls, and fails with `code` if it has one. Otherwise it found the
/// thread suspended once, as its creation left it.
fn resume(calls: &Cell<u32>, code: Option<i32>) -> io::Result<u32> {
    calls.set(calls.get() + 1);
    code.map_or(Ok(1), |code| Err(io::Error::from_raw_os_error(code)))
}

#[test]
fn a_child_in_another_session_is_ended_and_never_resumed() {
    let (p, calls) = (ok(), Cell::new(0));
    for other in [0, 1, 4] {
        let ended = p.check_then_resume(Ok(other), || resume(&calls, None));
        let wrong = ended.unwrap_err();
        let wrong = wrong.get_ref().and_then(|e| e.downcast_ref());
        assert_eq!(wrong, Some(&WrongSession(other)));
    }
    // A session that can't be read is no session checked.
    let unread = Err(io::Error::from_raw_os_error(5));
    let ended = p.check_then_resume(unread, || resume(&calls, None));
    assert_eq!(ended.unwrap_err().raw_os_error(), Some(5));
    assert_eq!(calls.get(), 0, "resumed");
}

#[test]
fn a_child_that_was_not_suspended_is_ended() {
    // A previous suspend count of 0: the thread was running, so its code may have run before the check.
    let ended = ok().check_then_resume(Ok(3), || Ok(0)).unwrap_err();
    assert_eq!(ended.to_string(), "the agent was not suspended");
}

#[test]
fn a_child_in_the_plans_session_is_resumed_once_and_a_failed_resume_is_ended() {
    let (p, calls) = (ok(), Cell::new(0));
    let running = p.check_then_resume(Ok(3), || resume(&calls, None));
    assert_eq!((running.unwrap(), calls.get()), ((), 1));
    let ended = p.check_then_resume(Ok(3), || resume(&calls, Some(5)));
    assert_eq!(
        (ended.unwrap_err().raw_os_error(), calls.get()),
        (Some(5), 2)
    );
}

#[test]
fn the_agents_only_standard_handle_is_its_stderr_pipe() {
    assert_eq!(ok().std_handles, StdHandles::ErrorOnly);
}

#[test]
fn the_environment_holds_only_the_allow_list() {
    assert_eq!(
        entries(&ok()),
        [
            r"PATH=C:\Windows\system32",
            "SystemDrive=C:",
            r"SystemRoot=C:\Windows",
            r"TEMP=C:\Windows\TEMP",
            r"TMP=C:\Windows\TEMP",
            r"windir=C:\Windows",
        ]
    );
    // A variable `jdvd` lacks is left out; PATH is always there.
    let bare = Host {
        system_dir: r"C:\Windows\system32".into(),
        ..Host::default()
    };
    let p = plan(AGENT, PIPES, 3, &bare, OPENH264, None).unwrap();
    assert_eq!(entries(&p), [r"PATH=C:\Windows\system32"]);
}

#[test]
fn the_environment_is_sorted_without_regard_to_case() {
    // Case-sensitively `Z` would come before `b`.
    let mut vars = [("b", "1"), ("Z", "2"), ("A", "3"), ("windir", "4")];
    let s = text(&block(&mut vars).unwrap());
    assert_eq!(s, "A=3\0b=1\0windir=4\0Z=2\0\0");
    assert_eq!(text(&block(&mut []).unwrap()), "\0\0");
    let names: Vec<String> = entries(&ok())
        .iter()
        .map(|e| e.split('=').next().unwrap().to_uppercase())
        .collect();
    assert!(names.windows(2).all(|w| w[0] < w[1]), "{names:?}");
}

#[test]
fn a_variable_from_the_caller_is_not_copied() {
    let mut h = host();
    h.vars.push(("systemroot".into(), r"D:\Windows".into()));
    h.vars.retain(|(n, _)| n != "SystemRoot");
    h.vars
        .push(("PSModulePath".into(), r"C:\Users\mallory".into()));
    let block = entries(&plan(AGENT, PIPES, 3, &h, OPENH264, None).unwrap()).join("\n");
    assert!(!block.contains("mallory"), "{block}");
    assert!(!block.contains("USERPROFILE") && !block.contains("COMSPEC"));
    // A name matches whatever its case, under the allow-list's spelling.
    assert!(block.contains(r"SystemRoot=D:\Windows"), "{block}");
}

#[test]
fn the_handle_list_is_exactly_the_three_pipes() {
    assert_eq!(ok().handles, [PIPES.read, PIPES.write, PIPES.stderr]);
    let bad = [
        (0, 8, 12),
        (8, 8, 12),
        (usize::MAX, 8, 12),
        (8, usize::MAX - 1, 12),
        (8, 12, 0),
        (8, 12, 8),
        (8, 12, 12),
    ];
    for (read, write, stderr) in bad {
        let pipes = Pipes {
            read,
            write,
            stderr,
        };
        assert_eq!(
            plan(AGENT, pipes, 3, &host(), OPENH264, None),
            Err(PlanError::Handles),
            "{read} {write} {stderr}"
        );
    }
}

#[test]
fn a_child_in_another_session_is_a_failed_launch() {
    let p = ok();
    assert_eq!(p.after(Launched::Session(3)), After::Running);
    assert_eq!(p.after(Launched::Session(1)), After::Retry);
    assert_eq!(p.after(Launched::Session(0)), After::Retry);
    assert_eq!(p.after(Launched::Error(2)), After::Retry);
}

#[test]
fn error_1314_is_fail_not_retry() {
    assert_eq!(ok().after(Launched::Error(1314)), After::Fail);
    assert_eq!(ok().after(Launched::Error(1313)), After::Retry);
}

#[test]
fn an_io_error_carries_the_wrong_session() {
    let error = std::io::Error::other(WrongSession(2));
    assert!(error.to_string().ends_with("in session 2, not the plan's"));
    let carried = error.get_ref().and_then(|e| e.downcast_ref());
    assert_eq!(carried, Some(&WrongSession(2)));
}

#[test]
fn the_selftest_is_the_last_argument() {
    let mode = Mode::parse("1920x1080");
    let p = plan(AGENT, PIPES, 3, &host(), "", mode).unwrap();
    let line = text(&p.selftest("handles").unwrap().command_line);
    assert!(
        line.ends_with(" --display-mode 1920x1080 --selftest handles\0"),
        "{line}"
    );
    for bad in ["", "a b", "x\"", "Handles"] {
        assert_eq!(ok().selftest(bad), None, "{bad:?}");
    }
}
