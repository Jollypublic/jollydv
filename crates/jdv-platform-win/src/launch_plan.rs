//! The agent's launch, planned without an OS call: what `launch` hands to `CreateProcessAsUserW`, when it lets the
//! suspended child run, and what a launch's result means for the supervisor. Built on every target and tested on
//! Linux, so paths are judged by Windows' rules, not by the host's `Path`.

use std::{fmt, io};

use crate::cmdline;
use crate::display_plan::Mode;

/// The desktop the agent starts on: the interactive station's, not a service's non-interactive one.
pub const DESKTOP: &str = r"winsta0\default";

/// `ERROR_PRIVILEGE_NOT_HELD`: no retry helps.
pub const ERROR_PRIVILEGE_NOT_HELD: u32 = 1314;

/// The only variables the agent's environment takes from `jdvd`'s own; `PATH` is not among
/// them, since it is always the system directory.
pub const ALLOWED: [&str; 5] = ["SystemRoot", "windir", "SystemDrive", "TEMP", "TMP"];

/// A creation flag, by name; `launch` maps each to its Win32 value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flag {
    /// The handle list travels in a `STARTUPINFOEXW`.
    ExtendedStartupinfoPresent,
    /// No console window for the agent.
    CreateNoWindow,
    /// The environment block is UTF-16.
    CreateUnicodeEnvironment,
    /// The child's primary thread runs no code until `launch` has checked its session.
    CreateSuspended,
}

/// The agent's standard input, output and error; `launch` maps it to `STARTUPINFOW`'s flag and its three handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdHandles {
    /// `STARTF_USESTDHANDLES` with NULL input and output and the plan's stderr pipe as the error handle, the only
    /// one of `jdvd`'s (spec/local-channel.md §1.2, "Standard handles"), which `jdvd` drains to its log. Without the
    /// flag the launch doesn't say what the child gets, and a child can be left with `jdvd`'s handle values but,
    /// under the handle list, no handle behind them; a handle it opens later can get such a value, and its
    /// `eprintln!` would then write into that file (#1790 item 1). A NULL one is "not present" to Rust's std, or
    /// becomes the child's own windowless console's (Microsoft: `GetStdHandle`, "Attach/detach").
    ErrorOnly,
}

/// The agent's three pipe ends, as handle values in `jdvd`, which the child inherits with the same values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pipes {
    /// The end the agent reads from.
    pub read: usize,
    /// The end the agent writes to.
    pub write: usize,
    /// The end the agent's standard error writes to.
    pub stderr: usize,
}

/// What `jdvd` knows of its own process: its variables and the system directory (`GetSystemDirectoryW`).
#[derive(Clone, Debug, Default)]
pub struct Host {
    pub vars: Vec<(String, String)>,
    pub system_dir: String,
}

/// Everything `CreateProcessAsUserW` is given. Each UTF-16 string ends in a NUL; the environment in two.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The agent's absolute path, never left for the command line's first token to name.
    pub application: Vec<u16>,
    pub command_line: Vec<u16>,
    pub desktop: Vec<u16>,
    pub flags: [Flag; 4],
    pub std_handles: StdHandles,
    pub environment: Vec<u16>,
    /// The install directory: the agent's own.
    pub current_dir: Vec<u16>,
    /// The handle list: exactly the three pipe ends, its read end, its write end and its standard error.
    pub handles: [usize; 3],
    /// The console session the child must run in.
    pub session: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// The agent's path is not absolute (a drive and a separator, or a UNC path).
    Relative,
    /// A path or a variable holds a NUL, or the path a quote, which no command line can carry.
    Unquotable,
    /// A pipe end is null, a pseudo-handle, or the same as another.
    Handles,
}

/// What a launch came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Launched {
    /// The call succeeded and the child's session was read back.
    Session(u32),
    /// A step of the launch failed with this Win32 code.
    Error(u32),
}

/// The contract's wrong-session failure, which `launch`'s error carries: the child was created in this session, not
/// the plan's, and was ended before it ran. For [`Plan::after`] it is [`Launched::Session`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrongSession(pub u32);

impl fmt::Display for WrongSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the agent is in session {}, not the plan's", self.0)
    }
}

impl std::error::Error for WrongSession {}

/// What the supervisor does after a launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    Running,
    /// A failed launch: back off and try again.
    Retry,
    /// No retry helps: fail the attach.
    Fail,
}

/// The launch of the agent at `agent_path` into `session`, handing it `pipes`.
///
/// `openh264` is the library's path for the agent's `--openh264-path`; empty means "not present". `display_mode` is
/// `jdvd`'s own `--display-mode`: with `Some`, the command line ends `--display-mode WxH`; with
/// `None` it carries no such argument, and the agent leaves the display configuration alone.
pub fn plan(
    agent_path: &str,
    pipes: Pipes,
    session: u32,
    host: &Host,
    openh264: &str,
    display_mode: Option<Mode>,
) -> Result<Plan, PlanError> {
    if !is_absolute(agent_path) {
        return Err(PlanError::Relative);
    }
    let real = |h: usize| (h as isize) > 0;
    let ends = [pipes.read, pipes.write, pipes.stderr];
    let distinct = ends[0] != ends[1] && ends[1] != ends[2] && ends[0] != ends[2];
    if !ends.into_iter().all(real) || !distinct {
        return Err(PlanError::Handles);
    }
    let program: Vec<u16> = agent_path.encode_utf16().collect();
    let (read, write) = (pipes.read.to_string(), pipes.write.to_string());
    let mode = display_mode.map(|m| m.to_string());
    let mut args = vec![
        "--read",
        &read,
        "--write",
        &write,
        "--openh264-path",
        openh264,
    ];
    if let Some(mode) = &mode {
        args.extend(["--display-mode", mode]);
    }
    let args: Vec<Vec<u16>> = args.iter().map(|a| a.encode_utf16().collect()).collect();
    let args: Vec<&[u16]> = args.iter().map(Vec::as_slice).collect();
    let command_line = cmdline::command_line(&program, &args).ok_or(PlanError::Unquotable)?;

    let mut vars: Vec<(&str, &str)> = ALLOWED
        .iter()
        .filter_map(|&name| {
            let found = host.vars.iter().find(|(n, _)| n.eq_ignore_ascii_case(name));
            found.map(|(_, value)| (name, value.as_str()))
        })
        .collect();
    vars.push(("PATH", &host.system_dir));
    let environment = block(&mut vars).ok_or(PlanError::Unquotable)?;

    Ok(Plan {
        application: wide(agent_path),
        command_line,
        desktop: wide(DESKTOP),
        flags: [
            Flag::ExtendedStartupinfoPresent,
            Flag::CreateNoWindow,
            Flag::CreateUnicodeEnvironment,
            Flag::CreateSuspended,
        ],
        std_handles: StdHandles::ErrorOnly,
        environment,
        current_dir: wide(directory(agent_path)),
        handles: [pipes.read, pipes.write, pipes.stderr],
        session,
    })
}

impl Plan {
    /// The check, then the resume. `session` is what `launch` read of the child while it was
    /// suspended (`ProcessIdToSessionId`), and `resume` lets it run (`ResumeThread`) and returns the suspend count
    /// it found: it is called only for a child in the plan's session. Every `Err` is a child for `launch` to end:
    /// one in another session ([`WrongSession`]) or whose session wasn't read, neither ever resumed; one whose
    /// resume failed; and one whose count was 0, a thread that was running, so its code may have run unchecked.
    pub fn check_then_resume(
        &self,
        session: io::Result<u32>,
        resume: impl FnOnce() -> io::Result<u32>,
    ) -> io::Result<()> {
        match session? {
            session if session == self.session => match resume()? {
                0 => Err(io::Error::other("the agent was not suspended")),
                _ => Ok(()),
            },
            other => Err(io::Error::other(WrongSession(other))),
        }
    }

    /// The contract's launch failures: 1314 fails the attach; a child in another session (which `launch` ends) and
    /// any other code, such as a launch into a session just destroyed (gate PA-34), are a failed launch.
    pub fn after(&self, launched: Launched) -> After {
        match launched {
            Launched::Session(s) if s == self.session => After::Running,
            Launched::Session(_) => After::Retry,
            Launched::Error(ERROR_PRIVILEGE_NOT_HELD) => After::Fail,
            Launched::Error(_) => After::Retry,
        }
    }

    /// This plan with `--selftest <name>` as its command line's last argument, which jdvd's selftest alone adds
    /// (spec/local-channel.md §1.2); `None` unless `name` is lower-case letters, which need no quoting.
    pub fn selftest(mut self, name: &str) -> Option<Plan> {
        let plain = !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase());
        // The command line ends with its NUL.
        (plain && self.command_line.pop() == Some(0)).then(|| {
            let last = format!(" --selftest {name}\0");
            self.command_line.extend(last.encode_utf16());
            self
        })
    }
}

/// `X:\…` or `X:/…`, or a UNC or device path (`\\…`); not `X:…`, which is relative to the drive's current directory,
/// nor `\…`, relative to the current drive.
pub(crate) fn is_absolute(path: &str) -> bool {
    let b = path.as_bytes();
    let sep = |c: u8| c == b'\\' || c == b'/';
    match b {
        [d, b':', s, ..] => d.is_ascii_alphabetic() && sep(*s),
        [a, b, ..] => sep(*a) && sep(*b),
        _ => false,
    }
}

/// The directory holding `path` (absolute), keeping the separator of a drive's root.
fn directory(path: &str) -> &str {
    let end = path.rfind(['\\', '/']).unwrap_or(path.len());
    if path[..end].ends_with(':') {
        &path[..=end]
    } else {
        &path[..end]
    }
}

/// `NAME=value` entries sorted by name without regard to case, as Windows expects (Microsoft: "Changing Environment
/// Variables"), each ending in a NUL and the block in one more; `None` if any holds a NUL.
fn block(vars: &mut [(&str, &str)]) -> Option<Vec<u16>> {
    vars.sort_by_key(|(name, _)| name.to_uppercase());
    let mut out = Vec::new();
    for (name, value) in vars.iter() {
        if name.contains('\0') || value.contains('\0') {
            return None;
        }
        out.extend(format!("{name}={value}").encode_utf16());
        out.push(0);
    }
    if out.is_empty() {
        out.push(0);
    }
    out.push(0);
    Some(out)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
mod tests {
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
}
