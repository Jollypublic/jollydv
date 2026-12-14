//! The agent's launch, planned without an OS call: what `launch` hands to `CreateProcessAsUserW`, when it lets the
//! suspended child run, and what a launch's result means for the supervisor. Built on every target and tested on
//! Linux, so paths are judged by Windows' rules, not by the host's `Path`.

use std::{fmt, io};

use crate::command_line;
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
    let command_line = command_line::command_line(&program, &args).ok_or(PlanError::Unquotable)?;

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
mod tests;
