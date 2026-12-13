//! Daemon: listeners, auth, sessions, CLI socket, web bundle, /source
#![forbid(unsafe_code)]

mod agent_log;
mod agent_relay;
mod auth;
mod bounded_map;
mod bundle;
mod capability;
mod clipboard_relay;
mod clock;
mod connection_limits;
mod control_rate_window;
#[cfg(unix)]
mod control_socket;
mod failure_budget;
mod handshake;
mod headers;
mod input_relay;
mod lifecycle;
mod linux;
mod liveness;
mod log;
// The no-sign-in mode runs its agent over a Unix socketpair.
#[cfg(all(feature = "no-sign-in", unix))]
mod no_sign_in_relay;
#[cfg(all(feature = "no-sign-in", unix))]
mod no_sign_in_server;
mod resize_relay;
mod sent_message_count;
mod server;
mod sessions;
mod sign_in;
mod sign_in_rate_limit;
mod tile_relay;
mod tls;
mod tokens;
mod trusted_source;
mod upgrade;
mod video_relay;
mod windows;
// The admission decision of a QUIC attempt: pure, so built and tested in every build; `wt_server` calls it.
#[cfg_attr(
    not(any(feature = "webtransport", test)),
    expect(
        dead_code,
        reason = "used by `wt_server::serve`, in a build with WebTransport"
    )
)]
mod wt_accept;
// The WebTransport listener: only with the `webtransport` feature.
#[cfg(feature = "webtransport")]
mod wt_connection;
#[cfg(feature = "webtransport")]
mod wt_server;

// The moved modules' old names, kept for the files that still use them.
use clipboard_relay as clipboard;
use connection_limits as conn_limits;
use control_rate_window as control_rate;
#[cfg(unix)]
use failure_budget::hashed_buckets as login_budget;
use input_relay as input;
#[cfg(unix)]
use linux::platform;
use resize_relay as resize;
use sent_message_count as tx_count;
use sign_in as login;
use sign_in_rate_limit as ratelimit;
use tile_relay as tiles;
use video_relay as agent_video;
#[cfg(any(windows, test))]
use windows::agent_launch as win_platform;
use windows::console as win_console;
#[cfg(any(windows, test))]
use windows::files as win_files;
use windows::lock as win_lock;
#[cfg(windows)]
use windows::platform;
#[cfg(any(windows, test))]
use windows::sas as win_sas;
#[cfg(windows)]
use windows::selftest as win_selftest;
#[cfg(any(windows, test))]
use windows::service as win_service;
#[cfg(any(windows, test))]
use windows::sign_in as win_login;
use windows::supervise as win_supervise;
#[cfg(windows)]
use windows::tls as win_tls;

use std::env::consts::EXE_SUFFIX;
use std::path::PathBuf;

use jdv_proto::file_quota::{MAX_QUOTA_GIB, MAX_QUOTA_TRANSFERS, QuotaLimits};

use crate::trusted_source::Trusted;

/// `--help`'s text without the no-sign-in mode, which only `no-sign-in` builds have: see [`help`].
const HELP: &str = "usage: jdvd [flags]
  --agent-path PATH       the agent binary (default: jdv-agent next to jdvd)
  --xkb-layout NAME       keyboard layout of new sessions (default: us)
  --max-bitrate-bps N     encoder bitrate ceiling (default: 10000000)
  --max-fps N             frame rate ceiling (default: 30)
  --idle-timeout SECS     end a session left unattended this long (default: off)
  --listen ADDR:PORT      an address and port to serve on; may be given more than once (default: loopback, port 8443)
  --tls-cert PATH         PEM certificate, with --tls-key (default: self-signed)
  --tls-key PATH          PEM private key, with --tls-cert
  --self-signed-ok        serve beyond loopback on the built-in self-signed certificate (default: refused)
  --trusted-source CIDR   a network the users come from, exempt from the per-source limits; may be given more than
                          once (default: none)
  --openh264-path PATH    libopenh264 (default: /usr/lib/jdv/libopenh264.so)
                          OpenH264 Video Codec provided by Cisco Systems, Inc.
  --web-dir DIR           the web bundle (default: web/dist)
  --source-url URL        where this build's source code is (default: this build's repository)
  --allow-root            let root sign in, with a warning each time (default: refused)
  --allow-group NAME      a group whose members may sign in; may be given more than once (default: jdv-users;
                          Linux only)
  --allow-all-accounts    let every account at or above the first ordinary uid sign in, whatever its groups (Linux
                          only)
  --file-transfer on|off  file upload and download; off refuses each offer and makes no jdv-files folder (default: on)
  --file-quota-transfers N
                          file transfers per session per rolling hour, 1 to 10000 (default: 1000)
  --file-quota-gib N      GiB offered per session per rolling hour, 1 to 1024 (default: 16)
  --clipboard on|off      clipboard text both ways; off relays none (default: on)
  --audio on|off          desktop sound to the browser; adds up to 96 kbit/s beside --max-bitrate-bps (default: on)
  --session-worker-path PATH
                          each session's worker (default: jdv-session-worker next to jdvd)
  --webtransport on|off   a second transport over UDP on the same port number (default: off; on: Linux only,
                          and only in a build with WebTransport)
  --help                  print this and exit
";

/// The Windows help's `--display-mode` line; on Linux the flag is unknown and not listed.
const DISPLAY_MODE_HELP: &str = "  --display-mode WxH      the mode the agent gives the virtual display, e.g. 1920x1080 (default: left unchanged)\n";

/// The Windows help's `--lock-on-leave` line (`console.lock_on_leave`).
const LOCK_ON_LEAVE_HELP: &str =
    "  --lock-on-leave on|off  lock the console when the client leaves (default: on)\n";

/// The Windows help's selftest lines; a runner may look for `--selftest-account` in the help before it passes it.
const SELFTEST_ACCOUNT_HELP: &str = "  --selftest-account NAME
                          with selftest: the staged administrator of the sign-in lines, its password on standard input
  --selftest-signout      with selftest: session-signout may sign the console's user out, losing unsaved work
";

/// What `--help` prints: [`HELP`], plus, before `--help`, the Windows flags' lines in a Windows build and the
/// `--no-sign-in` line in a `no-sign-in` build.
fn help() -> String {
    help_for(cfg!(windows))
}

/// [`help`] for a Windows build or for any other.
fn help_for(windows: bool) -> String {
    let no_sign_in =
        "  --no-sign-in            run the single-client no-sign-in mode instead of the server\n";
    let at = HELP.find("  --help ").unwrap_or(HELP.len());
    let no_sign_in = if cfg!(all(feature = "no-sign-in", unix)) {
        no_sign_in
    } else {
        ""
    };
    let display = if windows {
        [SELFTEST_ACCOUNT_HELP, LOCK_ON_LEAVE_HELP, DISPLAY_MODE_HELP].concat()
    } else {
        String::new()
    };
    let help = format!("{}{display}{no_sign_in}{}", &HELP[..at], &HELP[at..]);
    match windows {
        true => help
            .replacen(LINUX_OPENH264_DEFAULT, WINDOWS_OPENH264_DEFAULT, 1)
            .replacen(LINUX_AUDIO_HELP, WINDOWS_AUDIO_HELP, 1),
        false => help,
    }
}

/// `--audio`'s text in [`HELP`], and the Windows help's in its place.
const LINUX_AUDIO_HELP: &str =
    "desktop sound to the browser; adds up to 96 kbit/s beside --max-bitrate-bps (default: on)";
const WINDOWS_AUDIO_HELP: &str = "taken, but a Windows host has no sound in this release";

/// Whether jdvd offers sound, given `--audio`: a Windows host has none in this release, so its `welcome`
/// never carries `audio`, whatever the flag says.
fn host_audio(flag: bool, windows: bool) -> bool {
    flag && !windows
}

/// `--openh264-path`'s default in [`HELP`], and the Windows help's in its place (#2279).
const LINUX_OPENH264_DEFAULT: &str = "(default: /usr/lib/jdv/libopenh264.so)";
const WINDOWS_OPENH264_DEFAULT: &str = "(default: openh264.dll next to jdvd)";

/// The flags that take a value.
#[rustfmt::skip]
const VALUE_FLAGS: [&str; 20] = [
    "--agent-path", "--xkb-layout", "--max-bitrate-bps", "--max-fps", "--idle-timeout",
    "--tls-cert", "--tls-key", "--openh264-path", "--web-dir", "--source-url",
    "--session-worker-path", "--file-transfer", "--file-quota-transfers", "--file-quota-gib",
    "--webtransport", "--audio", "--clipboard", "--listen", "--trusted-source", "--allow-group",
];

/// The largest value of a quota flag, or `None` for any other flag.
fn quota_max(f: &str) -> Option<u64> {
    match f {
        "--file-quota-transfers" => Some(MAX_QUOTA_TRANSFERS),
        "--file-quota-gib" => Some(MAX_QUOTA_GIB),
        _ => None,
    }
}

/// A quota flag's value: decimal digits only, from 1 to `max`.
fn quota_value(f: &str, v: &str, max: u64) -> Result<u64, String> {
    let n = (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .then(|| v.parse::<u64>().ok())
        .flatten();
    n.filter(|n| (1..=max).contains(n))
        .ok_or_else(|| format!("{f}: {v:?} is not a whole number from 1 to {max}"))
}

/// Why jdvd, as root, may not run the session worker found as `file`, `uid` and `mode`.
#[cfg(unix)]
fn refusal(file: bool, uid: u32, mode: u32) -> Option<&'static str> {
    if !file {
        Some("not a regular file")
    } else if uid != 0 {
        Some("not owned by root")
    } else if mode & 0o022 != 0 {
        Some("writable by others than root")
    } else {
        None
    }
}

/// [`refusal`] for the file at `path`, a symlink not followed; `None` if jdvd may run it.
#[cfg(unix)]
fn worker_refusal(path: &std::path::Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(m) => refusal(m.file_type().is_file(), m.uid(), m.mode()).map(String::from),
        Err(e) => Some(e.to_string()),
    }
}

/// Why jdvd, as root, may not run the agent at `path`, naming the path at fault; `None` if only
/// root can change it (#1149). `path` must be absolute: a session's working directory
/// isn't jdvd's. It is resolved one name at a time from `/`, as the kernel does, each symlink's
/// target walked in its place (a relative one from the symlink's own directory), so every
/// directory passed through, each symlink's own included, must pass [`bundle::check_owner`] for
/// root; the last name, not followed, must be a regular file that passes it too. Past 40 symlinks
/// the walk stops, as the kernel's `ELOOP` does, so a loop can't hang jdvd at start.
#[cfg(unix)]
fn agent_refusal(path: &std::path::Path) -> Option<String> {
    use std::path::Path;
    if !path.is_absolute() {
        return Some(format!("{}: not an absolute path", path.display()));
    }
    let fail = |p: &Path, why: &dyn std::fmt::Display| Some(format!("{}: {why}", p.display()));
    let names = |p: &Path| -> Vec<std::ffi::OsString> {
        p.components().rev().map(|c| c.as_os_str().into()).collect()
    };
    // The names still to walk (`/`, `..`, `.` or a name), the next one last; `at` is resolved and
    // checked, with no symlink in it.
    let mut todo = names(path);
    let (mut at, mut links) = (PathBuf::new(), 0);
    while let Some(c) = todo.pop() {
        let next = match c.to_str() {
            Some("/") => PathBuf::from("/"),
            Some("..") => at.parent().unwrap_or(&at).to_path_buf(),
            Some(".") => continue,
            _ => at.join(&c),
        };
        let md = match std::fs::symlink_metadata(&next) {
            Ok(md) => md,
            Err(e) => return fail(&next, &e),
        };
        if md.is_symlink() && !todo.is_empty() {
            links += 1;
            if links > 40 {
                return fail(path, &"too many symlinks");
            }
            match std::fs::read_link(&next) {
                // Its target's names come next, from `/` if it is absolute.
                Ok(t) => todo.extend(names(&t)),
                Err(e) => return fail(&next, &e),
            }
            continue;
        }
        if todo.is_empty() && !md.is_file() {
            return fail(&next, &"not a regular file");
        }
        if !todo.is_empty() && !md.is_dir() {
            return fail(&next, &"not a directory");
        }
        if let Err(e) = bundle::check_owner(&next, &md, 0) {
            return fail(&next, &e.reason);
        }
        at = next;
    }
    None
}

/// A `--listen` value: a socket address, IPv4 as `ADDR:PORT` or IPv6 as `[ADDR]:PORT`, on a port other than 0
/// (`--webtransport on` binds UDP on the same number); anything else is an error naming the flag and the value.
fn listen_addr(v: &str) -> Result<std::net::SocketAddr, String> {
    let addr: std::net::SocketAddr = v.parse().map_err(|_| {
        format!("--listen: {v:?} is not an address and a port, such as 127.0.0.1:8443 or [::]:8443")
    })?;
    match addr.port() {
        0 => Err(format!("--listen: {v:?}: the port can't be 0")),
        _ => Ok(addr),
    }
}

/// A `--source-url` is `https://`, at most 2,048 bytes, printable ASCII without a space.
fn valid_source_url(s: &str) -> bool {
    s.starts_with("https://") && s.len() <= 2048 && s.bytes().all(|b| b.is_ascii_graphic())
}

/// `--display-mode`'s value: a mode within `Mode::parse`'s bounds, or the start error's
/// line, which names the flag.
#[cfg(any(windows, test))]
fn display_mode(v: &str) -> Result<jdv_platform_win::display_plan::Mode, String> {
    jdv_platform_win::display_plan::Mode::parse(v)
        .ok_or_else(|| format!("--display-mode: {v:?} is not a mode WxH, such as 1920x1080"))
}

/// The path rule of jdv-codec's `library_path`, restated for directories: an
/// absolute path on a local drive, `X:\...`; a relative, empty, UNC (`\\server\...`) or device path (`\\.\`,
/// `\\?\`) is refused.
#[cfg(any(windows, test))]
fn local_drive_path(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// `name` inside `dir`, joined with `\` on every target, so the tests see Windows paths on Linux too.
#[cfg(any(windows, test))]
fn under(dir: &str, name: &str) -> String {
    format!("{}\\{name}", dir.trim_end_matches('\\'))
}

/// A SID as text, `S-1-5-18`; its bytes in hex when they don't parse as one.
#[cfg(any(windows, test))]
fn sid_text(sid: &jdv_platform_win::membership::Sid) -> String {
    let b = sid.as_bytes();
    let n = usize::from(*b.get(1).unwrap_or(&0));
    if b.len() != 8 + 4 * n {
        return format!("SID {b:02x?}");
    }
    let auth = b[2..8].iter().fold(0u64, |a, &x| a << 8 | u64::from(x));
    let subs = b[8..].chunks(4).map(|c| {
        let v = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        format!("-{v}")
    });
    format!("S-{}-{auth}{}", b[0], subs.collect::<String>())
}

/// Why [`judge`](jdv_platform_win::datadir::judge) refused a directory, for the start error.
#[cfg(any(windows, test))]
fn refused_text(why: &jdv_platform_win::datadir::DirRefused) -> String {
    use jdv_platform_win::datadir::DirRefused::*;
    match why {
        ReparsePoint => "a reparse point (a junction or a link)".into(),
        NotDirectory => "not a directory".into(),
        Owner(sid) => format!("owned by {}, not SYSTEM or Administrators", sid_text(sid)),
        NullDacl => "no access list (a NULL DACL grants everyone everything)".into(),
        Grants(sid, mask) => format!("grants {} access {mask:#010x}", sid_text(sid)),
        UnknownEntry(kind) => format!("an access entry of unknown type {kind}"),
    }
}

/// Creates the directory at `path` if it is missing, then checks it: "already exists" is neither success nor an
/// error, so a directory found or one that appeared during the create is checked like a new one.
#[cfg(any(windows, test))]
fn checked_dir(dd: &impl jdv_platform_win::datadir::DataDir, path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path);
    dd.create(p)
        .map_err(|c| format!("{path}: cannot create it (error {c})"))?;
    let facts = dd
        .facts(p)
        .map_err(|c| format!("{path}: cannot read it (error {c})"))?;
    jdv_platform_win::datadir::judge(&facts)
        .map_err(|why| format!("{path}: refused: {}", refused_text(&why)))
}

/// The data directory, `--data-dir`'s value or `jdv` under ProgramData, and its TLS directory `tls`, each created
/// if missing and checked before anything is read or written there; returns the TLS directory. Never the current
/// directory: a path that fails `local_drive_path` is refused.
#[cfg(any(windows, test))]
fn data_dirs(
    dd: &impl jdv_platform_win::datadir::DataDir,
    flag: Option<&str>,
) -> Result<PathBuf, String> {
    let data = data_path(dd, flag)?;
    let tls = under(&data, "tls");
    checked_dir(dd, &data).map_err(|e| format!("data directory {e}"))?;
    checked_dir(dd, &tls).map_err(|e| format!("TLS directory {e}"))?;
    Ok(PathBuf::from(tls))
}

/// The data directory's path, `--data-dir`'s value or `jdv` under ProgramData, if it passes `local_drive_path`.
#[cfg(any(windows, test))]
fn data_path(
    dd: &impl jdv_platform_win::datadir::DataDir,
    flag: Option<&str>,
) -> Result<String, String> {
    let data = match flag {
        Some(d) => d.to_owned(),
        None => {
            let pd = dd
                .program_data()
                .map_err(|c| format!("data directory: no ProgramData folder (error {c})"))?;
            let pd = pd
                .to_str()
                .ok_or("data directory: ProgramData is not Unicode")?;
            under(pd, "jdv")
        }
    };
    if !local_drive_path(&data) {
        return Err(format!(
            "data directory {data}: not an absolute path on a local drive (X:\\...)"
        ));
    }
    Ok(data)
}

/// The event ID of [`service_log`]'s line. Not an exit code (the service's are 1 to 5): the service runs on.
#[cfg(any(windows, test))]
const EVENT_NO_LOG_FILE: u32 = 6;

/// Under the service control manager, which gives jdvd no stderr, its log goes to `jdvd.log` in the data
/// directory's `log`, created and checked as `tls` is, so the data directory's list guards it (#1994). `open`
/// makes it the log. A refused directory or a file that won't open is one line in the event log,
/// and the service runs on with its log lost. In the foreground the log stays on stderr.
#[cfg(any(windows, test))]
fn service_log(
    foreground: bool,
    dd: &impl jdv_platform_win::datadir::DataDir,
    flag: Option<&str>,
    events: &dyn jdv_platform_win::eventlog::EventLog,
    open: impl FnOnce(&std::path::Path) -> std::io::Result<()>,
) {
    if foreground {
        return;
    }
    let file = data_path(dd, flag).and_then(|data| {
        let dir = under(&data, "log");
        checked_dir(dd, &dir).map_err(|e| format!("log directory {e}"))?;
        Ok(under(&dir, "jdvd.log"))
    });
    let opened =
        file.and_then(|f| open(std::path::Path::new(&f)).map_err(|e| format!("log file {f}: {e}")));
    if let Err(e) = opened {
        let line = format!("jdvd: {e}; the log is lost");
        win_service::write_line(events, EVENT_NO_LOG_FILE, &line);
    }
}

/// A start error, found before anything is bound or launched: each kind is its own
/// service-specific exit code.
#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug)]
enum StartError {
    /// An unknown flag, a missing or malformed value, or flags the start refuses together.
    BadFlag,
    /// A data or TLS directory `checked_dir` refused, or could not create or read.
    DataDir,
}

/// The service-specific exit codes of [`StartError`]; drafts until `SELFTEST service-badflag` first runs.
#[cfg(any(windows, test))]
const EXIT_BAD_FLAG: u32 = 1;
#[cfg(any(windows, test))]
const EXIT_DATA_DIR: u32 = 2;

/// 1063, `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`: the service control manager did not start this process.
#[cfg(any(windows, test))]
const NOT_UNDER_SCM: i32 = 1063;

/// What jdvd with good flags prints when the dispatcher fails with [`NOT_UNDER_SCM`].
#[cfg(any(windows, test))]
const HOW_TO_START: &str = "jdvd: not started by the service control manager: start the service jdvd, or run jdvd --foreground";

/// Whether `--foreground` is among `args`: looked for before the parse, which a bad flag stops part-way.
#[cfg(any(windows, test))]
fn wants_foreground(args: &[String]) -> bool {
    args.iter().any(|a| a == "--foreground")
}

/// Ends a start with `line`, the one line the Linux build prints, given to `say`; returns the
/// process's exit code, 2. In the foreground that is all. Otherwise the service main says the line and reports
/// stopped with `why`'s code, so the service control manager records a failed start with a reason; a dispatcher that
/// fails (1063: the service control manager did not start jdvd) never ran that main, so the line is said here.
/// Nothing is bound or launched: this has nothing to bind or launch with.
#[cfg(any(windows, test))]
fn stop_on_start_error<S>(
    service: std::sync::Arc<S>,
    log: std::sync::Arc<dyn jdv_platform_win::eventlog::EventLog + Send + Sync>,
    foreground: bool,
    why: StartError,
    line: String,
    say: impl Fn(&str) + Clone + Send + 'static,
) -> i32
where
    S: jdv_platform_win::service::Service + Send + Sync + 'static,
{
    use jdv_platform_win::service::State;
    if foreground {
        say(&line);
        return 2;
    }
    let code = match why {
        StartError::BadFlag => EXIT_BAD_FLAG,
        StartError::DataDir => EXIT_DATA_DIR,
    };
    let (reporter, said, main_say) = (service.clone(), line.clone(), say.clone());
    let main = Box::new(move || {
        main_say(&said);
        win_service::write_line(&*log, code, &said);
        win_service::report(&*reporter, State::StoppedOnError(code));
    });
    if service.run(win_service::NAME, main).is_err() {
        say(&line);
    }
    2
}

/// With good flags, a dispatcher that failed with [`NOT_UNDER_SCM`] is [`HOW_TO_START`] and exit 2; anything
/// else is what serving or the dispatcher returned.
#[cfg(any(windows, test))]
fn how_to_start(
    dispatched: std::io::Result<std::io::Result<()>>,
) -> Result<std::io::Result<()>, &'static str> {
    match dispatched {
        Err(e) if e.raw_os_error() == Some(NOT_UNDER_SCM) => Err(HOW_TO_START),
        Err(e) => Ok(Err(e)),
        Ok(served) => Ok(served),
    }
}

/// [`stop_on_start_error`] under the real service control manager, the line to standard error.
#[cfg(windows)]
fn start_error(foreground: bool, why: StartError, e: &str) -> ! {
    let service = std::sync::Arc::new(jdv_platform_win::service::Win32);
    let say = |line: &str| eprintln!("{line}");
    let log = std::sync::Arc::new(jdv_platform_win::eventlog::Win32);
    std::process::exit(stop_on_start_error(
        service,
        log,
        foreground,
        why,
        format!("jdvd: {e}"),
        say,
    ))
}

struct Opts {
    cfg: server::Config,
    /// `--self-signed-ok`: the operator accepts serving beyond loopback on the built-in certificate.
    self_signed_ok: bool,
    layout: String,
    worker: PathBuf,
    #[cfg(all(feature = "no-sign-in", unix))]
    no_sign_in: bool,
    /// `--foreground`: serve without the service control manager.
    #[cfg(windows)]
    foreground: bool,
    /// `--data-dir DIR`: `None` for `jdv` under ProgramData.
    #[cfg(windows)]
    data_dir: Option<String>,
    /// `--display-mode WxH`: the mode the agent is to set on the virtual display; `None` leaves
    /// the display configuration alone.
    #[cfg(windows)]
    display_mode: Option<jdv_platform_win::display_plan::Mode>,
    /// `--lock-on-leave on|off` (`console.lock_on_leave`): whether the console locks at leaving.
    #[cfg(windows)]
    lock_on_leave: bool,
}

/// `[a-z0-9_,()-]+` without a leading `-`, as jdv-platform-linux's session launch checks it.
fn valid_layout(s: &str) -> bool {
    let ok = |b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b',' | b'(' | b')' | b'-');
    !s.is_empty() && !s.starts_with('-') && s.bytes().all(ok)
}

/// A default binary's path: `name` with `suffix`, the target's `EXE_SUFFIX`, beside `exe`. On Windows the
/// launch gives `CreateProcessAsUserW` this path as the application name, to which it adds no `.exe` (#1767).
fn beside(exe: &std::path::Path, name: &str, suffix: &str) -> PathBuf {
    exe.with_file_name(format!("{name}{suffix}"))
}

/// `--openh264-path`'s default: on Windows `openh264.dll` beside `exe`, where the installer puts the library
/// its consent step fetches (`jdv-platform-win-setup`'s plan), so `jdvd.exe selftest` finds it without the flag
/// (#2279, #2152); elsewhere the package's `/usr/lib/jdv/libopenh264.so`.
fn default_openh264(exe: &std::path::Path, windows: bool) -> PathBuf {
    match windows {
        true => beside(exe, "openh264", ".dll"),
        false => PathBuf::from("/usr/lib/jdv/libopenh264.so"),
    }
}

/// `Ok(None)` for `--help`; an unknown flag, a missing or malformed value or half the TLS pair is
/// an error message.
fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Opts>, String> {
    let exe = std::env::current_exe().unwrap_or_default();
    let mut cfg = server::Config {
        agent_path: beside(&exe, "jdv-agent", EXE_SUFFIX),
        openh264_path: default_openh264(&exe, cfg!(windows)),
        ..Default::default()
    };
    let (mut layout, mut cert, mut key) = ("us".to_owned(), None, None);
    let mut worker = beside(&exe, "jdv-session-worker", EXE_SUFFIX);
    let (mut quota_transfers, mut quota_gib) = (None, None);
    let mut trusted = Vec::new();
    #[cfg(unix)]
    let (mut groups, mut all_accounts) = (Vec::new(), false);
    let mut self_signed_ok = false;
    #[cfg(all(feature = "no-sign-in", unix))]
    let mut no_sign_in = false;
    #[cfg(windows)]
    let mut foreground = false;
    #[cfg(windows)]
    let mut data_dir = None;
    #[cfg(windows)]
    let mut display = None;
    #[cfg(windows)]
    let mut lock_on_leave = true;
    let mut it = args.into_iter();
    while let Some(f) = it.next() {
        match f.as_str() {
            "--help" => return Ok(None),
            #[cfg(all(feature = "no-sign-in", not(unix)))]
            "--no-sign-in" => return Err("--no-sign-in: Unix only".to_owned()),
            #[cfg(all(feature = "no-sign-in", unix))]
            "--no-sign-in" => {
                no_sign_in = true;
                continue;
            }
            "--allow-root" => {
                cfg.allow_root = true;
                continue;
            }
            "--self-signed-ok" => {
                self_signed_ok = true;
                continue;
            }
            #[cfg(unix)]
            "--allow-all-accounts" => {
                all_accounts = true;
                continue;
            }
            #[cfg(not(unix))]
            "--allow-all-accounts" => return Err(format!("{f}: Linux only")),
            #[cfg(windows)]
            "--foreground" => {
                foreground = true;
                continue;
            }
            #[cfg(windows)]
            "--data-dir" => {
                data_dir = Some(it.next().ok_or("--data-dir needs a value")?);
                continue;
            }
            #[cfg(windows)]
            "--display-mode" => {
                let v = it.next().ok_or("--display-mode needs a value")?;
                display = Some(display_mode(&v)?);
                continue;
            }
            #[cfg(windows)]
            "--lock-on-leave" => {
                lock_on_leave = match it.next().as_deref() {
                    Some("on") => true,
                    Some("off") => false,
                    _ => return Err("--lock-on-leave needs on or off".to_owned()),
                };
                continue;
            }
            s if !VALUE_FLAGS.contains(&s) => return Err(format!("unknown flag {f} (see --help)")),
            _ => {}
        }
        let v = it.next().ok_or_else(|| match quota_max(&f) {
            Some(max) => format!("{f} needs a value from 1 to {max}"),
            None => format!("{f} needs a value"),
        })?;
        let num = || {
            v.parse::<u64>()
                .map_err(|_| format!("{f}: {v:?} is not a number"))
        };
        match f.as_str() {
            "--agent-path" => cfg.agent_path = PathBuf::from(&v),
            "--xkb-layout" if !valid_layout(&v) => return Err(format!("{f}: bad layout {v:?}")),
            "--xkb-layout" => layout = v.clone(),
            "--max-bitrate-bps" => cfg.lifecycle.max_bitrate_bps = num()?,
            "--max-fps" => cfg.lifecycle.max_fps = num()?,
            "--idle-timeout" => {
                cfg.lifecycle.idle_timeout = Some(std::time::Duration::from_secs(num()?))
            }
            "--listen" => {
                // The first one replaces the default; each later one adds to it.
                if !std::mem::replace(&mut cfg.listen_given, true) {
                    cfg.listen.clear();
                }
                let addr = listen_addr(&v)?;
                // A second socket on the address could only fail to bind.
                if cfg.listen.contains(&addr) {
                    return Err(format!("{f}: {v:?} is given twice"));
                }
                cfg.listen.push(addr);
            }
            "--trusted-source" => trusted.push(v.clone()),
            #[cfg(unix)]
            "--allow-group" => groups.push(v.clone()),
            #[cfg(not(unix))]
            "--allow-group" => return Err(format!("{f}: Linux only")),
            "--tls-cert" => cert = Some(PathBuf::from(&v)),
            "--tls-key" => key = Some(PathBuf::from(&v)),
            "--openh264-path" => cfg.openh264_path = PathBuf::from(&v),
            "--web-dir" => cfg.web_dir = PathBuf::from(&v),
            "--session-worker-path" => worker = PathBuf::from(&v),
            "--file-transfer" => {
                cfg.lifecycle.file_transfer = match v.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => return Err(format!("{f}: {v:?} is neither on nor off")),
                }
            }
            "--clipboard" => {
                cfg.lifecycle.clipboard = match v.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => return Err(format!("{f}: {v:?} is neither on nor off")),
                }
            }
            "--file-quota-transfers" => {
                quota_transfers = Some(quota_value(&f, &v, MAX_QUOTA_TRANSFERS)?)
            }
            "--file-quota-gib" => quota_gib = Some(quota_value(&f, &v, MAX_QUOTA_GIB)?),
            "--audio" => {
                cfg.lifecycle.audio = match v.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => return Err(format!("{f}: {v:?} is neither on nor off")),
                }
            }
            "--webtransport" => {
                cfg.webtransport = match v.as_str() {
                    "on" if !cfg!(feature = "webtransport") => {
                        return Err(format!("{f} on: this build has no WebTransport"));
                    }
                    // v0.2.0's limit: the WebTransport listener is Linux only.
                    "on" if !cfg!(target_os = "linux") => {
                        return Err(format!("{f} on: Linux only in v0.2.0"));
                    }
                    "on" => true,
                    "off" => false,
                    _ => return Err(format!("{f}: {v:?} is neither on nor off")),
                }
            }
            _ if !valid_source_url(&v) => {
                return Err(format!(
                    "{f}: not an https:// URL of printable ASCII without spaces, at most 2048 bytes"
                ));
            }
            _ => cfg.source_url = v.clone(), // --source-url
        }
    }
    cfg.lifecycle.audio = host_audio(cfg.lifecycle.audio, cfg!(windows));
    cfg.trusted = Trusted::parse(&trusted).map_err(|e| format!("--trusted-source: {e}"))?;
    #[cfg(unix)]
    match (all_accounts, groups.is_empty()) {
        (true, false) => {
            return Err("--allow-group and --allow-all-accounts: give one or the other".into());
        }
        (true, true) => cfg.allow_groups = None,
        (false, false) => cfg.allow_groups = Some(groups),
        (false, true) => {}
    }
    cfg.tls_cert = match (cert, key) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => return Err("--tls-cert and --tls-key go together".into()),
    };
    // Each flag was checked against its own range, so `new` refuses nothing here.
    let d = QuotaLimits::default();
    let (t, g) = (
        quota_transfers.unwrap_or(d.transfers()),
        quota_gib.unwrap_or(d.bytes() >> 30),
    );
    cfg.lifecycle.file_quota = QuotaLimits::new(t, g).ok_or_else(|| {
        format!("--file-quota-transfers {t} and --file-quota-gib {g}: out of range")
    })?;
    Ok(Some(Opts {
        cfg,
        self_signed_ok,
        layout,
        worker,
        #[cfg(all(feature = "no-sign-in", unix))]
        no_sign_in,
        #[cfg(windows)]
        foreground,
        #[cfg(windows)]
        data_dir,
        #[cfg(windows)]
        display_mode: display,
        #[cfg(windows)]
        lock_on_leave,
    }))
}

/// Makes jdvd not dumpable (`prctl(PR_SET_DUMPABLE, 0)`): a core of root jdvd would hold the TLS
/// key, the raw tokens of open connections and any password in flight (#1144). The
/// flag is per process and `exec` resets it, so sessions keep theirs. A failure warns; jdvd goes on.
#[cfg(unix)]
fn no_core_dumps() {
    use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};
    match set_dumpable_behavior(DumpableBehavior::NotDumpable).and_then(|()| dumpable_behavior()) {
        Ok(DumpableBehavior::NotDumpable) => {}
        Ok(b) => ::log::warn!("core dumps stay possible: the dumpable flag reads back {b:?}"),
        Err(e) => ::log::warn!("core dumps stay possible: PR_SET_DUMPABLE failed: {e}"),
    }
}

/// Whether `selftest` is the first argument, and the arguments without it when it is.
#[cfg(any(windows, test))]
fn selftest_args(args: Vec<String>) -> (bool, Vec<String>) {
    let selftest = args.first().is_some_and(|a| a == "selftest");
    (selftest, args[usize::from(selftest)..].to_vec())
}

/// `--selftest-account NAME` taken out of the selftest's flags: the name, and the other flags.
#[cfg(any(windows, test))]
fn selftest_account(args: Vec<String>) -> Result<(Option<String>, Vec<String>), String> {
    let (mut name, mut rest, mut it) = (None, Vec::new(), args.into_iter());
    while let Some(a) = it.next() {
        match a.as_str() {
            "--selftest-account" => {
                name = Some(it.next().ok_or("--selftest-account needs a value")?)
            }
            _ => rest.push(a),
        }
    }
    Ok((name, rest))
}

/// `secure` taken as the argument right after `selftest`: whether it was there, and the other
/// flags. `--selftest-signout` and `--kill-self` are the default run's alone: with `secure` either is refused.
#[cfg(any(windows, test))]
fn selftest_secure(args: Vec<String>) -> Result<(bool, Vec<String>), String> {
    let secure = args.first().is_some_and(|a| a == "secure");
    let rest = args[usize::from(secure)..].to_vec();
    let theirs = ["--selftest-signout", "--kill-self"];
    match rest.iter().find(|a| secure && theirs.contains(&a.as_str())) {
        Some(flag) => Err(format!(
            "selftest secure: {flag} is the default run's alone"
        )),
        None => Ok((secure, rest)),
    }
}

/// `--only LIST` taken out of the selftest's flags: the list, and the other flags. It is the
/// `secure` run's alone; win_selftest::only checks its names.
#[cfg(any(windows, test))]
fn selftest_only(args: Vec<String>, secure: bool) -> Result<(Option<String>, Vec<String>), String> {
    let (mut list, mut rest, mut it) = (None, Vec::new(), args.into_iter());
    while let Some(a) = it.next() {
        match a.as_str() {
            "--only" if secure => list = Some(it.next().ok_or("--only needs a list of lines")?),
            "--only" => return Err("--only is the secure run's alone".into()),
            _ => rest.push(a),
        }
    }
    Ok((list, rest))
}

/// `switch` taken out of the selftest's flags: whether it was there, and the other flags.
#[cfg(any(windows, test))]
fn selftest_switch(mut args: Vec<String>, switch: &str) -> (bool, Vec<String>) {
    let given = args.len();
    args.retain(|a| a != switch);
    (args.len() != given, args)
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    log::init();
    #[cfg(unix)]
    no_core_dumps();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // `jdvd.exe selftest [flags]`: the flags are the service's own, for its `--agent-path`.
    #[cfg(windows)]
    let (selftest, args) = selftest_args(args);
    #[cfg(windows)]
    let (secure, args) = match selftest {
        true => selftest_secure(args).unwrap_or_else(|e| {
            eprintln!("jdvd: {e}");
            std::process::exit(2)
        }),
        false => (false, args),
    };
    #[cfg(windows)]
    let (chosen, args) = match selftest {
        true => selftest_only(args, secure)
            .and_then(|(list, args)| {
                Ok((list.as_deref().map(win_selftest::only).transpose()?, args))
            })
            .unwrap_or_else(|e| {
                eprintln!("jdvd: {e}");
                std::process::exit(2)
            }),
        false => (None, args),
    };
    #[cfg(windows)]
    let (account, args) = match selftest {
        true => selftest_account(args).unwrap_or_else(|e| {
            eprintln!("jdvd: {e}");
            std::process::exit(2)
        }),
        false => (None, args),
    };
    #[cfg(windows)]
    let (signout, args) = match selftest {
        true => selftest_switch(args, "--selftest-signout"),
        false => (false, args),
    };
    #[cfg(windows)]
    let (kill_self, args) = match selftest {
        true => selftest_switch(args, "--kill-self"),
        false => (false, args),
    };
    #[cfg(windows)]
    let in_foreground = wants_foreground(&args);
    let Opts {
        cfg,
        self_signed_ok,
        layout,
        worker,
        #[cfg(all(feature = "no-sign-in", unix))]
        no_sign_in,
        #[cfg(windows)]
        foreground,
        #[cfg(windows)]
        data_dir,
        #[cfg(windows)]
        display_mode,
        #[cfg(windows)]
        lock_on_leave,
    } = match parse(args) {
        Ok(Some(o)) => o,
        Ok(None) => {
            print!("{}", help());
            return Ok(());
        }
        // Under the service control manager the start fails with a reason, not a time-out.
        #[cfg(windows)]
        Err(e) => start_error(in_foreground, StartError::BadFlag, &e),
        #[cfg(unix)]
        Err(e) => {
            eprintln!("jdvd: {e}");
            std::process::exit(2);
        }
    };
    // It prints its lines and exits; nothing is bound, and no data directory is touched.
    #[cfg(windows)]
    if selftest {
        win_selftest::main(
            cfg.agent_path,
            cfg.openh264_path,
            account,
            signout,
            kill_self,
            match secure {
                true => win_selftest::Run::Secure,
                false => win_selftest::Run::Default,
            },
            chosen,
        );
    }
    // Beyond loopback on the built-in certificate is the operator's choice: without it nothing is bound and no
    // certificate is made.
    if let Some(why) = tls::exposure_refusal(&cfg.listen, cfg.tls_cert.is_some(), self_signed_ok) {
        #[cfg(windows)]
        start_error(foreground, StartError::BadFlag, &why);
        #[cfg(unix)]
        {
            eprintln!("jdvd: {why}");
            std::process::exit(2);
        }
    }
    // Before the TLS key or anything else there is read or written.
    #[cfg(windows)]
    let cfg = match data_dirs(&jdv_platform_win::datadir::Win32, data_dir.as_deref()) {
        Ok(tls_dir) => server::Config { tls_dir, ..cfg },
        Err(e) => start_error(foreground, StartError::DataDir, &e),
    };
    #[cfg(windows)]
    service_log(
        foreground,
        &jdv_platform_win::datadir::Win32,
        data_dir.as_deref(),
        &jdv_platform_win::eventlog::Win32,
        log::file::to,
    );
    #[cfg(all(feature = "no-sign-in", unix))]
    if no_sign_in {
        return run_no_sign_in(cfg.web_dir).await;
    }
    if cfg.lifecycle.file_transfer {
        let line = lifecycle::quota_line(&cfg.lifecycle.file_quota);
        ::log::info!(target: "jdv::file", "{line}");
    }
    for line in lifecycle::off_lines(&cfg.lifecycle) {
        ::log::info!("{line}");
    }
    // jdvd runs the worker as root, so only a file root alone can change will do.
    #[cfg(unix)]
    if let Some(why) = worker_refusal(&worker) {
        eprintln!("jdvd: --session-worker-path {}: {why}", worker.display());
        std::process::exit(2);
    }
    // The agent runs as each session's user, but only root may change it (#1149).
    #[cfg(unix)]
    if let Some(why) = agent_refusal(&cfg.agent_path) {
        eprintln!("jdvd: --agent-path {}: {why}", cfg.agent_path.display());
        std::process::exit(2);
    }
    #[cfg(unix)]
    let platform = {
        let rt = tokio::runtime::Handle::current();
        let allowed = login::allow_list(cfg.allow_groups.clone());
        platform::LinuxPlatform::new(rt, layout, worker, cfg.allow_root, allowed)
    };
    #[cfg(windows)]
    let platform = {
        let rt = tokio::runtime::Handle::current();
        let lock = (lock_on_leave, !foreground);
        platform::WinPlatform::new(rt, &cfg.openh264_path, display_mode, lock)
    };
    #[cfg(windows)]
    let r = if foreground {
        server::run(cfg, platform).await
    } else {
        serve_as_service(cfg, platform)
    };
    #[cfg(unix)]
    let r = server::run(cfg, platform).await;
    // `run` returns after a stop has run every kill hook; their teardowns finish first.
    platform::join_teardowns();
    // A start the unit must not retry, such as the UDP bind failing: logged already.
    if r.as_ref().is_err_and(server::no_restart) {
        std::process::exit(2);
    }
    r
}

/// jdvd as the service `jdvd`: the dispatcher holds this thread until the service has stopped.
#[cfg(windows)]
fn serve_as_service(cfg: server::Config, platform: platform::WinPlatform) -> std::io::Result<()> {
    use jdv_platform_win::{console_query::*, service::State, service::Win32};
    use std::sync::Arc;
    // The service control manager sends no stop while the start is pending: each try of the bind reports
    // start-pending again, so its checkpoint rises, and the retry's bound fails the start.
    let retrying = || win_service::report(&Win32, State::StartPending);
    // The policy marker is under the installed service's key; `serve` recovers it before the bind.
    let seams = win_sas::win32(Some(jdv_platform_win_setup::names::SERVICE_NAME));
    let host = win_service::Host {
        service: Arc::new(Win32),
        console: Arc::new(Win32Console),
        clock: Arc::new(Win32Clock::new()?),
        rt: tokio::runtime::Handle::current(),
        grace: win_service::GRACE,
        log: Arc::new(jdv_platform_win::eventlog::Win32),
    };
    let dispatched = tokio::task::block_in_place(|| {
        win_service::start(host, move |stop, bound| {
            win_sas::serve(
                seams,
                server::run_until(cfg, platform, stop, retrying, bound),
            )
        })
    });
    how_to_start(dispatched).unwrap_or_else(|line| {
        eprintln!("{line}");
        std::process::exit(2)
    })
}

/// `jdvd --no-sign-in`: the single-client no-sign-in mode, in `no-sign-in` builds only.
#[cfg(all(feature = "no-sign-in", unix))]
async fn run_no_sign_in(web_dir: PathBuf) -> std::io::Result<()> {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use agent_relay::AgentChannel;
    use jdv_proto::media::Codec;
    use jdv_proto::registry::Direction;
    use jdv_transport::ws::WsTransport;

    // The agent captures the display jdvd was started on (spec/local-channel.md §1's argv).
    let display = no_sign_in_relay::display(std::env::var_os("DISPLAY"))
        .inspect_err(|e| eprintln!("jdvd no-sign-in: {e}"))?;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8443);
    let server = no_sign_in_server::NoSignInServer::bind(addr, web_dir).await?;
    eprintln!("jdvd no-sign-in: serving on :8443, waiting for a client at /ws");
    let (ws, codec) = server.accept_ws().await?;
    eprintln!("jdvd no-sign-in: client connected, codec {codec:?}");
    let codec = match codec {
        no_sign_in_server::Codec::H264 => Codec::H264,
        no_sign_in_server::Codec::Vp9 => Codec::Vp9,
        no_sign_in_server::Codec::Vp8 => Codec::Vp8,
    };
    // JDV_AGENT overrides the default: jdv-agent next to this binary.
    let agent = std::env::var_os("JDV_AGENT")
        .map(PathBuf::from)
        .or_else(|| Some(std::env::current_exe().ok()?.with_file_name("jdv-agent")))
        .unwrap_or_else(|| PathBuf::from("jdv-agent"));
    let env = no_sign_in_relay::agent_env(|k| std::env::var_os(k));
    let (_child, sock) = no_sign_in_relay::spawn_agent(&agent, &display, env)?;
    let mut agent = AgentChannel::new(sock, 64);
    no_sign_in_relay::start_agent(&mut agent, codec)
        .await
        .inspect_err(|e| eprintln!("jdvd no-sign-in: {e}"))?;
    // The no-sign-in mode has no auth step, so the pre-auth cap is lifted at once.
    let client = WsTransport::from_raw(
        ws,
        tokio_tungstenite::tungstenite::protocol::Role::Server,
        Direction::ServerToClient,
        None,
    )
    .await;
    client.auth_done();
    no_sign_in_relay::relay(agent, client, jdv_clock::monotonic_us).await
}

#[path = "main/tests.rs"]
#[cfg(test)]
mod tests;
