//! jdvd's handle on a session worker (`spec/local-channel.md` §1.1): spawn with the fds
//! §1.1 gives, read the status lines, and stop: close the control pipe, wait, kill if needed, sweep
//! (`logind::sweep`).

use crate::logind;
use crate::session::AgentIo;
use crate::xorg::{POLLIN, PollFd, poll};
use std::ffi::{OsStr, OsString, c_int, c_long, c_uint};
use std::io::{self, PipeReader, PipeWriter, Read};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

/// How long jdvd waits for `opened <id>` after the spawn.
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
/// How long jdvd waits for the worker's exit after closing the control pipe.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// A status line's longest length, its `\n` included.
const LINE_MAX: usize = 128;
const TICK: Duration = Duration::from_millis(10);
const F_DUPFD: c_int = 0;
const SYS_CLOSE_RANGE: c_long = 436;
const CLOSE_RANGE_CLOEXEC: c_uint = 4;
/// fds 3 and 4 are first copied at or above this, so neither source is overwritten before it is moved.
const FROM: c_uint = 5;

unsafe extern "C" {
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn dup2(old: c_int, new: c_int) -> c_int;
    fn syscall(num: c_long, ...) -> c_long;
}

/// What jdvd passes to one session's worker (§1.1's argv) and its two time limits.
#[derive(Clone, Debug)]
pub struct SessionWorkerSpec {
    pub path: PathBuf,
    pub session_id: String,
    pub user: String,
    /// `--uid`: the worker refuses to run when `user`'s entry has another.
    pub uid: u32,
    pub rhost: IpAddr,
    pub agent_path: PathBuf,
    pub xkb_layout: String,
    pub allow_root: bool,
    /// [`OPEN_TIMEOUT`] and [`STOP_TIMEOUT`] outside tests.
    pub open_timeout: Duration,
    pub stop_timeout: Duration,
}

/// How a session ended, from the worker's second status line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Desktop,
    Signal,
    Xorg,
    Agent,
    Stop,
    /// `ended error`, anything else on the status pipe, or its close.
    Error,
}

/// The status pipe after `opened`.
pub struct SessionWorkerStatus(PipeReader);

/// A running worker; [`SessionWorkerClient::stop`] or drop ends it and sweeps its logind session.
pub struct SessionWorkerClient {
    child: Option<Child>,
    control: Option<PipeWriter>,
    id: String,
    stop_timeout: Duration,
    loginctl: PathBuf,
}

fn argv(spec: &SessionWorkerSpec) -> Vec<OsString> {
    let (uid, rhost) = (spec.uid.to_string(), spec.rhost.to_string());
    let mut v: Vec<OsString> = [
        ("--session", OsStr::new(&spec.session_id)),
        ("--user", OsStr::new(&spec.user)),
        ("--uid", OsStr::new(&uid)),
        ("--rhost", OsStr::new(&rhost)),
        ("--agent-path", spec.agent_path.as_os_str()),
        ("--xkb-layout", OsStr::new(&spec.xkb_layout)),
    ]
    .into_iter()
    .flat_map(|(k, v)| [k.into(), v.to_owned()])
    .collect();
    if spec.allow_root {
        v.push("--allow-root".into());
    }
    v
}

fn bad(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

impl SessionWorkerClient {
    /// Spawns the worker and waits up to `spec.open_timeout` for `opened <id>`; on anything else the worker
    /// is killed and reaped and the spawn fails.
    pub fn spawn(
        spec: &SessionWorkerSpec,
    ) -> io::Result<(SessionWorkerClient, SessionWorkerStatus, AgentIo)> {
        // std makes every one of these close-on-exec.
        let (channel, sock) = UnixStream::pair()?;
        let (stderr, err_wr) = io::pipe()?;
        let (ctl_rd, ctl_wr) = io::pipe()?;
        let (rd, st_wr) = io::pipe()?;
        let (sock_fd, err_fd) = (sock.as_raw_fd(), err_wr.as_raw_fd());
        let mut cmd = Command::new(&spec.path);
        cmd.args(argv(spec)).env_clear().stdin(ctl_rd).stdout(st_wr);
        // SAFETY: between fork and exec, only async-signal-safe syscalls on fd numbers captured by value; no
        // allocation or lock. Our eight new fds fill any free slot at 3 or 4 before std makes its exec-error
        // pipe, so dup2 doesn't overwrite it, and CLOSE_RANGE_CLOEXEC keeps it open until exec.
        unsafe {
            cmd.pre_exec(move || {
                let a = fcntl(sock_fd, F_DUPFD, FROM);
                let b = fcntl(err_fd, F_DUPFD, FROM);
                let moved = a >= 0 && b >= 0 && dup2(a, 3) == 3 && dup2(b, 4) == 4;
                if !moved || syscall(SYS_CLOSE_RANGE, FROM, c_uint::MAX, CLOSE_RANGE_CLOEXEC) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        drop((cmd, sock, err_wr)); // our copies of the worker's ends, so its exit gives EOF
        let mut status = SessionWorkerStatus(rd);
        let id = status.opened(spec.open_timeout).inspect_err(|_| {
            let _ = child.kill();
            let _ = child.wait();
        })?;
        let client = SessionWorkerClient {
            child: Some(child),
            control: Some(ctl_wr),
            id,
            stop_timeout: spec.stop_timeout,
            loginctl: PathBuf::from(logind::LOGINCTL),
        };
        Ok((client, status, AgentIo { channel, stderr }))
    }

    /// Closes the control pipe, waits up to the stop timeout for the worker's exit, kills and reaps it if
    /// needed, then sweeps the logind session; a sweep failure is logged and doesn't fail the stop.
    pub fn stop(mut self) -> io::Result<()> {
        self.finish()
    }

    fn finish(&mut self) -> io::Result<()> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        drop(self.control.take());
        let waited = wait_or_kill(&mut child, self.stop_timeout);
        if let Err(e) = logind::sweep_with(&self.loginctl, logind::LIMIT, &self.id) {
            eprintln!("jdv: session worker {}: sweep failed: {e}", self.id);
        }
        waited
    }
}

impl Drop for SessionWorkerClient {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

fn wait_or_kill(child: &mut Child, limit: Duration) -> io::Result<()> {
    let end = Instant::now() + limit;
    while child.try_wait()?.is_none() {
        if Instant::now() >= end {
            eprintln!("jdv: session worker still running after {limit:?}; killing it");
            let _ = child.kill();
            return child.wait().map(drop);
        }
        std::thread::sleep(TICK);
    }
    Ok(())
}

impl SessionWorkerStatus {
    fn opened(&mut self, timeout: Duration) -> io::Result<String> {
        let line = read_line(&mut self.0, Some(Instant::now() + timeout))?;
        match line.strip_prefix("opened ") {
            Some(id) if logind::check_id(id).is_ok() => Ok(id.to_owned()),
            _ => Err(bad(format!("session worker: not `opened <id>`: {line:?}"))),
        }
    }

    /// Blocks for the next status line: `ended <reason>`, or [`End::Error`] for anything else, a line over
    /// 128 bytes, or the pipe's close.
    pub fn ended(mut self) -> End {
        match read_line(&mut self.0, None).as_deref() {
            Ok("ended desktop") => End::Desktop,
            Ok("ended signal") => End::Signal,
            Ok("ended xorg") => End::Xorg,
            Ok("ended agent") => End::Agent,
            Ok("ended stop") => End::Stop,
            _ => End::Error,
        }
    }
}

/// Reads one `\n`-terminated line of at most [`LINE_MAX`] bytes, a byte at a time so nothing past it
/// is consumed. Past `deadline` it fails with `TimedOut`.
fn read_line(rd: &mut PipeReader, deadline: Option<Instant>) -> io::Result<String> {
    let mut line = Vec::new();
    loop {
        if let Some(end) = deadline {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let mut p = PollFd {
                fd: rd.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            };
            let ms = left.as_millis().clamp(1, 1000) as c_int;
            // SAFETY: `p` is one valid pollfd and the count passed is 1.
            if unsafe { poll(&mut p, 1, ms) } <= 0 {
                continue; // nothing yet, or EINTR: check the deadline again
            }
        }
        let mut b = [0u8];
        match rd.read(&mut b) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) if b[0] == b'\n' => break,
            Ok(_) if line.len() + 1 >= LINE_MAX => return Err(bad("line too long".into())),
            Ok(_) => line.push(b[0]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    String::from_utf8(line).map_err(|e| bad(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    const SHORT: Duration = Duration::from_millis(200);
    const LONG: Duration = Duration::from_secs(5);
    const CALLS: &str = "kill-session --signal=SIGKILL -- c7\nterminate-session -- c7\n";

    /// An sh script `<dir>/<name>`, written by `/bin/cp` so no write fd on it is ever open in this process,
    /// where another test's fork could inherit it and make the exec fail with ETXTBSY.
    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let (src, bin) = (dir.join(format!("{name}.src")), dir.join(name));
        fs::write(&src, format!("#!/bin/sh\n{body}\n")).unwrap();
        let cp = Command::new("/bin/cp").arg(&src).arg(&bin).status();
        assert!(cp.unwrap().success());
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    fn spec(tag: &str, body: &str) -> (SessionWorkerSpec, PathBuf) {
        let d = std::env::temp_dir().join(format!("jdv-wc-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let spec = SessionWorkerSpec {
            path: script(&d, "worker", body),
            session_id: "s-1_a".into(),
            user: "jdvtest".into(),
            uid: 1000,
            rhost: "::1".parse().unwrap(),
            agent_path: "/usr/lib/jdv/jdv-agent".into(),
            xkb_layout: "de(nodeadkeys)".into(),
            allow_root: false,
            open_timeout: Duration::from_secs(10), // so a loaded machine can't make a test flaky
            stop_timeout: SHORT,
        };
        (spec, d)
    }

    /// A worker writing `opened c7`, then `body`; a fake loginctl appending to `<dir>/calls`, then `fake`.
    fn opened(
        tag: &str,
        body: &str,
        fake: &str,
    ) -> (SessionWorkerClient, SessionWorkerStatus, AgentIo, PathBuf) {
        let (s, d) = spec(tag, &format!("echo opened c7\n{body}"));
        let (mut c, st, io) = SessionWorkerClient::spawn(&s).unwrap();
        let rec = format!("echo \"$*\" >> '{}/calls'\n{fake}", d.display());
        c.loginctl = script(&d, "loginctl", &rec);
        (c, st, io, d)
    }

    fn gone(pid: u32) -> bool {
        !Path::new(&format!("/proc/{pid}")).exists()
    }

    fn calls(d: &Path) -> String {
        fs::read_to_string(d.join("calls")).unwrap()
    }

    #[test]
    fn the_worker_sees_its_argv_env_and_fds() {
        let body = "printf '%s\\n' \"$@\" > \"${0%/*}/argv\"\nwc -c < /proc/$$/environ > \"${0%/*}/env\"\n\
                    echo sock >&3\necho err >&4\necho opened c7\nexec /bin/sleep 30";
        let (mut s, d) = spec("fds", body);
        assert!(!argv(&s).contains(&"--allow-root".into()));
        s.allow_root = true;
        let (mut c, st, io) = SessionWorkerClient::spawn(&s).unwrap();
        c.loginctl = script(&d, "loginctl", "exit 0");
        assert_eq!(c.id, "c7");
        let argv = fs::read_to_string(d.join("argv")).unwrap();
        let want = "--session s-1_a --user jdvtest --uid 1000 --rhost ::1 --agent-path /usr/lib/jdv/jdv-agent \
                    --xkb-layout de(nodeadkeys) --allow-root ";
        assert_eq!(argv.replace('\n', " "), want);
        assert_eq!(fs::read_to_string(d.join("env")).unwrap().trim(), "0");
        let mut line = String::new();
        BufReader::new(&io.channel).read_line(&mut line).unwrap();
        BufReader::new(io.stderr).read_line(&mut line).unwrap();
        assert_eq!(line, "sock\nerr\n");
        // Once sh has become sleep (sh's own script fd is gone), only fds 0 to 4 are open.
        let pid = c.child.as_ref().unwrap().id();
        let t = Instant::now();
        while fs::read_to_string(format!("/proc/{pid}/comm")).unwrap() != "sleep\n" {
            assert!(t.elapsed() < LONG);
            std::thread::sleep(TICK);
        }
        assert_eq!(fs::read_dir(format!("/proc/{pid}/fd")).unwrap().count(), 5);
        let link = |p: String| fs::read_link(p).unwrap();
        let (ctl, stf) = (c.control.as_ref().unwrap().as_raw_fd(), st.0.as_raw_fd());
        for (n, fd) in [ctl, stf, 2].into_iter().enumerate() {
            let (theirs, mine) = (format!("/proc/{pid}/fd/{n}"), format!("/proc/self/fd/{fd}"));
            assert_eq!(link(theirs), link(mine));
        }
        c.stop().unwrap();
    }

    #[test]
    fn a_late_or_bad_opened_fails_and_leaves_no_process() {
        // Nothing (late), `ended error`, a bad id, no id, EOF.
        let firsts = "|echo 'ended error'|echo 'opened a/b'|echo opened|exit 0".split('|');
        for (i, first) in firsts.enumerate() {
            let body = format!("echo $$ > \"${{0%/*}}/pid\"\n{first}\nexec /bin/sleep 30");
            let (mut s, d) = spec(&format!("open{i}"), &body);
            s.open_timeout = SHORT;
            let t = Instant::now();
            let e = SessionWorkerClient::spawn(&s).err().unwrap();
            assert!(t.elapsed() < LONG, "{first}: {:?}", t.elapsed());
            let timed_out = e.kind() == io::ErrorKind::TimedOut;
            assert!(timed_out || !first.is_empty(), "{e}");
            // Under load sh may have been killed before it wrote its pid.
            let pid = fs::read_to_string(d.join("pid")).unwrap_or_default();
            if let Ok(pid) = pid.trim().parse() {
                assert!(gone(pid), "{first}");
            }
        }
    }

    #[test]
    fn each_status_line_maps() {
        let long = "i=0; while [ $i -lt 2000 ]; do printf xxxxxxxxxx; i=$((i+1)); done; echo";
        let cases = [
            ("echo 'ended desktop'", End::Desktop),
            ("echo 'ended signal'", End::Signal),
            ("echo 'ended xorg'", End::Xorg),
            ("echo 'ended agent'", End::Agent),
            ("echo 'ended stop'", End::Stop),
            ("echo 'ended error'", End::Error),
            ("echo 'ended bogus'", End::Error),
            (long, End::Error),
            ("echo opened c8\necho 'ended desktop'", End::Error), // `ended` as a third line
            ("printf 'ended desktop'", End::Error),               // no `\n` before EOF
            ("exit 0", End::Error),
        ];
        for (i, (body, end)) in cases.into_iter().enumerate() {
            let (c, st, _io, _) = opened(&format!("line{i}"), body, "");
            assert_eq!(st.ended(), end, "{body}");
            c.stop().unwrap();
        }
    }

    #[test]
    fn stop_kills_a_worker_ignoring_eof_and_succeeds_when_the_sweep_fails() {
        let fail = "echo 'Access denied' >&2\nexit 1";
        let (c, _st, _io, d) = opened("ignore", "exec /bin/sleep 30", fail);
        let (pid, t) = (c.child.as_ref().unwrap().id(), Instant::now());
        c.stop().unwrap();
        let took = t.elapsed();
        assert!(took >= SHORT && took < LONG && gone(pid), "{took:?}");
        assert_eq!(calls(&d), CALLS);
    }

    /// jdvd's kill hook stops the worker (closing fd 0) on its own thread while another reads the status
    /// pipe, so a line the worker writes after that EOF still arrives.
    #[test]
    fn a_line_written_after_the_stop_still_arrives() {
        let body = "cat > /dev/null\nsleep 0.1\necho 'ended desktop'";
        let (mut c, st, _io, _) = opened("late", body, "");
        c.stop_timeout = LONG;
        let stop = std::thread::spawn(move || c.stop());
        assert_eq!(st.ended(), End::Desktop);
        stop.join().unwrap().unwrap();
    }

    #[test]
    fn drop_stops_and_sweeps() {
        let (c, _st, _io, d) = opened("drop", "exec /bin/cat", "");
        let pid = c.child.as_ref().unwrap().id();
        drop(c);
        assert!(gone(pid));
        assert_eq!(calls(&d), CALLS);
    }
}
