//! Session launch on a virtual display (spec/local-channel.md §1).
//!
//! In order: Xorg, `setxkbmap -rules evdev -model pc105 -layout <layout>` as the user,
//! `dbus-run-session -- xfce4-session` (its output appended to the session's `xorg.log`), then jdv-agent with a
//! socketpair end as fds 0 and 1 and a pipe as fd 2. All of them run as the session user inside the session cgroup. Teardown goes agent,
//! desktop, Xorg, then `cgroup.kill` for stragglers. Right after Xorg starts, launch opens a pidfd for it
//! while it is unreaped, which [`Session::xorg_exit`] hands out so jdvd can notice Xorg exiting (#572 item 1).
//!
//! Inside a logind session ([`LaunchSpec::login`]), usually with no cgroup: `XDG_RUNTIME_DIR`
//! is logind's, Xorg, `setxkbmap` and the desktop get the PAM environment plus `XDG_CURRENT_DESKTOP=XFCE`,
//! the desktop is `/etc/X11/Xsession /usr/bin/xfce4-session` on the user bus, and the agent keeps
//! local-channel §1's list. [`Session::pidfds`] hands out pidfds of Xorg, the desktop and the agent.

use crate::spawn::{Cgroup, SpawnSpec, spawn_as_user};
use crate::xorg::{Xorg, open_log};
use std::ffi::c_long;
use std::fs::File;
use std::io::{self, PipeReader};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant};

const SETXKBMAP: &str = "/usr/bin/setxkbmap";
const DBUS_RUN_SESSION: &str = "/usr/bin/dbus-run-session";
const XSESSION: &str = "/etc/X11/Xsession";
const XFCE4_SESSION: &str = "/usr/bin/xfce4-session";
const JDV_XDG_DIR: &str = "/usr/share/jdv/xdg";
const XKB_TIMEOUT: Duration = Duration::from_secs(10);

/// The logind session the programs run in; the worker fills it from its
/// PAM session.
#[derive(Clone)]
pub struct Login {
    /// logind's `/run/user/<uid>`, the session's `XDG_RUNTIME_DIR`.
    pub runtime_dir: String,
    /// The PAM environment (`pam_getenvlist`), for Xorg, `setxkbmap` and the desktop.
    pub env: Vec<(String, String)>,
}

/// What the caller (jdvd) resolves for one session.
pub struct LaunchSpec<'a> {
    /// The user's identity; `display`, `xauthority` and `xdg_runtime_dir` are overwritten here.
    pub user: SpawnSpec,
    pub session_id: &'a str,
    /// The session's directory, `/run/jdv/<session>/` (`SessionFiles`).
    pub dir: &'a Path,
    /// jdvd's `--agent-path`.
    pub agent_path: &'a Path,
    /// jdvd's `--xkb-layout`.
    pub xkb_layout: &'a str,
    /// Set: the programs run inside this logind session; `None`: no logind session (with `launch`'s cgroup).
    pub login: Option<Login>,
}

/// Owned, close-on-exec pidfds of the session's programs, each readable once that program has exited.
pub struct Pidfds {
    pub xorg: OwnedFd,
    pub desktop: OwnedFd,
    pub agent: OwnedFd,
}

/// The caller's side of the agent: the local channel and the agent's stderr pipe.
pub struct AgentIo {
    pub channel: UnixStream,
    pub stderr: PipeReader,
}

/// `[a-z0-9_,()-]+`, and never a leading `-`, so it can't be read as an option.
pub(crate) fn valid_layout(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b',' | b'(' | b')' | b'-'))
}

/// The session directory's `xauthority` and `runtime` become XAUTHORITY and XDG_RUNTIME_DIR.
fn with_dir(mut s: SpawnSpec, dir: &Path) -> io::Result<SpawnSpec> {
    let p = |n: &str| {
        dir.join(n)
            .into_os_string()
            .into_string()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
    };
    s.xauthority = p("xauthority")?;
    s.xdg_runtime_dir = p("runtime")?;
    Ok(s)
}

fn with_program(mut s: SpawnSpec, program: impl Into<PathBuf>, args: &[&str]) -> SpawnSpec {
    s.program = program.into();
    s.args = args.iter().map(|a| a.to_string()).collect();
    s
}

/// `setxkbmap` with evdev rules: jdv-input sends evdev + 8, and Xorg without an evdev keyboard
/// (`AutoAddDevices off`) otherwise keeps the base keycodes, where 111 (evdev Up) is `<PRSC>`.
fn xkb_spec(user: SpawnSpec, layout: &str) -> SpawnSpec {
    with_program(
        user,
        SETXKBMAP,
        &["-rules", "evdev", "-model", "pc105", "-layout", layout],
    )
}

/// Xorg's user: the session directory's files, and with a login its runtime directory and `login_env` (the PAM
/// environment, then `XDG_CURRENT_DESKTOP=XFCE` in place of any the PAM environment has).
fn x_user(spec: &LaunchSpec<'_>) -> io::Result<SpawnSpec> {
    let mut u = with_dir(spec.user.clone(), spec.dir)?;
    if let Some(l) = &spec.login {
        u.xdg_runtime_dir = l.runtime_dir.clone();
        u.login_env = l.env.clone();
        u.login_env.retain(|(k, _)| k != "XDG_CURRENT_DESKTOP");
        u.login_env
            .push(("XDG_CURRENT_DESKTOP".into(), "XFCE".into()));
    }
    Ok(u)
}

/// `setxkbmap`, the desktop and the agent, once Xorg has chosen `display`.
fn programs(spec: &LaunchSpec<'_>, display: u32) -> io::Result<[SpawnSpec; 3]> {
    let mut user = x_user(spec)?;
    user.display = format!(":{display}");
    let kb = xkb_spec(user.clone(), spec.xkb_layout);
    let mut desktop = match spec.login {
        Some(_) => with_program(user.clone(), XSESSION, &[XFCE4_SESSION]),
        None => with_program(user.clone(), DBUS_RUN_SESSION, &["--", "xfce4-session"]),
    };
    // Our autostart directory first, whose xiccd.desktop is Hidden, so xiccd never starts.
    let rest = desktop
        .login_env
        .iter()
        .find(|(k, _)| k == "XDG_CONFIG_DIRS")
        .map_or("/etc/xdg", |(_, v)| v.as_str());
    let dirs = format!("{JDV_XDG_DIR}:{rest}");
    desktop.login_env.retain(|(k, _)| k != "XDG_CONFIG_DIRS");
    desktop.login_env.push(("XDG_CONFIG_DIRS".into(), dirs));
    let mut agent = with_program(
        user.clone(),
        spec.agent_path,
        &["--session", spec.session_id, "--display", &user.display],
    );
    agent.login_env.clear(); // local-channel §1's list only.
    Ok([kb, desktop, agent])
}

fn null() -> io::Result<OwnedFd> {
    Ok(File::open("/dev/null")?.into())
}

/// `pidfd_open(2)`; the same number on x86_64 and aarch64.
const SYS_PIDFD_OPEN: c_long = 434;

unsafe extern "C" {
    fn syscall(n: c_long, ...) -> c_long;
}

/// A pidfd for `pid`, readable once the process has exited. The kernel always sets close-on-exec on it.
/// `pid` must be an unreaped child of ours, so it can't have been reused.
fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    let pid =
        c_long::from(i32::try_from(pid).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?);
    // SAFETY: pidfd_open takes a pid and flags (0) by value and touches no memory of ours.
    let r = unsafe { syscall(SYS_PIDFD_OPEN, pid, 0 as c_long) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = RawFd::try_from(r).map_err(|_| io::Error::other("pidfd out of range"))?;
    // SAFETY: `fd` was just returned by the kernel and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A launched session; [`Session::teardown`] (or drop) stops it in order.
pub struct Session {
    cg: Option<Cgroup>,
    xorg: Option<Xorg>,
    desktop: Option<Child>,
    agent: Option<Child>,
    display: u32,
    /// Xorg's pidfd, opened while Xorg is an unreaped child.
    xorg_exit: OwnedFd,
    /// The desktop's and the agent's pidfds, opened the same way.
    desktop_exit: Option<OwnedFd>,
    agent_exit: Option<OwnedFd>,
}

impl Session {
    /// Launches the whole session, inside `cg` if given. On any error everything started so far is torn
    /// down.
    pub fn launch(spec: LaunchSpec<'_>, cg: Option<Cgroup>) -> io::Result<(Self, AgentIo)> {
        let (channel, theirs) = UnixStream::pair()?;
        let (stderr, wr) = io::pipe()?;
        let s = Self::start(spec, cg, [theirs.into(), wr.into()])?;
        Ok((s, AgentIo { channel, stderr }))
    }

    /// Launches with no cgroup (the worker's case); the agent gets `agent[0]` (the channel) as fds 0
    /// and 1 and `agent[1]` (its stderr pipe) as fd 2, which are closed here once it is spawned or on failure.
    pub fn launch_login(spec: LaunchSpec<'_>, agent: [OwnedFd; 2]) -> io::Result<Self> {
        Self::start(spec, None, agent)
    }

    fn start(spec: LaunchSpec<'_>, cg: Option<Cgroup>, agent: [OwnedFd; 2]) -> io::Result<Self> {
        let start = || {
            if !valid_layout(spec.xkb_layout) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "bad xkb layout",
                ));
            }
            let user = x_user(&spec)?;
            let xorg = Xorg::start(
                user.clone(),
                cg.as_ref(),
                Path::new(&user.xauthority),
                &spec.dir.join("xorg.log"),
            )?;
            // Fails closed: a session whose Xorg can't be watched isn't started.
            let fd = pidfd_open(xorg.pid())?;
            Ok((xorg, fd))
        };
        let (xorg, xorg_exit) = match start() {
            Ok(v) => v,
            Err(e) => {
                if let Some(cg) = cg {
                    let _ = cg.kill_and_remove();
                }
                return Err(e);
            }
        };
        let display = xorg.display();
        let mut s = Self {
            cg,
            xorg: Some(xorg),
            desktop: None,
            agent: None,
            display,
            xorg_exit,
            desktop_exit: None,
            agent_exit: None,
        };
        s.start_rest(&spec, agent)?;
        Ok(s)
    }

    fn start_rest(&mut self, spec: &LaunchSpec<'_>, [theirs, wr]: [OwnedFd; 2]) -> io::Result<()> {
        let [kb, d, a] = programs(spec, self.display)?;
        let cg = self.cg.as_ref();
        let log = spec.dir.join("xorg.log");

        // Keyboard layout, once the display is ready.
        let mut kbd = spawn_as_user(&kb, cg, [null()?, null()?, open_log(&log)?.into()])?;
        let end = Instant::now() + XKB_TIMEOUT;
        let status = loop {
            if let Some(st) = kbd.try_wait()? {
                break st;
            }
            if Instant::now() >= end {
                let _ = kbd.kill();
                let _ = kbd.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "setxkbmap timed out",
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        if !status.success() {
            return Err(io::Error::other(format!("setxkbmap failed: {status}")));
        }

        // Desktop; stdout and stderr go to the session log.
        let out = open_log(&log)?;
        let err = out.try_clone()?;
        let desktop =
            self.desktop
                .insert(spawn_as_user(&d, cg, [null()?, out.into(), err.into()])?);
        self.desktop_exit = Some(pidfd_open(desktop.id())?);

        // Agent: one socketpair end as fds 0 and 1, a pipe's write end as fd 2.
        let stdio = [theirs.try_clone()?, theirs, wr];
        let agent = self.agent.insert(spawn_as_user(&a, cg, stdio)?);
        self.agent_exit = Some(pidfd_open(agent.id())?);
        Ok(())
    }

    /// The display number Xorg chose.
    pub fn display(&self) -> u32 {
        self.display
    }

    pub fn agent_pid(&self) -> Option<u32> {
        self.agent.as_ref().map(Child::id)
    }

    /// An owned, close-on-exec pidfd for the session's Xorg, readable once Xorg has exited.
    /// It stays valid after the session is torn down.
    pub fn xorg_exit(&self) -> io::Result<OwnedFd> {
        self.xorg_exit.try_clone()
    }

    /// Owned, close-on-exec pidfds of Xorg (the one [`Session::xorg_exit`] hands out), the desktop and
    /// the agent. They stay valid after the session is torn down.
    pub fn pidfds(&self) -> io::Result<Pidfds> {
        let dup = |fd: &Option<OwnedFd>| match fd {
            Some(fd) => fd.try_clone(),
            None => Err(io::Error::other("session not fully launched")),
        };
        Ok(Pidfds {
            xorg: self.xorg_exit.try_clone()?,
            desktop: dup(&self.desktop_exit)?,
            agent: dup(&self.agent_exit)?,
        })
    }

    /// Stops agent, desktop and Xorg in that order, then kills and removes the cgroup if there is one.
    pub fn teardown(mut self) -> io::Result<()> {
        self.stop()
    }

    fn stop(&mut self) -> io::Result<()> {
        for c in [self.agent.take(), self.desktop.take()]
            .iter_mut()
            .flatten()
        {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.xorg = None; // Drop kills and reaps Xorg.
        match self.cg.take() {
            Some(cg) => cg.kill_and_remove(),
            None => Ok(()),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests;
