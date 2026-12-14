//! Run-as-user spawn primitive.
//!
//! jdvd is root and multithreaded, so after `fork()` nothing may allocate or take locks. Everything is
//! therefore resolved in the parent (supplementary groups, the cgroup directory and its `cgroup.procs`
//! fd, the environment). `pre_exec` only does, in order: empty the signal mask (children inherit it, and
//! the session worker blocks three signals), write to the cgroup fd, `setsid`, `setgroups`, `setgid`,
//! `setuid`, `umask(022)` and `chdir` to the user's home (else `/`), then marks fds 3.. close-on-exec;
//! any failure aborts the spawn (fail closed).
//!
//! `close_range(3, ~0, CLOSE_RANGE_CLOEXEC)` is used rather than a plain close so the standard library's
//! own exec-error pipe (also in that range) still reports a failed `exec`; every other descriptor,
//! including ones PAM or NSS opened without CLOEXEC, is gone at `exec` (spec/local-channel.md §1).

use std::ffi::{CStr, CString, c_char, c_int, c_long, c_uint, c_void};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const PATH_VALUE: &str = "/usr/local/bin:/usr/bin:/bin";
const LANG_VALUE: &str = "C.UTF-8";
const SYS_CLOSE_RANGE: c_long = 436;
const CLOSE_RANGE_CLOEXEC: c_uint = 4;

unsafe extern "C" {
    fn getgrouplist(
        user: *const c_char,
        group: c_uint,
        groups: *mut c_uint,
        n: *mut c_int,
    ) -> c_int;
    #[cfg(test)]
    fn getuid() -> c_uint;
    fn getpwnam_r(
        name: *const c_char,
        pwd: *mut Passwd,
        buf: *mut c_char,
        buflen: usize,
        result: *mut *mut Passwd,
    ) -> c_int;
    fn setsid() -> c_int;
    fn setgroups(n: usize, list: *const c_uint) -> c_int;
    fn setgid(gid: c_uint) -> c_int;
    fn setuid(uid: c_uint) -> c_int;
    fn write(fd: c_int, buf: *const c_void, n: usize) -> isize;
    fn syscall(num: c_long, ...) -> c_long;
    fn sigprocmask(how: c_int, set: *const SigSet, old: *mut SigSet) -> c_int;
    fn umask(mask: c_uint) -> c_uint;
    fn chdir(path: *const c_char) -> c_int;
}

/// glibc's `sigset_t`; all zeros is the empty set.
#[repr(C)]
struct SigSet([u64; 16]);

const SIG_SETMASK: c_int = 2;

/// Unblocks every signal. Called first in `pre_exec`: std's `Command` children inherit the caller's mask,
/// and the session worker blocks SIGTERM, SIGHUP and SIGINT for its signalfd.
fn reset_signal_mask() -> io::Result<()> {
    let empty = SigSet([0; 16]);
    // SAFETY: sigprocmask is async-signal-safe (one syscall, no allocation or lock), so it may run
    // between fork and exec; `empty` is a valid sigset_t and no old mask is asked for.
    if unsafe { sigprocmask(SIG_SETMASK, &empty, std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sets umask 022, the unit's value, and enters `home`, else `/`; fails only if both `chdir`s fail.
/// Called in `pre_exec` after `setuid`, so the home is entered as the user.
fn enter_home(home: &CStr) -> io::Result<()> {
    // SAFETY: umask and chdir are async-signal-safe (one syscall each, no allocation or lock), so they
    // may run between fork and exec; `home` and `c"/"` are NUL-terminated and outlive the calls.
    unsafe {
        umask(0o022);
        if chdir(home.as_ptr()) != 0 && chdir(c"/".as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// glibc `struct passwd` (Linux).
#[repr(C)]
struct Passwd {
    pw_name: *mut c_char,
    pw_passwd: *mut c_char,
    pw_uid: c_uint,
    pw_gid: c_uint,
    pw_gecos: *mut c_char,
    pw_dir: *mut c_char,
    pw_shell: *mut c_char,
}

const ERANGE: c_int = 34;

/// What to run and as whom. Every value is resolved by the caller (jdvd) before the spawn.
#[derive(Clone)]
pub struct SpawnSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub user: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    pub display: String,
    pub xauthority: String,
    pub xdg_runtime_dir: String,
    pub rust_log: Option<String>,
    /// The login (PAM) environment for Xorg, `setxkbmap` and the desktop; empty for
    /// the agent, which gets local-channel §1's list only.
    pub login_env: Vec<(String, String)>,
}

/// Names a login environment never overrides.
const KEEP: [&str; 7] = [
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
];

impl SpawnSpec {
    /// Resolves `name` through `getpwnam_r` into `user`, `uid`, `gid`, `home` and `shell`; the other
    /// fields are left empty for the caller. Call in the parent, before any fork.
    pub fn for_user(name: &str) -> io::Result<SpawnSpec> {
        let cname = CString::new(name).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut cap = 1024usize;
        loop {
            let mut buf = vec![0 as c_char; cap];
            let mut pwd = Passwd {
                pw_name: std::ptr::null_mut(),
                pw_passwd: std::ptr::null_mut(),
                pw_uid: 0,
                pw_gid: 0,
                pw_gecos: std::ptr::null_mut(),
                pw_dir: std::ptr::null_mut(),
                pw_shell: std::ptr::null_mut(),
            };
            let mut result: *mut Passwd = std::ptr::null_mut();
            // SAFETY: `cname` is NUL-terminated; `pwd` and `result` are valid out-pointers; `buf` holds
            // `cap` bytes.
            let r =
                unsafe { getpwnam_r(cname.as_ptr(), &mut pwd, buf.as_mut_ptr(), cap, &mut result) };
            if r == ERANGE && cap < (1 << 20) {
                cap *= 2;
                continue;
            }
            match r {
                0 => {}
                // ENOENT, ESRCH, EBADF, EPERM: glibc's "no such user" codes.
                1 | 2 | 3 | 9 => return Err(io::ErrorKind::NotFound.into()),
                _ => return Err(io::Error::from_raw_os_error(r)),
            }
            if result.is_null() {
                return Err(io::ErrorKind::NotFound.into());
            }
            let text = |p: *mut c_char| {
                if p.is_null() {
                    String::new()
                } else {
                    // SAFETY: on success glibc points these at NUL-terminated strings inside `buf`,
                    // which is still alive.
                    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
                }
            };
            return Ok(SpawnSpec {
                program: PathBuf::new(),
                args: Vec::new(),
                user: text(pwd.pw_name),
                uid: pwd.pw_uid,
                gid: pwd.pw_gid,
                home: text(pwd.pw_dir),
                shell: text(pwd.pw_shell),
                display: String::new(),
                xauthority: String::new(),
                xdg_runtime_dir: String::new(),
                rust_log: None,
                login_env: Vec::new(),
            });
        }
    }

    /// spec/local-channel.md §1's list in its order. A non-empty `login_env` replaces `PATH` and `LANG`,
    /// never overrides the names in [`KEEP`], and adds its other entries after the list, in its order,
    /// keeping the first of a repeated name only.
    pub fn env(&self) -> Vec<(String, String)> {
        let login = |name: &str| {
            self.login_env
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        let mut v: Vec<(String, String)> = [
            ("HOME", self.home.as_str()),
            ("USER", &self.user),
            ("LOGNAME", &self.user),
            ("SHELL", &self.shell),
            ("PATH", login("PATH").unwrap_or(PATH_VALUE)),
            ("LANG", login("LANG").unwrap_or(LANG_VALUE)),
            ("DISPLAY", &self.display),
            ("XAUTHORITY", &self.xauthority),
            ("XDG_RUNTIME_DIR", &self.xdg_runtime_dir),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        if let Some(r) = &self.rust_log {
            v.push(("RUST_LOG".into(), r.clone()));
        }
        for (k, val) in &self.login_env {
            if !KEEP.contains(&k.as_str()) && !v.iter().any(|(have, _)| have == k) {
                v.push((k.clone(), val.clone()));
            }
        }
        v
    }
}

/// Primary group first, then the user's supplementary groups, as `getgrouplist` reports them.
pub fn resolve_groups(user: &str, gid: u32) -> io::Result<Vec<u32>> {
    let name = CString::new(user).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut cap: c_int = 32;
    loop {
        let mut buf = vec![0 as c_uint; cap as usize];
        let mut n = cap;
        // SAFETY: `name` is NUL-terminated; `buf` holds `n` entries and `n` is a valid out-pointer.
        let r = unsafe { getgrouplist(name.as_ptr(), gid, buf.as_mut_ptr(), &mut n) };
        if r >= 0 {
            buf.truncate(n as usize);
            return Ok(buf);
        }
        if n <= cap || cap > 65536 {
            return Err(io::Error::other("getgrouplist failed"));
        }
        cap = n;
    }
}

/// A per-session cgroup v2 directory, `session-<id>`, created by the parent.
pub struct Cgroup {
    dir: PathBuf,
}

impl Cgroup {
    /// Creates `session-<id>` under jdvd's own cgroup (read from `/proc/self/cgroup`).
    pub fn create_under_self(id: &str) -> io::Result<Self> {
        let own = fs::read_to_string("/proc/self/cgroup")?;
        let rel = own
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .ok_or_else(|| io::Error::other("no cgroup v2 entry"))?;
        Self::create(
            &Path::new(CGROUP_ROOT).join(rel.trim_start_matches('/')),
            id,
        )
    }

    /// Creates `<parent>/session-<id>`. `id` must be `[A-Za-z0-9_-]+` so it cannot escape `parent`.
    pub fn create(parent: &Path, id: &str) -> io::Result<Self> {
        if id.is_empty()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let dir = parent.join(format!("session-{id}"));
        fs::create_dir(&dir)?;
        Ok(Self { dir })
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Kills every process in the cgroup (a `setsid` can't escape it) and removes the directory.
    pub fn kill_and_remove(self) -> io::Result<()> {
        fs::write(self.dir.join("cgroup.kill"), "1")?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match fs::remove_dir(&self.dir) {
                Ok(()) => return Ok(()),
                Err(e) if Instant::now() >= deadline => return Err(e),
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}

/// Spawns `spec` as its user, inside `cg` if given, else in the caller's own cgroup (a logind session's
/// scope). fds 0–2 of the child are `stdio`; all others are closed at exec.
pub fn spawn_as_user(
    spec: &SpawnSpec,
    cg: Option<&Cgroup>,
    stdio: [OwnedFd; 3],
) -> io::Result<Child> {
    let groups = resolve_groups(&spec.user, spec.gid)?;
    let procs: Option<File> = match cg {
        Some(cg) => Some(
            OpenOptions::new()
                .write(true)
                .open(cg.path().join("cgroup.procs"))?,
        ),
        None => None,
    };
    let procs_fd: Option<RawFd> = procs.as_ref().map(|f| f.as_raw_fd());
    let (uid, gid) = (spec.uid, spec.gid);
    // A home holding a NUL can't be entered; `/` is the fallback either way.
    let home = CString::new(spec.home.as_str()).unwrap_or_else(|_| c"/".to_owned());
    let [i, o, e] = stdio;
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args).env_clear().envs(spec.env());
    cmd.stdin(Stdio::from(i))
        .stdout(Stdio::from(o))
        .stderr(Stdio::from(e));
    // SAFETY: the closure runs between fork and exec and calls only async-signal-safe syscalls
    // (sigprocmask, write, setsid, setgroups, setgid, setuid, umask, chdir, close_range) on data captured
    // by value (an fd, ids, the pre-resolved group list and home); it does not allocate or lock.
    unsafe {
        cmd.pre_exec(move || {
            reset_signal_mask()?;
            // "0" moves the calling process into the cgroup.
            if let Some(fd) = procs_fd
                && write(fd, b"0".as_ptr().cast(), 1) != 1
            {
                return Err(io::Error::last_os_error());
            }
            if setsid() < 0
                || setgroups(groups.len(), groups.as_ptr()) != 0
                || setgid(gid) != 0
                || setuid(uid) != 0
            {
                return Err(io::Error::last_os_error());
            }
            enter_home(&home)?;
            if syscall(
                SYS_CLOSE_RANGE,
                3 as c_uint,
                !0 as c_uint,
                CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn();
    drop(procs);
    child
}

#[cfg(test)]
mod tests;
