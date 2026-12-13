//! Launching `jdv-agent.exe` from the service into the console session (ADR-001 §1).

use std::ffi::{OsStr, c_void};
use std::io::{self, ErrorKind};
use std::marker::PhantomData;
use std::mem;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use windows::Win32::Foundation::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
use windows::Win32::System::Console::*;
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::*;
use windows::core::{Error, PCWSTR, PWSTR};

use crate::cmdline;
use crate::console_query::{ConsoleQuery, Win32Console};
use crate::launch_plan::{Flag, Plan, StdHandles, is_absolute};
use crate::probe::{Code, Failure};

/// A process to start as SYSTEM in another session.
#[derive(Debug)]
pub struct Spawn<'a> {
    pub program: &'a Path,
    /// The arguments after the program. Inherited handles keep their values, so the caller names them here.
    pub args: &'a [&'a OsStr],
    /// The session to start in, such as the console's.
    pub session: u32,
    /// The desktop to start on, such as `winsta0\default`.
    pub desktop: &'a str,
    /// The only handles the child inherits: its ends of the pipe to `jdvd`.
    pub pipes: [BorrowedHandle<'a>; 2],
}

/// Starts a process as SYSTEM in a given session on a named desktop, inheriting exactly its pipe handles: two for a
/// [`Spawn`] ([`Launch::launch`]), and three for the agent ([`Launch::agent`]), the third its standard error.
///
/// Wraps [`OpenProcessToken`] and [`DuplicateTokenEx`] on the service's own SYSTEM token, [`SetTokenInformation`]
/// with `TokenSessionId`, [`InitializeProcThreadAttributeList`] and [`UpdateProcThreadAttribute`] with
/// `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, and [`CreateProcessAsUserW`] with a `STARTUPINFOEXW` naming the desktop.
///
/// [`OpenProcessToken`]: windows::Win32::System::Threading::OpenProcessToken
/// [`DuplicateTokenEx`]: windows::Win32::Security::DuplicateTokenEx
/// [`SetTokenInformation`]: windows::Win32::Security::SetTokenInformation
/// [`InitializeProcThreadAttributeList`]: windows::Win32::System::Threading::InitializeProcThreadAttributeList
/// [`UpdateProcThreadAttribute`]: windows::Win32::System::Threading::UpdateProcThreadAttribute
/// [`CreateProcessAsUserW`]: windows::Win32::System::Threading::CreateProcessAsUserW
pub trait Launch {
    /// Starts `spawn` and returns the new process's handle.
    fn launch(&self, spawn: &Spawn<'_>) -> io::Result<OwnedHandle>;

    /// Starts the agent as `plan` says: its application name, command line,
    /// desktop, flags, environment block and current directory, in its session, inheriting only `ends`, the three
    /// open handles `plan.handles` names, the third as its standard error. The child is created suspended: its
    /// session is read (`ProcessIdToSessionId`) before it has run any code, and only one in the plan's is resumed
    /// (`ResumeThread`). A child in another session, one whose session can't be read and one whose resume fails
    /// are ended unresumed (`TerminateProcess`), the first with the error
    /// [`WrongSession`](crate::launch_plan::WrongSession); so is one that `ResumeThread` found not suspended.
    fn agent(&self, plan: &Plan, ends: Ends<'_>) -> io::Result<OwnedHandle>;
}

/// The agent's three pipe ends, borrowed for a launch: its read end, its write end and its standard error, the only
/// handles it inherits.
pub type Ends<'a> = [BorrowedHandle<'a>; 3];

/// Held by one launch at a time: its pipe ends are inheritable only inside it.
static LAUNCHING: Mutex<()> = Mutex::new(());

/// What is refused before any call: `ERROR_INVALID_PARAMETER`.
const INVALID: Code = Code::Win32(ERROR_INVALID_PARAMETER.0);

/// The Win32 launcher. Each error carries a [`Failure`] naming its call, for `downcast`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Win32Launch;
pub use Win32Launch as Win32;

impl Launch for Win32Launch {
    fn launch(&self, spawn: &Spawn<'_>) -> io::Result<OwnedHandle> {
        // A NUL anywhere, or a quote in the program, which no command line can carry.
        let invalid = || fail("CreateProcessAsUserW", INVALID);
        let program = wide(spawn.program.as_os_str());
        let args: Vec<Vec<u16>> = spawn.args.iter().map(|arg| wide(arg)).collect();
        let args: Vec<&[u16]> = args.iter().map(Vec::as_slice).collect();
        let mut line = cmdline::command_line(&program, &args).ok_or_else(invalid)?;
        let program = [&program[..], &[0]].concat();
        if spawn.desktop.contains('\0') {
            return Err(invalid());
        }
        let mut desktop: Vec<u16> = spawn.desktop.encode_utf16().chain([0]).collect();
        let (session, ends) = (Some(spawn.session), spawn.pipes);
        let (desktop, ends) = (&mut desktop, &ends[..]);
        let created = Self::create(session, &program, &mut line, desktop, None, ends, None);
        Ok(created?.0)
    }

    fn agent(&self, plan: &Plan, ends: Ends<'_>) -> io::Result<OwnedHandle> {
        Self::start(Some(plan.session), plan, ends)
    }
}

impl Win32Launch {
    /// [`Launch::agent`], with the token moved into `session`; `None`, the tests', leaves it in the caller's.
    fn start(session: Option<u32>, plan: &Plan, ends: Ends<'_>) -> io::Result<OwnedHandle> {
        let (process, thread, pid) = Self::suspended(session, plan, ends)?;
        // Every path from here but the last line's drops this, which ends the child: an unread session, another
        // session's, a failed resume and a child found not suspended (`check_then_resume`'s errors), and a panic.
        // `process` and `thread` are dropped on each of them too, and `thread` on the last.
        let unresumed = Unresumed(&process);
        // `process` keeps `pid` the child's, which can't have exited by itself: it has run no code.
        let session = Win32Console.session_of(pid);
        plan.check_then_resume(session, || resume(&thread))?;
        // Resumed, in the plan's session: the child is the caller's to end.
        mem::forget(unresumed);
        Ok(process)
    }

    /// The plan's child, created suspended: its process, its primary thread, which has run no code, and its ID.
    /// The caller resumes it or ends it ([`Unresumed`]).
    fn suspended(
        session: Option<u32>,
        plan: &Plan,
        ends: Ends<'_>,
    ) -> io::Result<(OwnedHandle, OwnedHandle, u32)> {
        // `Plan`'s fields are public. A name that isn't absolute would be searched for, and the command
        // line names `plan.handles`, so the child must inherit exactly those. Either is refused before any call.
        let named = ends.map(|end| end.as_raw_handle() as usize) == plan.handles;
        if !named || !is_absolute(&crate::text(&plan.application)) {
            return Err(fail("CreateProcessAsUserW", INVALID));
        }
        let flags = plan.flags.map(|flag| match flag {
            Flag::ExtendedStartupinfoPresent => EXTENDED_STARTUPINFO_PRESENT,
            Flag::CreateNoWindow => CREATE_NO_WINDOW,
            Flag::CreateUnicodeEnvironment => CREATE_UNICODE_ENVIRONMENT,
            Flag::CreateSuspended => CREATE_SUSPENDED,
        });
        // Suspended whatever a plan made by hand says: the session check comes before the child's first code.
        let flags = flags.iter().fold(CREATE_SUSPENDED, |all, &flag| all | flag);
        let (program, block, dir) = (&plan.application, &plan.environment, &plan.current_dir);
        let (std, stderr) = match plan.std_handles {
            StdHandles::ErrorOnly => (STARTF_USESTDHANDLES, Some(ends[2])),
        };
        let home = Some((flags, std, &block[..], &dir[..]));
        let (mut line, mut desktop) = (plan.command_line.clone(), plan.desktop.clone());
        Self::create(
            session,
            program,
            &mut line,
            &mut desktop,
            home,
            &ends,
            stderr,
        )
    }

    /// `CreateProcessAsUserW` as this process's token, moved into `session` unless that is `None`, with a handle
    /// list of exactly `ends`, which are inheritable only inside [`LAUNCHING`]. `home` is the plan's creation flags,
    /// its `STARTUPINFOW` flags (standard input and output are always NULL, and standard error is `stderr`, one of
    /// `ends`, or NULL), environment block and current directory; `None` is the probe's launch, with the three
    /// creation flags, no `STARTUPINFOW` flag and both left as the caller's. A string that doesn't end in a NUL, a
    /// block that doesn't end in two, or a `stderr` not among `ends`, is refused before any call. Returns the new
    /// process, its primary thread and its ID.
    fn create(
        session: Option<u32>,
        program: &[u16],
        command_line: &mut [u16],
        desktop: &mut [u16],
        home: Option<(PROCESS_CREATION_FLAGS, STARTUPINFOW_FLAGS, &[u16], &[u16])>,
        ends: &[BorrowedHandle<'_>],
        stderr: Option<BorrowedHandle<'_>>,
    ) -> io::Result<(OwnedHandle, OwnedHandle, u32)> {
        let (block, dir) = (home.map(|home| home.2), home.map(|home| home.3));
        // The call reads each string up to its NUL and the block up to two, so a plan without them is refused.
        let strings = [program, &*command_line, &*desktop, dir.unwrap_or(&[0])];
        let ended = strings.iter().all(|s| s.ends_with(&[0]));
        let listed = stderr.is_none_or(|e| ends.iter().any(|end| raw(end) == raw(&e)));
        if !ended || !listed || !block.is_none_or(|block| block.ends_with(&[0, 0])) {
            return Err(fail("CreateProcessAsUserW", INVALID));
        }
        let token = session.map_or_else(own_token, primary_token)?;
        let handles: Vec<HANDLE> = ends.iter().map(raw).collect();
        let list = HandleList::new(&handles)?;
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.lpDesktop = PWSTR(desktop.as_mut_ptr());
        // With the plan's `STARTF_USESTDHANDLES` the child's standard handles are this struct's three: input and
        // output left NULL and error the stderr pipe, which the handle list names; never this process's values,
        // which the handle list would leave with no handle behind them (#1790 item 1).
        startup.StartupInfo.dwFlags = home.map_or(STARTUPINFOW_FLAGS(0), |home| home.1);
        startup.StartupInfo.hStdError = stderr.map_or(HANDLE::default(), |e| raw(&e));
        startup.lpAttributeList = list.list();
        // The handle list and the UTF-16 block need the other two, whatever the plan's flags.
        let flags = home.map_or(CREATE_NO_WINDOW, |home| home.0);
        let flags = flags | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;
        let mut info = PROCESS_INFORMATION::default();
        // It guards no data, so a poisoned lock is taken as it is: its holder's `Inheritable` was dropped first.
        let launching = LAUNCHING.lock().unwrap_or_else(PoisonError::into_inner);
        let inheritable = Inheritable::new(&handles)?;
        // SAFETY: `token` is an open handle; `program`, `command_line`, `desktop` and `dir` are UTF-16 buffers
        // ending in a NUL and `block` in two, as checked above, the second and third writable as the call requires;
        // `startup` is a STARTUPINFOEXW whose `cb` says so and whose list names only the pipe handles of `ends`,
        // which it keeps open, its standard error among them or NULL; `info` is written.
        let created = unsafe {
            CreateProcessAsUserW(
                Some(raw(&token)),
                PCWSTR(program.as_ptr()),
                Some(PWSTR(command_line.as_mut_ptr())),
                None,
                None,
                true,
                flags,
                block.map(|block| block.as_ptr().cast()),
                dir.map_or(PCWSTR::null(), |dir| PCWSTR(dir.as_ptr())),
                (&raw const startup).cast(),
                &mut info,
            )
        };
        // Not inheritable again, whatever the call returned, and only then is the lock released; an error or a
        // panic above drops the two in this order too.
        drop(inheritable);
        drop(launching);
        created.map_err(|e| failure("CreateProcessAsUserW", &e))?;
        // SAFETY: the call succeeded, so both handles are new and ours alone.
        let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess.0) };
        // SAFETY: as for the process's.
        let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread.0) };
        Ok((process, thread, info.dwProcessId))
    }
}

/// A child created suspended, whose primary thread has run no code: dropped, it ends the child (`TerminateProcess`).
/// Held from the creation until [`resume`] has worked, it leaves no path out of the launch, an error or a panic
/// included, with a suspended child behind it.
struct Unresumed<'a>(&'a OwnedHandle);

impl Drop for Unresumed<'_> {
    fn drop(&mut self) {
        // It fails for a child that has ended already, which is as good.
        let _ = kill(self.0);
    }
}

/// Lets a suspended child run (`ResumeThread` on its primary thread): the suspend count the call found, which is 1
/// after the creation, and 0 for a thread that was not suspended.
fn resume(thread: &OwnedHandle) -> io::Result<u32> {
    // SAFETY: `thread` is an open handle, borrowed for the call.
    match unsafe { ResumeThread(raw(thread)) } {
        // `(DWORD) -1` is the call's failure.
        u32::MAX => Err(failure("ResumeThread", &Error::from_thread())),
        count => Ok(count),
    }
}

/// The service's own token, duplicated as a primary token.
fn own_token() -> io::Result<OwnedHandle> {
    let mut own = HANDLE::default();
    // SAFETY: GetCurrentProcess's pseudo handle needs no closing; `own` is a live HANDLE the call writes.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut own) }
        .map_err(|e| failure("OpenProcessToken", &e))?;
    // SAFETY: the call succeeded, so `own` is a new handle with no other owner; it is closed on every return.
    let own = unsafe { OwnedHandle::from_raw_handle(own.0) };
    let access = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY;
    let access = access | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID;
    let (level, kind, mut new) = (SecurityImpersonation, TokenPrimary, HANDLE::default());
    // SAFETY: `own` is an open token with TOKEN_DUPLICATE; `new` is a live HANDLE the call writes.
    unsafe { DuplicateTokenEx(raw(&own), access, None, level, kind, &mut new) }
        .map_err(|e| failure("DuplicateTokenEx", &e))?;
    // SAFETY: as for `own`.
    Ok(unsafe { OwnedHandle::from_raw_handle(new.0) })
}

/// [`own_token`]'s, moved into `session`.
fn primary_token(session: u32) -> io::Result<OwnedHandle> {
    let new = own_token()?;
    let (value, size) = ((&raw const session).cast(), size_of::<u32>() as u32);
    // SAFETY: `new` is open with TOKEN_ADJUST_SESSIONID; the call reads `size` bytes of `session`, a live u32.
    unsafe { SetTokenInformation(raw(&new), TokenSessionId, value, size) }
        .map_err(|e| failure("SetTokenInformation", &e))?;
    Ok(new)
}

/// A `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` naming `handles`, which outlive it; deleted on drop. Its storage is
/// pointer-aligned, and its heap address doesn't move with the struct.
struct HandleList<'a>(Vec<usize>, PhantomData<&'a [HANDLE]>);

impl<'a> HandleList<'a> {
    fn new(handles: &'a [HANDLE]) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: a size query, with no list; `size` is a live usize the call writes. It fails as expected with
        // ERROR_INSUFFICIENT_BUFFER; a zero size means it failed for another reason.
        let query = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size) };
        if size == 0 {
            let code = query.err().map_or(Code::Unsupported, |e| code_of(&e));
            return Err(fail("InitializeProcThreadAttributeList", code));
        }
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = LPPROC_THREAD_ATTRIBUTE_LIST(storage.as_mut_ptr().cast());
        // SAFETY: `list` points to at least `size` writable, pointer-aligned bytes, as the query asked.
        unsafe { InitializeProcThreadAttributeList(Some(list), 1, None, &mut size) }
            .map_err(|e| failure("InitializeProcThreadAttributeList", &e))?;
        // Initialised: dropping `this` deletes it on every path from here.
        let this = Self(storage, PhantomData);
        let (bytes, value) = (size_of_val(handles), Some(handles.as_ptr().cast()));
        let attribute = PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize;
        // SAFETY: the list is initialised for one attribute; `value` points to `bytes` bytes of HANDLEs borrowed for
        // 'a, so they outlive the list, as the call requires.
        unsafe { UpdateProcThreadAttribute(this.list(), 0, attribute, value, bytes, None, None) }
            .map_err(|e| failure("UpdateProcThreadAttribute", &e))?;
        Ok(this)
    }

    fn list(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        LPPROC_THREAD_ATTRIBUTE_LIST(self.0.as_ptr().cast_mut().cast())
    }
}

impl Drop for HandleList<'_> {
    fn drop(&mut self) {
        // SAFETY: the list was initialised in `new` and is deleted once, here.
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}

/// `HANDLE_FLAG_INHERIT` set on the first `set` of `handles`, cleared again on drop.
struct Inheritable<'a> {
    handles: &'a [HANDLE],
    set: usize,
}

impl<'a> Inheritable<'a> {
    fn new(handles: &'a [HANDLE]) -> io::Result<Self> {
        let mut this = Self { handles, set: 0 };
        for &handle in handles {
            // SAFETY: `handle` is open for the borrow 'a; the call changes only its inherit flag.
            unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }
                .map_err(|e| failure("SetHandleInformation", &e))?;
            this.set += 1;
        }
        Ok(this)
    }
}

impl Drop for Inheritable<'_> {
    fn drop(&mut self) {
        for &handle in &self.handles[..self.set] {
            // SAFETY: as in `new`. A failure, ignored, leaves it inheritable by a spawn without a handle list.
            let _ = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)) };
        }
    }
}

/// The highest handle value [`inheritable_pipes`] looks at. A draft, checked by `SELFTEST launch`'s count of 3: a
/// value is a multiple of 4 and in practice stays below four times the most handles its process, or the parent it
/// was inherited from, held at once, which Microsoft doesn't document.
const HIGHEST: usize = 1 << 20;

/// Whether `handle` is open in this process and inheritable.
fn is_inheritable(handle: HANDLE) -> bool {
    let mut flags = 0;
    // SAFETY: the call only reads this value's handle table entry; `flags` is a live u32 it writes.
    let open = unsafe { GetHandleInformation(handle, &mut flags) }.is_ok();
    open && flags & HANDLE_FLAG_INHERIT.0 != 0
}

/// How many inheritable pipes (anonymous or named, or sockets) this process holds: in a launched child, its three ends
/// and any that leaked into it. Other inheritable handles aren't counted, since a process may open some of
/// its own as it starts, such as its console's. Call it before a thread blocks reading a pipe, which `GetFileType`
/// on that pipe would wait behind.
pub fn inheritable_pipes() -> usize {
    // SAFETY: the call only queries the handle, and fails for one that has closed meanwhile.
    let pipe = |handle| is_inheritable(handle) && unsafe { GetFileType(handle) } == FILE_TYPE_PIPE;
    let handles = (4..=HIGHEST).step_by(4).map(|v| HANDLE(v as *mut c_void));
    handles.filter(|&handle| pipe(handle)).count()
}

/// Set by the first successful [`inherited`].
static TAKEN: AtomicBool = AtomicBool::new(false);

/// Takes ownership of the two pipe ends a child was started with, named by their values in its argv. It succeeds
/// once per process, and refuses equal values, a value `GetHandleInformation` rejects, one whose `GetFileType` isn't
/// a pipe, and the `GetStdHandle` values, which std owns already, so no handle gets two owners.
pub fn inherited(read: usize, write: usize) -> io::Result<[OwnedHandle; 2]> {
    let refuse = |why| Err(io::Error::new(ErrorKind::InvalidInput, why));
    if read == write {
        return refuse("the two pipe handles are equal");
    }
    for value in [read, write] {
        let handle = HANDLE(value as *mut c_void);
        let mut flags = 0;
        // SAFETY: the call only reads this value's handle table entry; `flags` is a live u32 it writes.
        unsafe { GetHandleInformation(handle, &mut flags) }
            .map_err(|e| failure("GetHandleInformation", &e))?;
        // SAFETY: `handle` was just found open in this process; the call only queries it.
        if unsafe { GetFileType(handle) } != FILE_TYPE_PIPE {
            return refuse("an inherited handle isn't a pipe");
        }
        for std in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            // SAFETY: the call takes no pointer and only reads the process's standard handle slots.
            if unsafe { GetStdHandle(std) }.is_ok_and(|h| h == handle) {
                return refuse("an inherited handle is a standard handle");
            }
        }
    }
    if TAKEN.swap(true, Ordering::SeqCst) {
        let taken = "the inherited handles were taken already";
        return Err(io::Error::new(ErrorKind::AlreadyExists, taken));
    }
    // SAFETY: both values are open pipe handles of this process, distinct and not standard handles, and TAKEN lets
    // this happen once per process, so each gets exactly one owner.
    Ok([read, write].map(|value| unsafe { OwnedHandle::from_raw_handle(value as RawHandle) }))
}

/// Waits up to `bound` for `process` to exit (`WaitForSingleObject`): its exit code (`GetExitCodeProcess`), or
/// `None` if it is still running.
pub fn wait(process: &OwnedHandle, bound: Duration) -> io::Result<Option<u32>> {
    // Below INFINITE, so a long bound still ends.
    let ms = bound.as_millis().min(u128::from(INFINITE - 1)) as u32;
    // SAFETY: `process` is an open handle, borrowed for the call.
    match unsafe { WaitForSingleObject(raw(process), ms) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => return Ok(None),
        _ => return Err(failure("WaitForSingleObject", &Error::from_thread())),
    }
    let mut code = 0;
    // SAFETY: `process` is open, and `code` is a live u32 the call writes.
    unsafe { GetExitCodeProcess(raw(process), &mut code) }
        .map_err(|e| failure("GetExitCodeProcess", &e))?;
    Ok(Some(code))
}

/// Ends `process` with exit code 1 (`TerminateProcess`).
pub fn kill(process: &OwnedHandle) -> io::Result<()> {
    // SAFETY: `process` is an open handle, borrowed for the call.
    unsafe { TerminateProcess(raw(process), 1) }.map_err(|e| failure("TerminateProcess", &e))
}

/// The `windows` crate's view of a handle std owns, valid while `owned` is borrowed.
fn raw(owned: &impl AsRawHandle) -> HANDLE {
    HANDLE(owned.as_raw_handle())
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().collect()
}

/// The system directory (`GetSystemDirectoryW`), such as `C:\Windows\system32`: the `system_dir` of
/// [`launch_plan::Host`](crate::launch_plan::Host), and where `sas` loads its library from.
pub fn system_directory() -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 260];
    loop {
        // SAFETY: `buffer` is a live, writable slice whose length the wrapper passes.
        match unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize {
            0 => return Err(failure("GetSystemDirectoryW", &Error::from_thread())),
            // Too small: the size needed, its NUL included.
            n if n >= buffer.len() => buffer.resize(n, 0),
            n => return Ok(std::ffi::OsString::from_wide(&buffer[..n]).into()),
        }
    }
}

/// A failed call's Win32 code when it has one, otherwise its HRESULT.
pub(crate) fn code_of(error: &Error) -> Code {
    WIN32_ERROR::from_error(error).map_or(Code::Hresult(error.code().0), |code| Code::Win32(code.0))
}

pub(crate) fn failure(call: &'static str, error: &Error) -> io::Error {
    fail(call, code_of(error))
}

/// An `io::Error` carrying the [`Failure`], of std's kind for a Win32 code.
pub(crate) fn fail(call: &'static str, code: Code) -> io::Error {
    let kind = match code {
        Code::Win32(code) => io::Error::from_raw_os_error(code.cast_signed()).kind(),
        Code::Hresult(_) | Code::Unsupported => ErrorKind::Other,
    };
    io::Error::new(kind, Failure { call, code })
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{self, ErrorKind, Read, Write};
    use std::os::windows::io::{AsHandle, AsRawHandle, IntoRawHandle};
    use std::time::Duration;
    use std::{env, process, thread};

    use super::{Ends, Inheritable, OwnedHandle, Unresumed, Win32Launch, is_inheritable, raw};
    use crate::console_query::{ConsoleQuery, Win32Console};
    use crate::desktop::{self, Desktop};
    use crate::launch_plan::{self, Flag, Host, Pipes, Plan, WrongSession};

    /// libtest's arguments to run `child` alone; the plan's own follow `--`, as filters that match nothing.
    const CHILD: &str = " launch::tests::child --exact --ignored -- --read";

    /// Launches this binary's `child` as the agent, with this process's own token: a plan for three new pipes in
    /// this session, on this thread's desktop, changed by `edit`. No end may be inheritable once the launch is
    /// over, failed or not. Returns the child's exit code, what it wrote, the plan, and what it wrote to stderr.
    fn launch(edit: impl FnOnce(&mut Plan)) -> io::Result<(u32, String, Plan, String)> {
        launch_by(edit, |plan, ends| Win32Launch::start(None, plan, ends))
    }

    /// [`launch`], with the launch itself left to `start`.
    fn launch_by(
        edit: impl FnOnce(&mut Plan),
        start: impl FnOnce(&Plan, Ends<'_>) -> io::Result<OwnedHandle>,
    ) -> io::Result<(u32, String, Plan, String)> {
        let (their_read, _ours) = io::pipe()?;
        let (mut ours, their_write) = io::pipe()?;
        let (mut errors, their_stderr) = io::pipe()?;
        let value = |end: &dyn AsRawHandle| end.as_raw_handle() as usize;
        let (read, write, stderr) = (
            value(&their_read),
            value(&their_write),
            value(&their_stderr),
        );
        let (exe, session) = (env::current_exe()?, Win32Console.session_of(process::id())?);
        let system_dir = format!(r"{}\system32", env::var("SystemRoot").unwrap());
        let pipes = Pipes {
            read,
            write,
            stderr,
        };
        let vars = env::vars().collect();
        let host = Host { vars, system_dir };
        let mut plan =
            launch_plan::plan(exe.to_str().unwrap(), pipes, session, &host, "", None).unwrap();
        let line = String::from_utf16(&plan.command_line).unwrap();
        plan.command_line = line.replacen(" --read", CHILD, 1).encode_utf16().collect();
        let desktop = desktop::Win32Desktop.thread_name()?;
        plan.desktop = desktop.encode_utf16().chain([0]).collect();
        edit(&mut plan);
        let pipes = [
            their_read.as_handle(),
            their_write.as_handle(),
            their_stderr.as_handle(),
        ];
        let launched = start(&plan, pipes);
        assert_eq!(pipes.map(|pipe| is_inheritable(raw(&pipe))), [false; 3]);
        // Without our copies of its ends, the child's exit ends the reads.
        drop((their_read, their_write, their_stderr));
        let (process, mut written, mut said) = (launched?, String::new(), String::new());
        // Its few variables fit the pipe's buffer, so it exits unread; one ended at the bound ends the read too.
        let exit = super::wait(&process, Duration::from_secs(30))?;
        let exit = exit.ok_or_else(|| super::kill(&process));
        ours.read_to_string(&mut written)?;
        errors.read_to_string(&mut said)?;
        Ok((exit.expect("the child exits"), written, plan, said))
    }

    /// The launched child, not a test: it writes its environment to its write end and [`STDERR`] to its standard
    /// error, and exits with its count of inheritable pipes, plus 100 for each standard input or output handle that
    /// isn't its own. Run without the plan's arguments, it does nothing.
    #[test]
    #[ignore = "the launch tests' child process"]
    fn child() {
        let args: Vec<String> = env::args().collect();
        let value = |name: &str| {
            let at = args.iter().position(|arg| arg == name)?;
            args.get(at + 1)?.parse::<usize>().ok()
        };
        let (Some(read), Some(write)) = (value("--read"), value("--write")) else {
            return;
        };
        let count = super::inheritable_pipes() + 100 * foreign_standard_handles();
        let [_read, write] = super::inherited(read, write).unwrap();
        let vars: String = env::vars().map(|(k, v)| format!("{k}={v}\n")).collect();
        File::from(write).write_all(vars.as_bytes()).unwrap();
        // Not `eprint!`, which the test harness captures and `process::exit` would then drop.
        let mut stderr = io::stderr();
        stderr.write_all(STDERR.as_bytes()).unwrap();
        stderr.flush().unwrap();
        process::exit(count as i32);
    }

    /// What the child writes to its standard error.
    const STDERR: &str = "the child's stderr\n";

    /// How many of this process's standard input and output handles are neither absent (NULL) nor a console's,
    /// which is a character device: a pipe or a file of its parent's, or a value with no handle behind it.
    fn foreign_standard_handles() -> usize {
        use windows::Win32::Storage::FileSystem::{FILE_TYPE_CHAR, GetFileType};
        use windows::Win32::System::Console::*;
        let slots = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE];
        // SAFETY: the call takes no pointer and only reads the process's standard handle slots.
        let handles = slots.map(|slot| unsafe { GetStdHandle(slot) }.unwrap_or_default());
        // SAFETY: the call only queries the value's handle table entry, and fails for one that isn't open.
        let foreign = |handle| unsafe { GetFileType(handle) } != FILE_TYPE_CHAR;
        let present = handles.into_iter().filter(|handle| !handle.0.is_null());
        present.filter(|&handle| foreign(handle)).count()
    }

    #[test]
    fn the_childs_stderr_is_its_pipe_and_it_has_no_other_standard_handle_of_its_parents() {
        // The plan's launch gives it NULL input and output, whatever this test's own are (under cargo, pipes): an
        // exit code of 100 or more would count one that is neither absent nor the child's own console's.
        let (exit, _, _, said) = launch(|_| ()).unwrap();
        assert_eq!((exit, said.as_str()), (3, STDERR));
    }

    #[test]
    fn a_child_inherits_exactly_three_handles() {
        // A fourth inheritable pipe in this process, which the handle list keeps from the child.
        let (decoy, _write) = io::pipe().unwrap();
        let decoy = [raw(&decoy)];
        let _inheritable = Inheritable::new(&decoy).unwrap();
        assert_eq!(launch(|_| ()).unwrap().0, 3);
    }

    #[test]
    fn the_child_sees_only_the_allow_listed_environment() {
        let (_, written, plan, _) = launch(|_| ()).unwrap();
        let block = String::from_utf16(&plan.environment).unwrap();
        let planned: Vec<&str> = block.split('\0').filter(|var| !var.is_empty()).collect();
        assert_eq!(written.lines().collect::<Vec<_>>(), planned);
        assert!(env::vars().count() > planned.len(), "this process has more");
    }

    #[test]
    fn no_handle_stays_inheritable_after_a_launch() {
        // `launch` checks both ends, after a launch that worked and after one that failed.
        launch(|_| ()).unwrap();
        let end = |name: &mut Vec<u16>| name.insert(name.len() - 1, u16::from(b'x'));
        let missing = launch(|plan| end(&mut plan.application));
        assert_eq!(missing.unwrap_err().kind(), ErrorKind::NotFound);
    }

    #[test]
    fn a_plan_made_by_hand_is_refused_before_any_call() {
        // A name that would be searched for, a string without its NUL, and handles that aren't the ends.
        let edits: [fn(&mut Plan); 3] = [
            |plan| plan.application[1] = u16::from(b'x'),
            |plan| plan.desktop.truncate(1),
            |plan| plan.handles.swap(0, 1),
        ];
        for edit in edits {
            assert_eq!(launch(edit).unwrap_err().kind(), ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn two_launches_at_once_do_not_leak_each_others_handles() {
        let both = [(); 2].map(|()| thread::spawn(|| launch(|_| ()).unwrap().0));
        assert_eq!(both.map(|child| child.join().unwrap()), [3, 3]);
    }

    #[test]
    fn a_child_in_another_session_is_the_wrong_session_failure() {
        let session = Win32Console.session_of(process::id()).unwrap();
        let error = launch(|plan| plan.session += 1).unwrap_err();
        let wrong = error.get_ref().and_then(|e| e.downcast_ref());
        assert_eq!(wrong, Some(&WrongSession(session)));
    }

    #[test]
    fn a_suspended_child_that_is_never_resumed_is_ended_having_run_no_code() {
        // What every failed path of `start` does after the creation: the guard is dropped, the child unresumed.
        // Even a plan made by hand without the flag is created suspended.
        let (exit, written, _, _) = launch_by(
            |plan| plan.flags[3] = Flag::CreateNoWindow,
            |plan, ends| {
                let (process, _thread, _pid) = Win32Launch::suspended(None, plan, ends)?;
                // Suspended: running, it would have written its environment and exited by now.
                assert_eq!(super::wait(&process, Duration::from_secs(2))?, None);
                drop(Unresumed(&process));
                Ok(process)
            },
        )
        .unwrap();
        // `TerminateProcess`'s exit code, not the child's own count of 3, and none of its environment written.
        assert_eq!((exit, written.as_str()), (1, ""));
    }

    #[test]
    fn the_system_directory_is_absolute_and_holds_kernel32() {
        let system = super::system_directory().unwrap();
        // As `Host::system_dir` takes it: a string, which `launch_plan` judges absolute.
        assert!(launch_plan::is_absolute(system.to_str().unwrap()));
        assert!(system.join("kernel32.dll").is_file(), "{system:?}");
    }

    #[test]
    fn inherited_takes_two_distinct_pipe_ends_once() {
        let kind =
            |values: (usize, usize)| super::inherited(values.0, values.1).unwrap_err().kind();
        let (read, write) = io::pipe().unwrap();
        let (read, write) = (
            read.into_raw_handle() as usize,
            write.into_raw_handle() as usize,
        );
        assert_eq!(kind((read, read)), ErrorKind::InvalidInput);
        // Whatever the test's stdout is (a pipe, a console or none), it is refused.
        assert!(super::inherited(read, io::stdout().as_raw_handle() as usize).is_err());
        let taken = super::inherited(read, write).unwrap();
        assert_eq!(kind((read, write)), ErrorKind::AlreadyExists);
        drop(taken);
    }
}
