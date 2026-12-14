//! The agents and the system's tools.
//!
//! [`stop_agents`] finds each `jdv-agent.exe` process whose full image path, read from the process itself, is the
//! install directory's agent; a name alone never matches, and a same-named process that has gone, refuses query
//! access or whose image can't be read is passed over (#1542). It waits up to 10 s for them to exit
//! and ends the rest, with `SeDebugPrivilege` enabled just around opening each for termination: Administrators get
//! only read and execute on a SYSTEM-made agent.
//! [`run`] runs a system tool (`curl.exe`, `pnputil.exe`) by absolute path. The child gets no stdin and inherits only
//! duplicates of this process's stdout and stderr (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`). Each failure is a named
//! [`SystemError`] carrying the call and its code, as `spec/win32-contract.md` lists them.

use std::time::{Duration, Instant};

use windows::Win32::Foundation::*;
use windows::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_DEBUG_NAME,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE, STD_OUTPUT_HANDLE,
};
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::*;
use windows::core::{Owned, PCWSTR, PWSTR};

use crate::names::AGENT_EXIT_WAIT;
use crate::system::{SysResult, SystemError, is_agent};

/// The agent's file name.
const AGENT: &str = "jdv-agent.exe";
/// How long an ended agent may take to go, and the cap on curl, whose own `--max-time` is 120 s.
const ENDED_WAIT: Duration = Duration::from_secs(5);
const CURL_WAIT: Duration = Duration::from_secs(180);

#[rustfmt::skip]
fn failed(call: &str, code: u32) -> SystemError {
    let what = match code { 5 => "access denied", 87 => "invalid parameter", 122 => "the buffer is too small", _ => "error" };
    SystemError(format!("{call}: {what} ({code})"))
}

fn code(e: &windows::core::Error) -> u32 {
    WIN32_ERROR::from_error(e).map_or(e.code().0.cast_unsigned(), |c| c.0)
}

fn named(call: &str) -> impl Fn(windows::core::Error) -> SystemError + '_ {
    move |e| failed(call, code(&e))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Whether the process (or any waitable handle) signals within `limit`.
fn exits(handle: HANDLE, limit: Duration) -> bool {
    let ms = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX - 1);
    // SAFETY: the handle is open with SYNCHRONIZE; the call only waits on it.
    unsafe { WaitForSingleObject(handle, ms) == WAIT_OBJECT_0 }
}

/// What [`stop_agents`] did: how many agents exited by themselves, and how many it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[rustfmt::skip]
pub struct AgentsStopped { pub exited: usize, pub ended: usize }

/// Waits up to 10 s for the install directory's agents to exit, then ends the rest and waits for them to go.
#[rustfmt::skip]
pub fn stop_agents(install_dir: &str) -> SysResult<AgentsStopped> {
    let want = format!(r"{}\{AGENT}", install_dir.trim_end_matches('\\'));
    let agents = agents(&want)?;
    let (deadline, mut ended) = (Instant::now() + AGENT_EXIT_WAIT, 0);
    for (pid, handle) in &agents {
        if exits(**handle, deadline.saturating_duration_since(Instant::now())) { continue; }
        // The open handle keeps the process object, so `pid` still names the same process.
        let debug = Debug::enable()?;
        // SAFETY: no handle is inherited; the access is the one right TerminateProcess needs.
        let terminate = unsafe { OpenProcess(PROCESS_TERMINATE, false, *pid) }.map_err(named("OpenProcess(PROCESS_TERMINATE)"));
        drop(debug);
        let terminate = terminate?;
        // SAFETY: the call succeeded, so the handle is ours to close once, on drop.
        let terminate = unsafe { Owned::new(terminate) };
        // SAFETY: the handle is open with PROCESS_TERMINATE. An agent that exited meanwhile fails it, so it's
        // judged by the wait below.
        let _ = unsafe { TerminateProcess(*terminate, 1) };
        if !exits(**handle, ENDED_WAIT) {
            return Err(SystemError(format!("TerminateProcess: {want} (process {pid}) still running")));
        }
        ended += 1;
    }
    Ok(AgentsStopped { exited: agents.len() - ended, ended })
}

/// `SeDebugPrivilege` enabled on the process token until drop, which restores the earlier state (#1542 item 1). The
/// full-path match is the guard on what it opens. Without the privilege the call succeeds and changes nothing (1300),
/// and the open that follows names the denial.
struct Debug {
    token: Owned<HANDLE>,
    previous: TOKEN_PRIVILEGES,
}

impl Debug {
    #[rustfmt::skip]
    fn enable() -> SysResult<Self> {
        let mut token = HANDLE::default();
        // SAFETY: the current-process pseudo-handle; `token` is a live local the call writes.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) }
            .map_err(named("OpenProcessToken"))?;
        // SAFETY: the call succeeded, so the handle is ours to close once, on drop.
        let token = unsafe { Owned::new(token) };
        let mut luid = LUID::default();
        // SAFETY: the local system (NULL), a NUL-terminated constant name and a live local the call writes.
        unsafe { LookupPrivilegeValueW(PCWSTR::null(), SE_DEBUG_NAME, &mut luid) }.map_err(named("LookupPrivilegeValueW"))?;
        let wanted = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }] };
        let (mut previous, size) = (TOKEN_PRIVILEGES::default(), size_of::<TOKEN_PRIVILEGES>() as u32);
        let mut returned = 0u32; // ReturnLength may be NULL only when PreviousState is (#1586)
        // SAFETY: the token is open with TOKEN_ADJUST_PRIVILEGES and TOKEN_QUERY; `wanted`, `previous` and `returned`
        // are live, `wanted` and `previous` each with room for the one entry, and `size` is `previous`'s.
        unsafe {
            AdjustTokenPrivileges(*token, false, Some(&raw const wanted), size, Some(&raw mut previous), Some(&raw mut returned))
        }
            .map_err(named("AdjustTokenPrivileges"))?;
        Ok(Self { token, previous })
    }
}

impl Drop for Debug {
    fn drop(&mut self) {
        // SAFETY: the token is open with TOKEN_ADJUST_PRIVILEGES; `previous` is what the enabling call wrote, with no
        // entry when it changed nothing. A failed restore leaves nothing to do.
        let _ = unsafe {
            AdjustTokenPrivileges(
                *self.token,
                false,
                Some(&raw const self.previous),
                0,
                None,
                None,
            )
        };
    }
}

/// Whether an `OpenProcess` failure on a same-named process passes it over: 87, it has gone; 5, it refuses query
/// access, which our SYSTEM-made agent doesn't to an elevated administrator (#1542 item 3).
fn passed_over(code: u32) -> bool {
    code == ERROR_INVALID_PARAMETER.0 || code == ERROR_ACCESS_DENIED.0
}

/// Each process whose image is `want`, by id, with a handle that can query and wait (PROCESS_QUERY_LIMITED_INFORMATION,
/// SYNCHRONIZE). A process that exits, refuses that access or whose image can't be read is passed over.
#[rustfmt::skip]
fn agents(want: &str) -> SysResult<Vec<(u32, Owned<HANDLE>)>> {
    // SAFETY: a process snapshot of the whole system; no memory of ours is passed.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(named("CreateToolhelp32Snapshot"))?;
    // SAFETY: the call succeeded, so the handle is ours to close once, on drop.
    let snapshot = unsafe { Owned::new(snapshot) };
    let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
    let mut found = Vec::new();
    // SAFETY: the snapshot is open; `entry` is live with `dwSize` set, as the call requires.
    let mut next = unsafe { Process32FirstW(*snapshot, &mut entry) };
    while next.is_ok() {
        let len = entry.szExeFile.iter().position(|&u| u == 0).unwrap_or(entry.szExeFile.len());
        if String::from_utf16_lossy(&entry.szExeFile[..len]).eq_ignore_ascii_case(AGENT) {
            let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
            // SAFETY: no handle is inherited; the id comes from the snapshot.
            match unsafe { OpenProcess(access, false, entry.th32ProcessID) } {
                Ok(handle) => {
                    // SAFETY: the call succeeded, so the handle is ours to close once, on drop.
                    let handle = unsafe { Owned::new(handle) };
                    // A failed read (exited meanwhile, or 122 for a path over 1,024 characters) is passed over.
                    if is_agent(image(*handle).ok().as_deref(), want) { found.push((entry.th32ProcessID, handle)); }
                }
                Err(e) if passed_over(code(&e)) => {}
                Err(e) => return Err(failed("OpenProcess", code(&e))),
            }
        }
        // SAFETY: as for Process32FirstW.
        next = unsafe { Process32NextW(*snapshot, &mut entry) };
    }
    match next {
        Err(e) if code(&e) != ERROR_NO_MORE_FILES.0 => Err(failed("Process32NextW", code(&e))),
        _ => Ok(found),
    }
}

/// The process's full image path in Win32 form, read from the process itself.
fn image(process: HANDLE) -> SysResult<String> {
    let mut buffer = [0u16; 1024];
    let mut len = buffer.len() as u32;
    // SAFETY: the handle is open with PROCESS_QUERY_LIMITED_INFORMATION; the buffer holds `len` units.
    unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        )
    }
    .map_err(named("QueryFullProcessImageNameW"))?;
    Ok(String::from_utf16_lossy(
        &buffer[..(len as usize).min(buffer.len())],
    ))
}

/// The system directory (`%SystemRoot%\System32`), from `GetSystemDirectoryW`.
pub(super) fn system_dir() -> SysResult<String> {
    let mut buffer = [0u16; MAX_PATH as usize + 1];
    // SAFETY: the slice is live and writable; the wrapper passes its length.
    let len = unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize;
    if len == 0 || len > buffer.len() {
        // SAFETY: reads this thread's last-error value, which the failed call set.
        return Err(failed("GetSystemDirectoryW", unsafe { GetLastError() }.0));
    }
    Ok(String::from_utf16_lossy(&buffer[..len]))
}

/// An inheritable duplicate of a standard handle, `None` when the process has none.
fn inheritable(which: STD_HANDLE) -> SysResult<Option<Owned<HANDLE>>> {
    // SAFETY: reads the process's standard handle; nothing is passed.
    let handle = unsafe { GetStdHandle(which) }.map_err(named("GetStdHandle"))?;
    if handle.is_invalid() || handle.0.is_null() {
        return Ok(None);
    }
    let mut copy = HANDLE::default();
    // SAFETY: both process handles are the current-process pseudo-handle; `copy` is a live local the call writes.
    unsafe {
        let me = GetCurrentProcess();
        DuplicateHandle(me, handle, me, &mut copy, 0, true, DUPLICATE_SAME_ACCESS)
    }
    .map_err(named("DuplicateHandle"))?;
    // SAFETY: the call succeeded, so the copy is ours to close once, on drop.
    Ok(Some(unsafe { Owned::new(copy) }))
}

/// A process attribute list, deleted on drop; its storage is the vector.
struct Attributes {
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
    _storage: Vec<u64>,
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: the list was initialised in `run` and is deleted once, here, before its storage goes.
        unsafe { DeleteProcThreadAttributeList(self.list) };
    }
}

/// Runs `curl.exe` with `args` ([`run`], at most 180 s); an exit code other than 0 is an error naming it.
#[rustfmt::skip]
pub fn curl(args: &[String]) -> SysResult<()> {
    match run("curl.exe", args, CURL_WAIT)? { 0 => Ok(()), exit => Err(SystemError(format!("curl.exe exited with {exit}"))) }
}

/// Runs the system directory's `tool` by its absolute path, never the search path, with `args`, from that directory,
/// and waits for it, at most `limit`: its exit code. A tool still running then is ended, which is an error.
#[rustfmt::skip]
pub fn run(tool: &str, args: &[String], limit: Duration) -> SysResult<u32> {
    let system = system_dir()?;
    let app = format!(r"{system}\{tool}");
    let mut line = wide(&command_line(&app, args).ok_or_else(|| SystemError(format!("{tool}: an argument holds a NUL")))?);
    let (app_w, dir_w) = (wide(&app), wide(&system));
    let (out, err) = (inheritable(STD_OUTPUT_HANDLE)?, inheritable(STD_ERROR_HANDLE)?);
    let list: Vec<HANDLE> = [&out, &err].into_iter().flatten().map(|h| **h).collect();
    let mut size = 0usize;
    // SAFETY: the sizing call: no list, one attribute, `size` a live local; it fails with 122 and sets the size.
    let _ = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size) };
    let mut storage = vec![0u64; size.div_ceil(8).max(1)];
    let list_ptr = LPPROC_THREAD_ATTRIBUTE_LIST(storage.as_mut_ptr().cast());
    // SAFETY: `storage` holds at least `size` bytes, 8-aligned, and lives as long as `attributes`.
    unsafe { InitializeProcThreadAttributeList(Some(list_ptr), 1, None, &mut size) }.map_err(named("InitializeProcThreadAttributeList"))?;
    let attributes = Attributes { list: list_ptr, _storage: storage };
    if !list.is_empty() {
        // SAFETY: the list is initialised; `list` holds `list.len()` open, inheritable handles and outlives the
        // CreateProcessW call below.
        unsafe { UpdateProcThreadAttribute(attributes.list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            Some(list.as_ptr().cast()), list.len() * size_of::<HANDLE>(), None, None) }
            .map_err(named("UpdateProcThreadAttribute"))?;
    }
    let mut startup = STARTUPINFOEXW { lpAttributeList: attributes.list, ..Default::default() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    let pick = |h: &Option<Owned<HANDLE>>| h.as_ref().map_or(HANDLE::default(), |h| **h);
    (startup.StartupInfo.hStdOutput, startup.StartupInfo.hStdError) = (pick(&out), pick(&err));
    let mut info = PROCESS_INFORMATION::default();
    // With no handle to pass, nothing is inherited at all; otherwise only the list's handles are.
    // SAFETY: every string is NUL-terminated UTF-16 that outlives the call, `line` writable as the call requires;
    // `startup` and its attribute list are live; `info` is a live local the call writes.
    unsafe { CreateProcessW(PCWSTR(app_w.as_ptr()), Some(PWSTR(line.as_mut_ptr())), None, None, !list.is_empty(),
        EXTENDED_STARTUPINFO_PRESENT, None, PCWSTR(dir_w.as_ptr()), &startup.StartupInfo, &mut info) }
        .map_err(named(&format!("CreateProcessW({tool})")))?;
    // SAFETY: the call succeeded, so both handles are ours to close once, on drop.
    let (process, _thread) = unsafe { (Owned::new(info.hProcess), Owned::new(info.hThread)) };
    if !exits(*process, limit) {
        // SAFETY: the process handle CreateProcessW returned has all access.
        let _ = unsafe { TerminateProcess(*process, 1) };
        exits(*process, ENDED_WAIT); // let it release what it holds (curl's .part file) before the caller cleans up
        return Err(SystemError(format!("{tool}: no exit within {} s; ended", limit.as_secs())));
    }
    let mut exit = 0u32;
    // SAFETY: the process handle is open; `exit` is a live local the call writes.
    unsafe { GetExitCodeProcess(*process, &mut exit) }.map_err(named("GetExitCodeProcess"))?;
    Ok(exit)
}

/// `app` and `args` as one command line, each quoted as `CommandLineToArgvW` reads it back; `None` if one holds a NUL.
fn command_line(app: &str, args: &[String]) -> Option<String> {
    let line = std::iter::once(app)
        .chain(args.iter().map(String::as_str))
        .map(quote)
        .collect::<Vec<_>>()
        .join(" ");
    (!line.contains('\0')).then_some(line)
}

#[rustfmt::skip]
fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) { return arg.to_owned(); }
    let (mut out, mut slashes) = (String::from('"'), 0);
    for c in arg.chars() {
        match c {
            '\\' => { slashes += 1; continue; }
            '"' => out.push_str(&"\\".repeat(slashes * 2 + 1)),
            _ => out.push_str(&"\\".repeat(slashes)),
        }
        out.push(c);
        slashes = 0;
    }
    out.push_str(&"\\".repeat(slashes * 2));
    out.push('"');
    out
}

#[cfg(test)]
#[rustfmt::skip]
mod tests {
    use super::{command_line, passed_over, quote};
    use crate::system::same_path;

    #[test]
    fn arguments_are_quoted_as_command_line_to_argv_reads_them() {
        assert_eq!(quote("--fail"), "--fail");
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote(r"C:\Program Files\JollyDV\x.bz2"), r#""C:\Program Files\JollyDV\x.bz2""#);
        assert_eq!(quote(r"C:\a b\"), r#""C:\a b\\""#);
        assert_eq!(quote(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote(r#"a\"b"#), r#""a\\\"b""#);
        let args = ["--max-time".to_owned(), "120".to_owned()];
        assert_eq!(command_line(r"C:\Windows\system32\curl.exe", &args).as_deref(), Some(r"C:\Windows\system32\curl.exe --max-time 120"));
        assert_eq!(command_line("curl.exe", &["a\0b".to_owned()]), None);
    }

    #[test]
    fn an_agent_matches_by_its_full_path_only() {
        let want = r"C:\Program Files\JollyDV\jdv-agent.exe";
        assert!(same_path(r"c:\program files\JOLLYdv\JDV-AGENT.EXE", want));
        assert!(!same_path(r"C:\Users\u\Downloads\jdv-agent.exe", want));
        assert!(!same_path(r"C:\Program Files\JollyDV\sub\jdv-agent.exe", want));
        assert!(!same_path("C:\\Program \u{FB01}les\\JollyDV\\jdv-agent.exe", want), "a ligature look-alike");
    }

    #[test]
    fn a_same_named_process_that_is_gone_or_refuses_query_is_passed_over() {
        // 87: it has gone; 5: a stray `jdv-agent.exe` we may not query can't be ours to wait for (#1542 item 3).
        assert!(passed_over(87) && passed_over(5) && !passed_over(6));
    }
}
