//! The probe's Win32 calls for who and where it runs, the attach and the attention sequence.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::Duration;

use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::*;
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, REG_DWORD, RRF_RT_REG_DWORD, RegDeleteKeyValueW, RegGetValueW,
    RegSetKeyValueW,
};
use windows::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId};
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId, OpenProcessToken};
use windows::core::{Error, PCWSTR, PWSTR, w};

use super::{
    Adapter, Code, Device, Duplication, Failure, Grab, Identity, Pointer, Probe, Token, dxgi, gdi,
};
use super::{Close, Contended, On, Pasted, Target, Whose, clip, paste};
use super::{Damage, Displayed, Followed, Holder, Locked, Unattached, damage, follow, lock};
use super::{Keyed, Repeated, Step, keys, repeat};
use super::{Switch, Switched, switch};
use crate::desktop::{self, Desktop, Rights};
use crate::display::{self, Snapshot};
use crate::display_plan::{Decision, Layout, Mode};
use crate::launch::code_of;
use crate::sas::{self, Sas};
use crate::text;

/// The probe's checks as Win32 calls.
#[derive(Debug)]
pub struct Win32Probe {
    /// Whether the process was made per-monitor DPI aware (v2); a failure fails the `gdi` check.
    dpi: Result<(), Failure>,
    /// PA-49's listener, from the first `clip_heard` on.
    listener: Option<clip::Listener>,
}

impl Win32Probe {
    /// Makes the process per-monitor DPI aware first, before any call reads a pixel.
    pub fn new() -> Self {
        Self {
            dpi: gdi::dpi_aware(),
            listener: None,
        }
    }
}

impl Default for Win32Probe {
    fn default() -> Self {
        Self::new()
    }
}

impl Probe for Win32Probe {
    fn identity(&mut self) -> Result<Identity, Failure> {
        let mut session = 0;
        // SAFETY: `session` is a live u32 the call writes.
        let read = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
        let session = read
            .map(|()| session)
            .map_err(failed("ProcessIdToSessionId"));
        // SAFETY: the call takes no argument and can't fail; 0xFFFFFFFF means no session is on the console.
        let console = unsafe { WTSGetActiveConsoleSessionId() };
        let desk = desktop::Win32Desktop;
        Ok(Identity {
            session,
            console: Ok((console != u32::MAX).then_some(console)),
            thread_desktop: desk.thread_name().map_err(seam("GetThreadDesktop")),
            input_desktop: desk.input_name().map_err(seam("OpenInputDesktop")),
            token: token(),
        })
    }

    fn attach(&mut self) -> Result<String, Failure> {
        desktop::Win32Desktop
            .attach()
            .map_err(seam("OpenInputDesktop"))
    }

    fn attach_with(&mut self, rights: Rights) -> Result<String, Failure> {
        desktop::Win32Desktop
            .attach_with(rights)
            .map_err(seam("OpenInputDesktop"))
    }

    fn adapters(&mut self) -> Result<Vec<Adapter>, Failure> {
        dxgi::adapters()
    }

    fn duplicate(
        &mut self,
        adapter: usize,
        output: usize,
        frames: u32,
    ) -> Result<Duplication, Failure> {
        dxgi::duplicate(adapter, output, frames)
    }

    fn devices(&mut self, adapter: usize, output: usize) -> Result<Vec<Device>, Failure> {
        dxgi::devices(adapter, output)
    }

    fn gdi(&mut self, grabs: u32) -> Result<Grab, Failure> {
        self.dpi?;
        gdi::grab(grabs)
    }

    fn input(&mut self) -> Result<Pointer, Failure> {
        gdi::input()
    }

    fn sas_policy(&mut self) -> Result<Option<u32>, Failure> {
        sas_read(HKEY_LOCAL_MACHINE, POLICY)
    }

    fn sas_write(&mut self, value: u32) -> Result<(), Failure> {
        sas_set(HKEY_LOCAL_MACHINE, POLICY, value)
    }

    fn sas_delete(&mut self) -> Result<(), Failure> {
        sas_unset(HKEY_LOCAL_MACHINE, POLICY)
    }

    fn send_sas(&mut self) -> Result<(), Failure> {
        sas::Win32Sas.send().map_err(seam("SendSAS"))
    }

    fn damage(&mut self, adapter: usize, output: usize, frames: u32) -> Result<Damage, Failure> {
        damage::damage(adapter, output, frames)
    }

    fn lock(&mut self, wait: Duration) -> Result<Locked, Failure> {
        Ok(lock::lock(wait))
    }

    fn input_unattached(&mut self) -> Result<Unattached, Failure> {
        gdi::input_unattached()
    }

    fn follow(&mut self, holder: Holder) -> Result<Followed, Failure> {
        follow::follow(holder)
    }

    fn clip_write(&mut self, on: On, text: &str, close: Close) -> Result<(), Failure> {
        clip::write(on, text, close)
    }

    fn clip_read(&mut self, on: On, close: Close) -> Result<Option<String>, Failure> {
        clip::read(on, close)
    }

    fn clip_heard(&mut self) -> Result<u32, Failure> {
        if self.listener.is_none() {
            self.listener = Some(clip::Listener::start()?);
        }
        Ok(self.listener.as_ref().map_or(0, clip::Listener::heard))
    }

    fn clip_contention(&mut self, opens: u32, bound: Duration) -> Result<Contended, Failure> {
        clip::contention(opens, bound)
    }

    fn clip_token(&mut self) -> Result<Whose, Failure> {
        clip::token(true)
    }

    fn clip_token_self(&mut self) -> Result<Whose, Failure> {
        clip::token(false)
    }

    fn clip_holder(&mut self, on: On) -> Result<Option<String>, Failure> {
        clip::holder(on)
    }

    fn paste(&mut self, target: Target, text: &str, close: Close) -> Result<Pasted, Failure> {
        paste::paste(target, text, close)
    }

    fn keys(&mut self, steps: &[Step]) -> Result<Keyed, Failure> {
        Ok(keys::keys(steps))
    }

    fn key_repeat(&mut self, hold: Duration) -> Result<Repeated, Failure> {
        repeat::key_repeat(hold)
    }

    fn switch(
        &mut self,
        kind: Switch,
        frames: u32,
        ready: &mut dyn FnMut((usize, usize)),
    ) -> Result<Switched, Failure> {
        switch::switch(kind, frames, ready)
    }

    fn set_display(&mut self, want: Mode, layout: Layout) -> Result<Displayed, Failure> {
        // The configuration that the apply replaced is dropped: the probe leaves its result in place.
        let apply = |all: &Snapshot, decision: &Decision| {
            display::apply_shown(all, decision).map(|(_, shown)| shown)
        };
        super::display_step(
            (want, layout),
            display::snapshot,
            |all| (&all.targets[..], &all.names[..]),
            apply,
        )
    }
}

/// The policy value's key; [`SAS`] is the only value under it the probe reads, writes or deletes.
const POLICY: PCWSTR = w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
/// The value that lets services generate the attention sequence.
const SAS: PCWSTR = w!("SoftwareSASGeneration");

/// `SoftwareSASGeneration` under `key` of `root`, `None` when the value, or its key, is absent.
fn sas_read(root: HKEY, key: PCWSTR) -> Result<Option<u32>, Failure> {
    let (mut value, mut bytes) = (0u32, size_of::<u32>() as u32);
    let (data, size) = (Some((&raw mut value).cast()), Some(&raw mut bytes));
    // SAFETY: `key` and `SAS` are NUL-terminated strings that outlive the call; `data` points to `value`, a live
    // u32 of `bytes` bytes, the most a REG_DWORD (all RRF_RT_REG_DWORD accepts) needs; `size` points to `bytes`,
    // which the call writes.
    let read = unsafe { RegGetValueW(root, key, SAS, RRF_RT_REG_DWORD, None, data, size) };
    match read {
        ERROR_SUCCESS => Ok(Some(value)),
        ERROR_FILE_NOT_FOUND => Ok(None),
        error => Err(fail("RegGetValueW", Code::Win32(error.0))),
    }
}

/// Sets `SoftwareSASGeneration` under `key` of `root` to the DWORD `value`, and nothing else.
fn sas_set(root: HKEY, key: PCWSTR, value: u32) -> Result<(), Failure> {
    let data = value.to_le_bytes();
    let (data, bytes) = (Some(data.as_ptr().cast()), data.len() as u32);
    // SAFETY: `key` and `SAS` are NUL-terminated strings that outlive the call; `data` points to the DWORD's
    // `bytes` bytes, live for the call.
    let set = unsafe { RegSetKeyValueW(root, key, SAS, REG_DWORD.0, data, bytes) };
    match set {
        ERROR_SUCCESS => Ok(()),
        error => Err(fail("RegSetKeyValueW", Code::Win32(error.0))),
    }
}

/// Deletes `SoftwareSASGeneration` under `key` of `root`; one already absent, or its key, is success.
fn sas_unset(root: HKEY, key: PCWSTR) -> Result<(), Failure> {
    // SAFETY: `key` and `SAS` are NUL-terminated strings that outlive the call.
    match unsafe { RegDeleteKeyValueW(root, key, SAS) } {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        error => Err(fail("RegDeleteKeyValueW", Code::Win32(error.0))),
    }
}

fn fail(call: &'static str, code: Code) -> Failure {
    Failure { call, code }
}

fn failed(call: &'static str) -> impl FnOnce(Error) -> Failure {
    move |error| fail(call, code_of(&error))
}

/// A seam's error as the [`Failure`] it carries, or as `call`'s.
fn seam(call: &'static str) -> impl FnOnce(io::Error) -> Failure {
    move |error| Failure::from_io(call, &error)
}

/// A size query's failure: its code, or unsupported if it gave no error and no size either.
fn query(call: &'static str, query: windows::core::Result<()>) -> Failure {
    fail(call, query.err().map_or(Code::Unsupported, |e| code_of(&e)))
}

/// The process token's user and integrity level; the first call that fails fails it.
fn token() -> Result<Token, Failure> {
    let mut token = HANDLE::default();
    // SAFETY: GetCurrentProcess's pseudo handle needs no closing; `token` is a live HANDLE the call writes.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(failed("OpenProcessToken"))?;
    // SAFETY: the call succeeded, so the handle is new and ours alone; it is closed on every return.
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    let user = information(&token, TokenUser)?;
    // SAFETY: `user` holds the TOKEN_USER the call wrote, at the start of its pointer-aligned storage.
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let label = information(&token, TokenIntegrityLevel)?;
    // SAFETY: as for `user`, a TOKEN_MANDATORY_LABEL.
    let level = unsafe { (*label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid };
    // Each SID points into the storage it came in, which lives to the end of this function.
    Ok(Token {
        sid: sid_string(sid)?,
        name: account(sid)?,
        integrity_rid: rid(level)?,
    })
}

/// A token information class's value, in pointer-aligned storage.
pub(super) fn information(
    token: &OwnedHandle,
    class: TOKEN_INFORMATION_CLASS,
) -> Result<Vec<usize>, Failure> {
    const CALL: &str = "GetTokenInformation";
    let (token, mut bytes) = (HANDLE(token.as_raw_handle()), 0);
    // SAFETY: a size query, with no buffer; `bytes` is a live u32 the call writes. It fails as expected with
    // ERROR_INSUFFICIENT_BUFFER; a zero size means it failed for another reason.
    let size = unsafe { GetTokenInformation(token, class, None, 0, &mut bytes) };
    if bytes == 0 {
        return Err(query(CALL, size));
    }
    let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    let info = Some(storage.as_mut_ptr().cast());
    // SAFETY: `token` is open with TOKEN_QUERY; `info` points to at least `bytes` writable, pointer-aligned bytes.
    unsafe { GetTokenInformation(token, class, info, bytes, &mut bytes) }.map_err(failed(CALL))?;
    Ok(storage)
}

/// A SID as a string, e.g. `S-1-5-18`.
pub(super) fn sid_string(sid: PSID) -> Result<String, Failure> {
    let mut string = PWSTR::null();
    // SAFETY: `sid` is a valid SID the token gave; `string` is a live PWSTR the call writes.
    unsafe { ConvertSidToStringSidW(sid, &mut string) }
        .map_err(failed("ConvertSidToStringSidW"))?;
    // SAFETY: the call succeeded, so `string` is a NUL-terminated string it allocated, read here, then freed once.
    let text = String::from_utf16_lossy(unsafe { string.as_wide() });
    // SAFETY: as above; nothing reads `string` after this.
    let _ = unsafe { LocalFree(Some(HLOCAL(string.0.cast()))) };
    Ok(text)
}

/// A SID's account, as `DOMAIN\name`.
fn account(sid: PSID) -> Result<String, Failure> {
    const CALL: &str = "LookupAccountSidW";
    // The name's and the domain's lengths in characters, and the account's type.
    let (local, mut n, mut d, mut kind) = (PCWSTR::null(), 0, 0, SID_NAME_USE::default());
    // SAFETY: a size query, with no buffers; `n`, `d` and `kind` are live values the call writes. It fails as
    // expected with ERROR_INSUFFICIENT_BUFFER and gives both sizes, NUL included; a zero name size means it failed.
    let size = unsafe { LookupAccountSidW(local, sid, None, &mut n, None, &mut d, &mut kind) };
    if n == 0 {
        return Err(query(CALL, size));
    }
    d = d.max(1);
    let (mut name, mut domain) = (vec![0u16; n as usize], vec![0u16; d as usize]);
    let to_name = Some(PWSTR(name.as_mut_ptr()));
    let to_domain = Some(PWSTR(domain.as_mut_ptr()));
    // SAFETY: `sid` is valid; each buffer holds as many characters as its length says, and both are live u32s.
    unsafe { LookupAccountSidW(local, sid, to_name, &mut n, to_domain, &mut d, &mut kind) }
        .map_err(failed(CALL))?;
    Ok(format!(r"{}\{}", text(&domain), text(&name)))
}

/// The last sub-authority of an integrity level's SID: its RID, e.g. 0x4000 for system.
fn rid(sid: PSID) -> Result<u32, Failure> {
    // SAFETY: `sid` is a valid SID the token gave; the call returns a pointer into it, read at once.
    let count = unsafe { *GetSidSubAuthorityCount(sid) };
    let Some(last) = count.checked_sub(1) else {
        return Err(fail("GetSidSubAuthority", Code::Win32(ERROR_INVALID_SID.0)));
    };
    // SAFETY: as above; `last` is below the SID's sub-authority count, so the pointer is inside it.
    Ok(unsafe { *GetSidSubAuthority(sid, u32::from(last)) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_READ, REG_OPTION_VOLATILE, RegCloseKey, RegCreateKeyExW,
        RegDeleteKeyW,
    };

    /// On Windows only: whoever runs it, this process's own identity can be read.
    #[test]
    fn identity_reads_this_process() {
        let identity = Win32Probe::new().identity().unwrap();
        assert!(identity.session.is_ok());
        assert!(identity.thread_desktop.unwrap().contains('\\'));
        let token = identity.token.unwrap();
        assert!(token.sid.starts_with("S-1-"), "{token:?}");
        assert!(token.name.contains('\\'), "{token:?}");
    }

    /// A volatile key of the current user's that the test creates and removes on drop, so no test touches
    /// the policy value's key.
    struct Scratch(Vec<u16>);

    impl Scratch {
        fn new(test: &str) -> Self {
            let path = format!(r"Software\jdv-probe-test-{}-{test}", std::process::id());
            let path: Vec<u16> = path.encode_utf16().chain([0]).collect();
            let mut key = HKEY::default();
            // SAFETY: `path` is NUL-terminated UTF-16 that outlives the call; no class, security attributes or
            // disposition; `key` is a live HKEY the call writes.
            let made = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(path.as_ptr()),
                    None,
                    PCWSTR::null(),
                    REG_OPTION_VOLATILE,
                    KEY_READ,
                    None,
                    &mut key,
                    None,
                )
            };
            assert_eq!(made, ERROR_SUCCESS);
            // SAFETY: the call succeeded, so `key` is open and ours to close, once; the tests name the key by path.
            assert_eq!(unsafe { RegCloseKey(key) }, ERROR_SUCCESS);
            Self(path)
        }

        fn key(&self) -> PCWSTR {
            PCWSTR(self.0.as_ptr())
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            // SAFETY: the path is NUL-terminated UTF-16 that outlives the call.
            let _ = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, self.key()) };
        }
    }

    #[test]
    fn write_then_delete_leaves_no_value() {
        let (scratch, root) = (Scratch::new("write"), HKEY_CURRENT_USER);
        assert_eq!(sas_read(root, scratch.key()), Ok(None));
        sas_set(root, scratch.key(), 3).unwrap();
        assert_eq!(sas_read(root, scratch.key()), Ok(Some(3)));
        sas_unset(root, scratch.key()).unwrap();
        assert_eq!(sas_read(root, scratch.key()), Ok(None));
    }

    #[test]
    fn deleting_an_absent_value_succeeds() {
        let (scratch, root) = (Scratch::new("absent"), HKEY_CURRENT_USER);
        assert_eq!(sas_unset(root, scratch.key()), Ok(()));
        assert_eq!(sas_read(root, scratch.key()), Ok(None));
    }
}
