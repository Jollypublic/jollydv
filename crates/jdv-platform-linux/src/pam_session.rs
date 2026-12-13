//! A logind session's PAM transaction (ADR-001 A1).
//! The conversation answers no prompt: no password exists here. `PAM_TTY` and `PAM_XDISPLAY` are
//! never set. The handle is used from one thread only (the type is `!Send`).

use super::{
    Lib, PAM_BUF_ERR, PAM_CONV_ERR, PAM_DIR, PAM_RHOST, PAM_SUCCESS, PamConv, PamMessage,
    PamResponse, SERVICE, service_file_checked,
};
use std::ffi::{CStr, CString, c_int, c_void};
use std::path::Path;

const PAM_SYSTEM_ERR: c_int = 4;
const PAM_ESTABLISH_CRED: c_int = 0x0002;
const PAM_DELETE_CRED: c_int = 0x0004;
const PAM_ERROR_MSG: c_int = 3;
const PAM_TEXT_INFO: c_int = 4;

/// The PAM environment the session gets before `pam_open_session`.
const SESSION_ENV: [&CStr; 3] = [
    c"XDG_SESSION_TYPE=x11",
    c"XDG_SESSION_CLASS=user",
    c"XDG_SESSION_DESKTOP=xfce",
];

unsafe extern "C" {
    fn calloc(n: usize, size: usize) -> *mut c_void;
    fn free(p: *mut c_void);
}

/// A failed step (the libpam function's name) and its PAM status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PamError {
    pub step: &'static str,
    pub code: c_int,
}

/// An open PAM session. `close`, or `Drop` if not closed, ends it once.
pub struct PamSession {
    lib: Lib,
    h: *mut c_void,
    // Linux-PAM copies the conversation; keep it for the handle's life all the same.
    _conv: Box<PamConv>,
    closed: bool,
}

fn ok(step: &'static str, code: c_int) -> Result<(), PamError> {
    match code {
        PAM_SUCCESS => Ok(()),
        _ => Err(PamError { step, code }),
    }
}

fn sys(step: &'static str) -> PamError {
    PamError {
        step,
        code: PAM_SYSTEM_ERR,
    }
}

impl PamSession {
    /// Opens a session of service `jdv` for `user`, from the client at `rhost`.
    pub fn open(user: &str, rhost: &str) -> Result<Self, PamError> {
        let lib = Lib::load().ok_or(sys("dlopen"))?;
        Self::open_with(lib, Path::new(PAM_DIR), user, rhost)
    }

    /// Fails as `pam_start` would, without calling it, unless `pam_dir` holds the service file, so a
    /// missing file never sends the session to PAM's `other` stack.
    fn open_with(lib: Lib, pam_dir: &Path, user: &str, rhost: &str) -> Result<Self, PamError> {
        if !service_file_checked(pam_dir) {
            return Err(sys("pam_start"));
        }
        let c = |s: &str| CString::new(s).or(Err(sys("pam_start")));
        let (service, user, rhost) = (c(SERVICE)?, c(user)?, c(rhost)?);
        let conv = Box::new(PamConv {
            conv: no_prompt,
            appdata_ptr: std::ptr::null_mut(),
        });
        let mut h: *mut c_void = std::ptr::null_mut();
        // SAFETY: all pointers are valid for the call; conv outlives the handle (kept in the session).
        let rc = unsafe { (lib.start)(service.as_ptr(), user.as_ptr(), &*conv, &mut h) };
        ok("pam_start", rc)?; // no handle: nothing to undo or end
        // SAFETY: h is live until pam_end; every string is NUL-terminated and PAM copies it.
        let steps = || unsafe {
            let rhost = rhost.as_ptr().cast();
            ok("pam_set_item", (lib.set_item)(h, PAM_RHOST, rhost))?;
            for e in SESSION_ENV {
                ok("pam_putenv", (lib.putenv)(h, e.as_ptr()))?;
            }
            ok("pam_acct_mgmt", (lib.acct_mgmt)(h, 0))?;
            ok("pam_setcred", (lib.setcred)(h, PAM_ESTABLISH_CRED))?;
            ok("pam_open_session", (lib.open_session)(h, 0))
        };
        if let Err(e) = steps() {
            // SAFETY: h is live; it is not used after pam_end.
            unsafe {
                if e.step == "pam_open_session" {
                    // The credential was established: delete it.
                    (lib.setcred)(h, PAM_DELETE_CRED);
                }
                (lib.end)(h, e.code);
            }
            return Err(e);
        }
        Ok(Self {
            lib,
            h,
            _conv: conv,
            closed: false,
        })
    }

    /// The PAM environment (`pam_getenvlist`), keeping only names matching `[A-Z_][A-Z0-9_]*`.
    pub fn env(&self) -> Vec<(String, String)> {
        // SAFETY: h is live until close.
        let list = unsafe { (self.lib.getenvlist)(self.h) };
        let mut out = Vec::new();
        if list.is_null() {
            return out;
        }
        // SAFETY: list is a malloc'd, NULL-terminated array of malloc'd NUL-terminated strings,
        // now the caller's: each is read and freed once, then the array.
        unsafe {
            let mut i = 0;
            while !(*list.add(i)).is_null() {
                let p = *list.add(i);
                out.extend(parse_env(CStr::from_ptr(p).to_bytes()));
                free(p.cast());
                i += 1;
            }
            free(list.cast());
        }
        out
    }

    /// `pam_close_session(0)`, `pam_setcred(PAM_DELETE_CRED)` and `pam_end`. Returns the first failure.
    pub fn close(mut self) -> Result<(), PamError> {
        self.teardown()
    }

    fn teardown(&mut self) -> Result<(), PamError> {
        if std::mem::replace(&mut self.closed, true) {
            return Ok(());
        }
        let (lib, h) = (self.lib, self.h);
        // SAFETY: h is live until pam_end below.
        let rcs = unsafe { [(lib.close_session)(h, 0), (lib.setcred)(h, PAM_DELETE_CRED)] };
        let result = ok("pam_close_session", rcs[0]).and(ok("pam_setcred", rcs[1]));
        // SAFETY: h is live; it is never used afterwards (closed is set).
        unsafe { (lib.end)(h, result.err().map_or(PAM_SUCCESS, |e| e.code)) };
        result
    }
}

impl Drop for PamSession {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

/// `NAME=value` with a name matching `[A-Z_][A-Z0-9_]*` and a UTF-8 value; anything else is dropped.
fn parse_env(entry: &[u8]) -> Option<(String, String)> {
    let eq = entry.iter().position(|&b| b == b'=')?;
    let (name, value) = (&entry[..eq], &entry[eq + 1..]);
    let ok = |i, b: &u8| b.is_ascii_uppercase() || *b == b'_' || (i > 0 && b.is_ascii_digit());
    if name.is_empty() || !name.iter().enumerate().all(|(i, b)| ok(i, b)) {
        return None;
    }
    let s = |v: &[u8]| String::from_utf8(v.to_vec()).ok();
    Some((s(name)?, s(value)?))
}

/// Answers no prompt: a hidden or clear prompt (or any style other than info and error) fails with
/// `PAM_CONV_ERR` and leaves `*resp` as it was; info and error messages get empty responses.
extern "C" fn no_prompt(
    n: c_int,
    msgs: *const *const PamMessage,
    resp: *mut *mut PamResponse,
    _appdata: *mut c_void,
) -> c_int {
    if n <= 0 || msgs.is_null() || resp.is_null() {
        return PAM_CONV_ERR;
    }
    for i in 0..n as usize {
        // SAFETY: PAM passes n valid message pointers.
        let style = unsafe { (**msgs.add(i)).msg_style };
        if style != PAM_TEXT_INFO && style != PAM_ERROR_MSG {
            return PAM_CONV_ERR;
        }
    }
    // SAFETY: calloc returns zeroed memory for n responses (all resp null) or null; PAM frees it.
    let out = unsafe { calloc(n as usize, size_of::<PamResponse>()) } as *mut PamResponse;
    if out.is_null() {
        return PAM_BUF_ERR;
    }
    // SAFETY: resp is a valid out-pointer supplied by PAM.
    unsafe { *resp = out };
    PAM_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::super::{AuthError, PAM_PROMPT_ECHO_OFF, PAM_PROMPT_ECHO_ON};
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::ffi::c_char;

    unsafe extern "C" {
        fn strdup(s: *const c_char) -> *mut c_char;
    }

    const FAIL_RC: c_int = 7;

    thread_local! {
        static CALLS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static FAIL: Cell<&'static str> = const { Cell::new("") };
    }

    /// Records `call`; fails it with `FAIL_RC` when it starts with the configured prefix.
    fn rec(call: String) -> c_int {
        let fail = FAIL.with(|f| f.get());
        let failed = !fail.is_empty() && call.starts_with(fail);
        CALLS.with(|c| c.borrow_mut().push(call));
        if failed { FAIL_RC } else { PAM_SUCCESS }
    }

    fn cstr(p: *const c_char) -> String {
        // SAFETY: the code under test passes NUL-terminated strings.
        unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
    }

    macro_rules! fake_handle_fns {
        ($($name:ident),*) => {$(
            extern "C" fn $name(_: *mut c_void, flags: c_int) -> c_int {
                rec(format!(concat!(stringify!($name), "({})"), flags))
            }
        )*};
    }
    #[rustfmt::skip]
    fake_handle_fns!(authenticate, acct_mgmt, setcred, open_session, close_session);

    type Out = *mut *mut c_void;
    extern "C" fn start(s: *const c_char, u: *const c_char, _: *const PamConv, h: Out) -> c_int {
        let rc = rec(format!("start({},{})", cstr(s), cstr(u)));
        if rc == PAM_SUCCESS {
            // SAFETY: h is the caller's out-pointer; the fake handle is never dereferenced.
            unsafe { *h = std::ptr::NonNull::<c_void>::dangling().as_ptr() };
        }
        rc
    }
    extern "C" fn end(_: *mut c_void, rc: c_int) -> c_int {
        rec(format!("end({rc})"));
        PAM_SUCCESS
    }
    extern "C" fn set_item(_: *mut c_void, item: c_int, v: *const c_void) -> c_int {
        match item {
            // PAM_FAIL_DELAY's value is a function pointer, not text.
            super::super::PAM_FAIL_DELAY => rec(format!("set_item({item})")),
            _ => rec(format!("set_item({item},{})", cstr(v.cast()))),
        }
    }
    extern "C" fn putenv(_: *mut c_void, e: *const c_char) -> c_int {
        rec(format!("putenv({})", cstr(e)))
    }
    /// A malloc'd list, as libpam returns, of good and bad entries.
    extern "C" fn getenvlist(_: *mut c_void) -> *mut *mut c_char {
        #[rustfmt::skip]
        let entries = [c"XDG_RUNTIME_DIR=/run/user/1000", c"lower=x", c"1BAD=x", c"NOEQ",
            c"A-B=x", c"_OK_1=v=w", c"=empty", c"BAD_UTF8=\xff"];
        // SAFETY: room for the entries and the NULL terminator (calloc zeroes it); each is strdup'd.
        unsafe {
            let list = calloc(entries.len() + 1, size_of::<*mut c_char>()) as *mut *mut c_char;
            for (i, e) in entries.iter().enumerate() {
                *list.add(i) = strdup(e.as_ptr());
            }
            list
        }
    }
    fn fake(fail: &'static str) -> Lib {
        FAIL.with(|f| f.set(fail));
        CALLS.with(|c| c.borrow_mut().clear());
        #[rustfmt::skip]
        let lib = Lib {
            start, end, authenticate, acct_mgmt, set_item, setcred, open_session, close_session,
            putenv, getenvlist,
        };
        lib
    }

    fn calls() -> Vec<String> {
        CALLS.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    /// A PAM directory holding the service file, shared by the fake-based tests (CI has no
    /// `/etc/pam.d/jdv`).
    fn pam_d() -> &'static Path {
        static DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        DIR.get_or_init(|| super::super::tests::pam_dir_with_service("fakes"))
    }

    fn open(fail: &'static str) -> Result<PamSession, PamError> {
        PamSession::open_with(fake(fail), pam_d(), "alice", "host.example")
    }

    #[test]
    fn open_without_service_file_never_starts() {
        let dir = super::super::tests::pam_dir("open-missing");
        let err = PamSession::open_with(fake(""), &dir, "alice", "host.example");
        assert_eq!(err.map(|_| ()).unwrap_err(), sys("pam_start"));
        assert_eq!(calls(), Vec::<String>::new(), "no pam_start");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[rustfmt::skip]
    const OPEN: [&str; 8] = [
        "start(jdv,alice)", "set_item(4,host.example)", "putenv(XDG_SESSION_TYPE=x11)",
        "putenv(XDG_SESSION_CLASS=user)", "putenv(XDG_SESSION_DESKTOP=xfce)", "acct_mgmt(0)",
        "setcred(2)", "open_session(0)",
    ];
    const CLOSE: [&str; 3] = ["close_session(0)", "setcred(4)", "end(0)"];

    #[test]
    fn success_order_then_close_runs_once() {
        let s = open("").unwrap();
        assert_eq!(calls(), OPEN, "no PAM_TTY (3) or PAM_XDISPLAY (11) either");
        assert_eq!(s.close(), Ok(()));
        assert_eq!(calls(), CLOSE, "the drop after close does nothing");
    }

    #[test]
    fn drop_closes_once() {
        drop(open("").unwrap());
        assert_eq!(calls()[OPEN.len()..], CLOSE);
    }

    #[test]
    fn failure_at_each_step_undoes_exactly() {
        #[rustfmt::skip]
        let cases: [(&str, &str, usize, &[&str]); 6] = [
            ("start", "pam_start", 0, &[]),
            ("set_item", "pam_set_item", 1, &["end(7)"]),
            ("putenv", "pam_putenv", 2, &["end(7)"]),
            ("acct_mgmt", "pam_acct_mgmt", 5, &["end(7)"]),
            ("setcred(2)", "pam_setcred", 6, &["end(7)"]),
            ("open_session", "pam_open_session", 7, &["setcred(4)", "end(7)"]),
        ];
        for (fail, step, at, undo) in cases {
            let err = open(fail).map(|_| ()).unwrap_err();
            assert_eq!((err.step, err.code), (step, FAIL_RC));
            let mut want: Vec<&str> = OPEN[..=at].to_vec();
            want.extend_from_slice(undo);
            assert_eq!(calls(), want, "failing {fail}");
        }
    }

    #[test]
    fn env_drops_bad_names() {
        let want = [("XDG_RUNTIME_DIR", "/run/user/1000"), ("_OK_1", "v=w")];
        let want: Vec<(String, String)> = want.map(|(n, v)| (n.into(), v.into())).into();
        assert_eq!(open("").unwrap().env(), want);
    }

    // ---- the sign-in transaction (pam.rs `sign_in`) ----

    fn sign_in(fail: &'static str, rhost: Option<&str>) -> Result<(), AuthError> {
        super::super::sign_in(fake(fail), pam_d(), "alice", b"pw", rhost)
    }

    #[test]
    fn sign_in_without_service_file_never_starts() {
        let dir = super::super::tests::pam_dir("sign-in-missing");
        let rhost = Some("host.example");
        let r = super::super::sign_in(fake(""), &dir, "alice", b"pw", rhost);
        assert_eq!(r, Err(AuthError::Internal));
        assert_eq!(calls(), Vec::<String>::new(), "no pam_start");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[rustfmt::skip]
    const SIGN_IN: [&str; 6] = [
        "start(jdv,alice)", "set_item(10)", "set_item(4,host.example)", "authenticate(1)",
        "acct_mgmt(1)", "end(0)",
    ];

    #[test]
    fn sign_in_sets_rhost_before_authenticate() {
        assert_eq!(sign_in("", Some("host.example")), Ok(()));
        assert_eq!(calls(), SIGN_IN);
    }

    #[test]
    fn sign_in_without_address_sets_no_rhost() {
        assert_eq!(sign_in("", None), Ok(()));
        let want: Vec<&str> = SIGN_IN
            .iter()
            .copied()
            .filter(|c| *c != SIGN_IN[2])
            .collect();
        assert_eq!(calls(), want);
    }

    #[test]
    fn sign_in_failed_rhost_is_internal() {
        let rhost = Some("host.example");
        assert_eq!(sign_in("set_item(4", rhost), Err(AuthError::Internal));
        assert_eq!(calls(), [&SIGN_IN[..3], &["end(7)"]].concat());
    }

    #[test]
    fn sign_in_failed_authenticate_skips_acct_mgmt() {
        let rhost = Some("host.example");
        assert_eq!(sign_in("authenticate", rhost), Err(AuthError::Denied));
        assert_eq!(calls(), [&SIGN_IN[..4], &["end(7)"]].concat());
    }

    fn converse(styles: &[c_int]) -> (c_int, *mut PamResponse, bool) {
        let text = c"text".as_ptr();
        #[rustfmt::skip]
        let msg = |msg_style| PamMessage { msg_style, msg: text };
        let msgs: Vec<PamMessage> = styles.iter().copied().map(msg).collect();
        let ptrs: Vec<*const PamMessage> = msgs.iter().map(|m| m as *const PamMessage).collect();
        let sentinel = std::ptr::NonNull::<PamResponse>::dangling().as_ptr();
        let mut resp = sentinel;
        let n = ptrs.len() as c_int;
        let rc = no_prompt(n, ptrs.as_ptr(), &mut resp, std::ptr::null_mut());
        (rc, resp, resp == sentinel)
    }

    #[test]
    fn prompt_gets_conv_err() {
        let (off, on) = (PAM_PROMPT_ECHO_OFF, PAM_PROMPT_ECHO_ON);
        for styles in [vec![off], vec![on], vec![PAM_TEXT_INFO, off]] {
            let (rc, _, unchanged) = converse(&styles);
            assert_eq!(rc, PAM_CONV_ERR, "{styles:?}");
            assert!(unchanged, "response pointer must be left as it was");
        }
    }

    #[test]
    fn info_and_error_are_ignored() {
        let (rc, resp, _) = converse(&[PAM_TEXT_INFO, PAM_ERROR_MSG]);
        assert_eq!(rc, PAM_SUCCESS);
        // SAFETY: on success resp is a calloc'd array of 2 entries.
        unsafe {
            assert!((*resp).resp.is_null() && (*resp.add(1)).resp.is_null());
            free(resp.cast());
        }
    }
}
