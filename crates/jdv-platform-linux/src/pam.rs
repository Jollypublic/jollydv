//! PAM authentication.
//!
//! `pam_start("jdv")`, `pam_authenticate`, then `pam_acct_mgmt`, so expired and locked accounts fail.
//! Calls run one at a time (process-wide mutex) on a dedicated thread. The password is zeroized after
//! use and never logged. The backend is injected by constructor so CI can use a test backend.

use std::ffi::{CString, c_char, c_int, c_uint, c_void};
use std::path::Path;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// PAM service name; its file is `data/pam.d/jdv`, installed as `/etc/pam.d/jdv`.
pub const SERVICE: &str = "jdv";

/// Where the real backend's service file lives.
const PAM_DIR: &str = "/etc/pam.d";

/// True only when `dir/SERVICE` is a regular file, following a symlink.
pub fn service_file_present(dir: &Path) -> bool {
    std::fs::metadata(dir.join(SERVICE)).is_ok_and(|m| m.is_file())
}

/// `service_file_present`, with a warning naming the file when it is false: without it libpam
/// would fall back to the `other` stack. Called before every `pam_start`.
fn service_file_checked(dir: &Path) -> bool {
    let present = service_file_present(dir);
    if !present {
        let file = dir.join(SERVICE);
        eprintln!(
            "jdv: PAM service file {} is not a regular file: sign-in refused",
            file.display()
        );
    }
    present
}

/// Why a login failed. Deliberately coarse: callers must not tell a client which step failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// Wrong user or password.
    Denied,
    /// Password right but the account is expired, locked or otherwise not allowed.
    Account,
    /// PAM itself failed (setup, thread).
    Internal,
}

/// One authentication attempt: `pam_authenticate` followed by `pam_acct_mgmt`.
pub trait PamBackend: Send + Sync + 'static {
    /// `password` is NUL-free bytes; the backend must not retain or log it.
    fn authenticate(&self, user: &str, password: &[u8]) -> Result<(), AuthError>;

    /// As `authenticate`, from the client at `rhost` (NUL-free), which the real backend sets as
    /// `PAM_RHOST`. The default ignores the address.
    fn authenticate_from(&self, user: &str, password: &[u8], rhost: &str) -> Result<(), AuthError> {
        let _ = rhost;
        self.authenticate(user, password)
    }
}

static PAM_LOCK: Mutex<()> = Mutex::new(());

/// Serialised, blocking-thread PAM front end.
#[derive(Clone)]
pub struct Pam {
    backend: Arc<dyn PamBackend>,
}

impl Pam {
    pub fn new(backend: Arc<dyn PamBackend>) -> Self {
        Self { backend }
    }

    /// The real libpam backend with service `jdv`.
    pub fn system() -> Self {
        Self::new(Arc::new(SystemPam))
    }

    /// Blocks until done. Async callers wrap this in `spawn_blocking`. Runs on its own thread
    /// so PAM's thread-local state never leaks into the caller; the password is zeroized on drop.
    pub fn authenticate(&self, user: &str, password: Zeroizing<Vec<u8>>) -> Result<(), AuthError> {
        self.run(user, password, None)
    }

    /// As `authenticate`, from the client at `rhost` (set as `PAM_RHOST`); an `rhost` holding a
    /// NUL is refused as such a name is.
    pub fn authenticate_from(
        &self,
        user: &str,
        password: Zeroizing<Vec<u8>>,
        rhost: &str,
    ) -> Result<(), AuthError> {
        if rhost.contains('\0') {
            return Err(AuthError::Denied);
        }
        self.run(user, password, Some(rhost.to_owned()))
    }

    fn run(
        &self,
        user: &str,
        password: Zeroizing<Vec<u8>>,
        rhost: Option<String>,
    ) -> Result<(), AuthError> {
        if user.is_empty() || user.contains('\0') || password.contains(&0) {
            return Err(AuthError::Denied);
        }
        let backend = Arc::clone(&self.backend);
        let user = user.to_owned();
        std::thread::spawn(move || {
            let _guard = PAM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            match rhost {
                Some(rhost) => backend.authenticate_from(&user, &password, &rhost),
                None => backend.authenticate(&user, &password),
            }
        })
        .join()
        .unwrap_or(Err(AuthError::Internal))
    }
}

// ---- real libpam backend ----

const PAM_SUCCESS: c_int = 0;
const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;
const PAM_BUF_ERR: c_int = 5;
const PAM_CONV_ERR: c_int = 19;
const PAM_RHOST: c_int = 4;
const PAM_FAIL_DELAY: c_int = 10;
const PAM_DISALLOW_NULL_AUTHTOK: c_int = 1;

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}
#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}
type ConvFn =
    extern "C" fn(c_int, *const *const PamMessage, *mut *mut PamResponse, *mut c_void) -> c_int;
#[repr(C)]
struct PamConv {
    conv: ConvFn,
    appdata_ptr: *mut c_void,
}

unsafe extern "C" {
    fn dlopen(file: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
}
const RTLD_NOW: c_int = 2;

type StartFn =
    unsafe extern "C" fn(*const c_char, *const c_char, *const PamConv, *mut *mut c_void) -> c_int;
type HandleFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type SetItemFn = unsafe extern "C" fn(*mut c_void, c_int, *const c_void) -> c_int;
type PutEnvFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
type GetEnvListFn = unsafe extern "C" fn(*mut c_void) -> *mut *mut c_char;

/// libpam entry points, resolved with dlopen so building needs no libpam-dev. pam_session's
/// tests build one from fakes.
#[derive(Clone, Copy)]
struct Lib {
    start: StartFn,
    end: HandleFn,
    authenticate: HandleFn,
    acct_mgmt: HandleFn,
    set_item: SetItemFn,
    setcred: HandleFn,
    open_session: HandleFn,
    close_session: HandleFn,
    putenv: PutEnvFn,
    getenvlist: GetEnvListFn,
}

/// The logind session's transaction: a child of this module, so it shares `Lib`
/// and the PAM types; lib.rs re-exports it as `pam_session`.
#[path = "pam_session.rs"]
pub mod pam_session;

impl Lib {
    fn load() -> Option<Lib> {
        let name = CString::new("libpam.so.0").ok()?;
        // SAFETY: valid NUL-terminated name.
        let h = unsafe { dlopen(name.as_ptr(), RTLD_NOW) };
        if h.is_null() {
            return None;
        }
        let sym = |n: &str| -> Option<*mut c_void> {
            let n = CString::new(n).ok()?;
            // SAFETY: h is a live handle (never closed) and n is NUL-terminated.
            let p = unsafe { dlsym(h, n.as_ptr()) };
            (!p.is_null()).then_some(p)
        };
        // SAFETY: each symbol is the libpam function of that name; the signatures match pam_appl.h.
        unsafe {
            Some(Lib {
                start: std::mem::transmute::<*mut c_void, StartFn>(sym("pam_start")?),
                end: std::mem::transmute::<*mut c_void, HandleFn>(sym("pam_end")?),
                authenticate: std::mem::transmute::<*mut c_void, HandleFn>(sym(
                    "pam_authenticate",
                )?),
                acct_mgmt: std::mem::transmute::<*mut c_void, HandleFn>(sym("pam_acct_mgmt")?),
                set_item: std::mem::transmute::<*mut c_void, SetItemFn>(sym("pam_set_item")?),
                setcred: std::mem::transmute::<*mut c_void, HandleFn>(sym("pam_setcred")?),
                open_session: std::mem::transmute::<*mut c_void, HandleFn>(sym(
                    "pam_open_session",
                )?),
                close_session: std::mem::transmute::<*mut c_void, HandleFn>(sym(
                    "pam_close_session",
                )?),
                putenv: std::mem::transmute::<*mut c_void, PutEnvFn>(sym("pam_putenv")?),
                getenvlist: std::mem::transmute::<*mut c_void, GetEnvListFn>(sym(
                    "pam_getenvlist",
                )?),
            })
        }
    }
}

unsafe extern "C" {
    fn calloc(n: usize, size: usize) -> *mut c_void;
    fn strdup(s: *const c_char) -> *mut c_char;
    fn free(p: *mut c_void);
}

/// PAM_FAIL_DELAY handler that does nothing: a failed login never sleeps (rate limits are jdvd's job).
extern "C" fn no_delay(_retval: c_int, _usec: c_uint, _appdata: *mut c_void) {}

extern "C" fn conversation(
    n: c_int,
    msgs: *const *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata: *mut c_void,
) -> c_int {
    if n <= 0 || msgs.is_null() || resp.is_null() || appdata.is_null() {
        return PAM_CONV_ERR;
    }
    // SAFETY: calloc returns zeroed memory for n responses or null; PAM frees it with free().
    let out = unsafe { calloc(n as usize, size_of::<PamResponse>()) } as *mut PamResponse;
    if out.is_null() {
        return PAM_BUF_ERR;
    }
    // Frees the responses below `i` and the array; entries never filled are null, and free(NULL) is a no-op.
    let discard = |i: usize| {
        for j in 0..i {
            // SAFETY: j < i <= n, within the calloc'd array; resp is null or came from strdup.
            unsafe { free((*out.add(j)).resp as *mut c_void) };
        }
        // SAFETY: out came from calloc and is not used afterwards.
        unsafe { free(out as *mut c_void) };
    };
    for i in 0..n as usize {
        // SAFETY: PAM passes n valid message pointers.
        let style = unsafe { (**msgs.add(i)).msg_style };
        if style == PAM_PROMPT_ECHO_ON {
            // A prompt in clear (a name or a code) may echo or log its answer: never give it the
            // password; refuse the sign-in instead.
            discard(i);
            return PAM_CONV_ERR;
        }
        if style == PAM_PROMPT_ECHO_OFF {
            // SAFETY: appdata is the NUL-terminated password buffer owned by `sign_in`,
            // alive for the whole PAM transaction.
            let dup = unsafe { strdup(appdata as *const c_char) };
            if dup.is_null() {
                discard(i);
                return PAM_BUF_ERR;
            }
            // SAFETY: i < n, within the calloc'd array.
            unsafe { (*out.add(i)).resp = dup };
        }
    }
    // SAFETY: resp is a valid out-pointer supplied by PAM.
    unsafe { *resp = out };
    PAM_SUCCESS
}

struct SystemPam;

impl PamBackend for SystemPam {
    fn authenticate(&self, user: &str, password: &[u8]) -> Result<(), AuthError> {
        let lib = Lib::load().ok_or(AuthError::Internal)?;
        sign_in(lib, Path::new(PAM_DIR), user, password, None)
    }

    fn authenticate_from(&self, user: &str, password: &[u8], rhost: &str) -> Result<(), AuthError> {
        let lib = Lib::load().ok_or(AuthError::Internal)?;
        sign_in(lib, Path::new(PAM_DIR), user, password, Some(rhost))
    }
}

/// The sign-in transaction: `pam_start`, the `PAM_FAIL_DELAY` handler, `PAM_RHOST` when given,
/// `pam_authenticate`, then `pam_acct_mgmt`, and `pam_end`. pam_session's tests run it on fakes.
/// Refused before `pam_start` unless `pam_dir` holds the service file.
fn sign_in(
    lib: Lib,
    pam_dir: &Path,
    user: &str,
    password: &[u8],
    rhost: Option<&str>,
) -> Result<(), AuthError> {
    if !service_file_checked(pam_dir) {
        return Err(AuthError::Internal);
    }
    let service = CString::new(SERVICE).map_err(|_| AuthError::Internal)?;
    let user = CString::new(user).map_err(|_| AuthError::Denied)?;
    let rhost = rhost.map(CString::new).transpose();
    let rhost = rhost.map_err(|_| AuthError::Internal)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    buf.extend_from_slice(password);
    buf.push(0);
    let conv = PamConv {
        conv: conversation,
        appdata_ptr: buf.as_mut_ptr() as *mut c_void,
    };
    let mut h: *mut c_void = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the call; conv and buf outlive pam_end below.
    let rc = unsafe { (lib.start)(service.as_ptr(), user.as_ptr(), &conv, &mut h) };
    if rc != PAM_SUCCESS {
        return Err(AuthError::Internal);
    }
    let handler: extern "C" fn(c_int, c_uint, *mut c_void) = no_delay;
    // SAFETY: h is a live handle; PAM_FAIL_DELAY takes a function pointer of this signature.
    unsafe { (lib.set_item)(h, PAM_FAIL_DELAY, handler as *const c_void) };
    if let Some(rhost) = &rhost {
        // SAFETY: h is live; rhost is NUL-terminated and PAM copies it.
        let rc = unsafe { (lib.set_item)(h, PAM_RHOST, rhost.as_ptr().cast()) };
        if rc != PAM_SUCCESS {
            // SAFETY: h is live; it is not used afterwards.
            unsafe { (lib.end)(h, rc) };
            return Err(AuthError::Internal);
        }
    }
    // SAFETY: h is live until pam_end.
    let mut rc = unsafe { (lib.authenticate)(h, PAM_DISALLOW_NULL_AUTHTOK) };
    let mut err = AuthError::Denied;
    if rc == PAM_SUCCESS {
        // SAFETY: h is live until pam_end.
        rc = unsafe { (lib.acct_mgmt)(h, PAM_DISALLOW_NULL_AUTHTOK) };
        // Includes NEW_AUTHTOK_REQD (expired password): refused, it can't be changed here.
        err = AuthError::Account;
    }
    // SAFETY: h is live; it is not used afterwards.
    unsafe { (lib.end)(h, rc) };
    if rc == PAM_SUCCESS { Ok(()) } else { Err(err) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    /// Test backend: user -> (password, account expired). Never delays, mirroring `no_delay`.
    struct TestPam(HashMap<&'static str, (&'static [u8], bool)>);

    impl PamBackend for TestPam {
        fn authenticate(&self, user: &str, password: &[u8]) -> Result<(), AuthError> {
            match self.0.get(user) {
                Some((pw, expired)) if *pw == password => {
                    if *expired {
                        Err(AuthError::Account)
                    } else {
                        Ok(())
                    }
                }
                _ => Err(AuthError::Denied),
            }
        }
    }

    fn pam() -> Pam {
        let m = HashMap::from([("alice", (&b"pw"[..], false)), ("old", (&b"pw"[..], true))]);
        Pam::new(Arc::new(TestPam(m)))
    }

    fn pw(s: &str) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(s.as_bytes().to_vec())
    }

    #[test]
    fn success() {
        assert_eq!(pam().authenticate("alice", pw("pw")), Ok(()));
    }

    #[test]
    fn wrong_password() {
        assert_eq!(
            pam().authenticate("alice", pw("nope")),
            Err(AuthError::Denied)
        );
        assert_eq!(
            pam().authenticate("ghost", pw("pw")),
            Err(AuthError::Denied)
        );
    }

    #[test]
    fn expired_account() {
        assert_eq!(pam().authenticate("old", pw("pw")), Err(AuthError::Account));
    }

    #[test]
    fn no_delay() {
        let t = Instant::now();
        for _ in 0..5 {
            let _ = pam().authenticate("alice", pw("bad"));
        }
        assert!(t.elapsed() < Duration::from_secs(1));
        super::no_delay(1, 2_000_000, std::ptr::null_mut());
    }

    const PAM_ERROR_MSG: c_int = 3;
    const PAM_TEXT_INFO: c_int = 4;

    /// Calls `conversation` directly with one message per style and the password `secret`.
    /// Returns the result, the response pointer and whether the pointer was left as it was.
    fn converse(styles: &[c_int]) -> (c_int, *mut PamResponse, bool) {
        let text = CString::new("prompt").unwrap();
        let msgs: Vec<PamMessage> = styles
            .iter()
            .map(|&s| PamMessage {
                msg_style: s,
                msg: text.as_ptr(),
            })
            .collect();
        let ptrs: Vec<*const PamMessage> = msgs.iter().map(|m| m as *const PamMessage).collect();
        let mut password = *b"secret\0";
        let sentinel = std::ptr::NonNull::<PamResponse>::dangling().as_ptr();
        let mut resp = sentinel;
        let rc = conversation(
            ptrs.len() as c_int,
            ptrs.as_ptr(),
            &mut resp,
            password.as_mut_ptr() as *mut c_void,
        );
        (rc, resp, resp == sentinel)
    }

    /// Reads and frees a successful conversation's `n` responses; `None` for an empty one.
    fn take_responses(resp: *mut PamResponse, n: usize) -> Vec<Option<Vec<u8>>> {
        let mut out = Vec::new();
        for i in 0..n {
            // SAFETY: conversation returned PAM_SUCCESS, so resp is a calloc'd array of n entries
            // whose non-null `resp` fields are strdup'd NUL-terminated strings.
            unsafe {
                let r = (*resp.add(i)).resp;
                if r.is_null() {
                    out.push(None);
                } else {
                    out.push(Some(std::ffi::CStr::from_ptr(r).to_bytes().to_vec()));
                    free(r as *mut c_void);
                }
            }
        }
        // SAFETY: resp came from calloc in conversation and is not used afterwards.
        unsafe { free(resp as *mut c_void) };
        out
    }

    #[test]
    fn conversation_answers_hidden_prompt() {
        let (rc, resp, unchanged) = converse(&[PAM_PROMPT_ECHO_OFF]);
        assert_eq!(rc, PAM_SUCCESS);
        assert!(!unchanged);
        assert_eq!(take_responses(resp, 1), vec![Some(b"secret".to_vec())]);
    }

    #[test]
    fn conversation_refuses_echo_on_prompt() {
        let (rc, _, unchanged) = converse(&[PAM_PROMPT_ECHO_OFF, PAM_PROMPT_ECHO_ON]);
        assert_eq!(rc, PAM_CONV_ERR);
        assert!(unchanged, "response pointer must be left as it was");
    }

    #[test]
    fn conversation_leaves_info_unanswered() {
        let (rc, resp, _) = converse(&[PAM_TEXT_INFO]);
        assert_eq!(rc, PAM_SUCCESS);
        assert_eq!(take_responses(resp, 1), vec![None]);
        let (rc, resp, _) = converse(&[PAM_ERROR_MSG]);
        assert_eq!(rc, PAM_SUCCESS);
        assert_eq!(take_responses(resp, 1), vec![None]);
    }

    #[test]
    fn rejects_nul() {
        assert_eq!(
            pam().authenticate("alice", pw("p\0w")),
            Err(AuthError::Denied)
        );
        let from = |rhost| pam().authenticate_from("alice", pw("pw"), rhost);
        assert_eq!(from("host\0.example"), Err(AuthError::Denied));
    }

    /// Records the address `authenticate_from` was given.
    struct RhostPam(Mutex<Vec<String>>);

    impl PamBackend for RhostPam {
        fn authenticate(&self, _: &str, _: &[u8]) -> Result<(), AuthError> {
            Err(AuthError::Internal)
        }
        fn authenticate_from(&self, _: &str, _: &[u8], rhost: &str) -> Result<(), AuthError> {
            self.0.lock().unwrap().push(rhost.to_owned());
            Ok(())
        }
    }

    #[test]
    fn authenticate_from_hands_over_the_address() {
        let backend = Arc::new(RhostPam(Mutex::new(Vec::new())));
        let pam = Pam::new(backend.clone());
        assert_eq!(
            pam.authenticate_from("alice", pw("pw"), "host.example"),
            Ok(())
        );
        assert_eq!(*backend.0.lock().unwrap(), ["host.example"]);
    }

    /// A fresh, empty directory for `tag`; pam_session's tests use it too.
    pub(super) fn pam_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("jdv-pamd-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// `pam_dir(tag)` holding the service file.
    pub(super) fn pam_dir_with_service(tag: &str) -> std::path::PathBuf {
        let d = pam_dir(tag);
        std::fs::write(d.join(SERVICE), "auth required pam_deny.so\n").unwrap();
        d
    }

    #[test]
    fn service_file_must_be_a_regular_file() {
        use std::os::unix::fs::symlink;
        let file = pam_dir_with_service("file");
        assert!(service_file_present(&file), "a regular file");
        let missing = pam_dir("missing");
        assert!(!service_file_present(&missing), "no file");
        let dir = pam_dir("dir");
        std::fs::create_dir(dir.join(SERVICE)).unwrap();
        assert!(!service_file_present(&dir), "a directory");
        let dangling = pam_dir("dangling");
        symlink(dangling.join("gone"), dangling.join(SERVICE)).unwrap();
        assert!(!service_file_present(&dangling), "a dangling symlink");
        let link = pam_dir("link");
        symlink(file.join(SERVICE), link.join(SERVICE)).unwrap();
        assert!(service_file_present(&link), "a symlink to a regular file");
        for d in [file, missing, dir, dangling, link] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn default_authenticate_from_reaches_authenticate() {
        let from = |user, p| pam().authenticate_from(user, pw(p), "host.example");
        assert_eq!(from("alice", "pw"), Ok(()));
        assert_eq!(from("alice", "nope"), Err(AuthError::Denied));
        assert_eq!(from("old", "pw"), Err(AuthError::Account));
    }
}
