//! The secure attention sequence (Ctrl+Alt+Del), sent from the service.
//!
//! The `Sas` trait and its `FakeSas` build on every target; only `Win32Sas`, its `windows` imports and the loader are
//! `cfg(windows)`.

use std::io;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(windows)]
use windows::Win32::Foundation::{FreeLibrary, HMODULE};
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
#[cfg(windows)]
use windows::core::{BOOL, Error, PCSTR, PCWSTR, s};

#[cfg(windows)]
use crate::launch::{failure, system_directory};
use crate::probe::Failure;
use crate::sas_plan::Availability;

/// Sends the secure attention sequence.
///
/// Wraps `SendSAS` with `AsUser` false, from the service. It is found at run time, never imported at load time
/// (no import entry): `sas.dll` from the system directory by `LoadLibraryExW` with
/// `LOAD_LIBRARY_SEARCH_SYSTEM32`, the symbol by `GetProcAddress`, and the library freed after the call. Windows
/// acts on it only while the `SoftwareSASGeneration` policy lets services generate it; the service writes that value
/// around each call, and this call doesn't touch it.
///
/// The library is loaded by absolute path,
/// `GetSystemDirectoryW()` joined with `sas.dll`, with the same flag, not by name; one private function loads it,
/// looks `SendSAS` up and frees it, for both `send` and `availability`.
pub trait Sas {
    /// Sends the sequence. A missing library or symbol, the "not available" result, is a [`Failure`] naming
    /// `LoadLibraryExW` or `GetProcAddress` with the OS code.
    fn send(&self) -> io::Result<()>;
    /// Whether `SendSAS` resolves, found as `send` finds it but never called: `Present`, or `Missing` with the
    /// failing call and its code.
    fn availability(&self) -> Availability;
}

/// A sender for tests: both answers scripted, each `send` counted. A scripted failure is carried in the
/// `io::Error`, as `Win32Sas`'s are.
#[derive(Debug)]
pub struct FakeSas {
    pub availability: Availability,
    pub send: Result<(), Failure>,
    pub sends: AtomicUsize,
}

pub use FakeSas as Fake;

impl Sas for FakeSas {
    fn send(&self) -> io::Result<()> {
        self.sends.fetch_add(1, Ordering::Relaxed);
        self.send.map_err(io::Error::other)
    }

    fn availability(&self) -> Availability {
        self.availability
    }
}

/// The Win32 sender. Each error carries a [`Failure`] naming its call, for `downcast`.
///
/// [`SendSAS`]: windows::Win32::Security::Authentication::Identity::SendSAS
/// [`LoadLibraryExW`]: windows::Win32::System::LibraryLoader::LoadLibraryExW
/// [`GetProcAddress`]: windows::Win32::System::LibraryLoader::GetProcAddress
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Win32Sas;
#[cfg(windows)]
pub use Win32Sas as Win32;

/// `SendSAS`'s documented signature: `VOID SendSAS(BOOL AsUser)`.
#[cfg(windows)]
type SendSas = unsafe extern "system" fn(BOOL);

#[cfg(windows)]
impl Sas for Win32Sas {
    fn send(&self) -> io::Result<()> {
        // SAFETY: `send` is sas.dll's `SendSAS`, loaded while the closure runs, so it points into the library; the
        // call takes one BOOL by value and returns nothing.
        with_send_sas(&system_directory()?, |send| unsafe { send(false.into()) })
    }

    fn availability(&self) -> Availability {
        let found = system_directory().and_then(|dir| with_send_sas(&dir, |_| ()));
        found.map_or_else(
            |e| Availability::Missing(Failure::from_io("SendSAS", &e)),
            |()| Availability::Present,
        )
    }
}

/// Loads `sas.dll` from `directory` by absolute path, looks `SendSAS` up and gives it to `then`; the library is
/// freed when `then` has returned.
#[cfg(windows)]
fn with_send_sas<T>(directory: &Path, then: impl FnOnce(SendSas) -> T) -> io::Result<T> {
    let library = Library::load(&directory.join("sas.dll"))?;
    let found = library.symbol(s!("SendSAS"))?;
    // SAFETY: `found` is sas.dll's `SendSAS`, whose documented signature `SendSas` gives; both are
    // `extern "system"` function pointers of the same size.
    let send = unsafe { std::mem::transmute::<Symbol, SendSas>(found) };
    Ok(then(send))
}

/// What `GetProcAddress` finds, before it is given its own signature.
#[cfg(windows)]
type Symbol = unsafe extern "system" fn() -> isize;

/// A library loaded by absolute path, freed on drop. A symbol found in it is used only while it lives.
#[cfg(windows)]
struct Library(HMODULE);

#[cfg(windows)]
impl Library {
    fn load(path: &Path) -> io::Result<Self> {
        let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: `name` is NUL-terminated UTF-16 that outlives the call; the flag keeps the library's dependencies
        // in the system directory; the file handle the call reserves is none, as it must be.
        let module =
            unsafe { LoadLibraryExW(PCWSTR(name.as_ptr()), None, LOAD_LIBRARY_SEARCH_SYSTEM32) };
        module.map(Self).map_err(|e| failure("LoadLibraryExW", &e))
    }

    fn symbol(&self, name: PCSTR) -> io::Result<Symbol> {
        // SAFETY: the module is loaded while `self` lives; `name` is a NUL-terminated literal.
        let found = unsafe { GetProcAddress(self.0, name) };
        found.ok_or_else(|| failure("GetProcAddress", &Error::from_thread()))
    }
}

#[cfg(windows)]
impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: the module came from a successful LoadLibraryExW and is freed once, here. A failure leaves it
        // loaded, which is harmless, so it is ignored.
        let _ = unsafe { FreeLibrary(self.0) };
    }
}

#[cfg(all(test, windows))]
mod tests {
    use windows::Win32::Foundation::{ERROR_MOD_NOT_FOUND, ERROR_PROC_NOT_FOUND};
    use windows::core::s;

    use super::*;
    use crate::probe::Code;

    fn carried(error: std::io::Error) -> Failure {
        Failure::from_io("none", &error)
    }

    #[test]
    fn a_missing_library_or_symbol_names_its_call() {
        let system = system_directory().unwrap();
        let library = Library::load(&system.join("jdv-missing.dll"))
            .err()
            .map(carried);
        let code = Code::Win32(ERROR_MOD_NOT_FOUND.0);
        let call = "LoadLibraryExW";
        assert_eq!(library, Some(Failure { call, code }));

        let kernel = Library::load(&system.join("kernel32.dll")).unwrap();
        assert!(kernel.symbol(s!("GetLastError")).is_ok());
        let symbol = kernel.symbol(s!("JdvMissing")).err().map(carried);
        let code = Code::Win32(ERROR_PROC_NOT_FOUND.0);
        let call = "GetProcAddress";
        assert_eq!(symbol, Some(Failure { call, code }));
    }

    #[test]
    fn availability_is_present_or_names_the_call() {
        if let Availability::Missing(failure) = Win32Sas.availability() {
            let calls = ["GetSystemDirectoryW", "LoadLibraryExW", "GetProcAddress"];
            assert!(calls.contains(&failure.call), "{failure}");
        }
    }

    #[test]
    fn a_directory_without_the_library_is_missing() {
        let found = with_send_sas(&std::env::temp_dir(), |_| ())
            .err()
            .map(carried);
        assert_eq!(found.map(|f| f.call), Some("LoadLibraryExW"));
    }
}

#[cfg(test)]
mod every_target {
    use std::path::Path;

    use super::*;
    use crate::probe::Code;

    #[test]
    fn the_fake_scripts_both_answers() {
        let failure = Failure {
            call: "LoadLibraryExW",
            code: Code::Win32(126),
        };
        let fake = FakeSas {
            availability: Availability::Missing(failure),
            send: Err(failure),
            sends: 0.into(),
        };
        assert_eq!(fake.availability(), Availability::Missing(failure));
        assert_eq!(
            fake.send().err().map(|e| Failure::from_io("none", &e)),
            Some(failure)
        );
        let fake = FakeSas {
            availability: Availability::Present,
            send: Ok(()),
            sends: 0.into(),
        };
        assert_eq!(fake.availability(), Availability::Present);
        assert!(fake.send().is_ok() && fake.send().is_ok());
        assert_eq!(fake.sends.into_inner(), 2);
    }

    /// `source` with its comments and its string and character literals blanked, so that only code remains.
    fn code_only(source: &str) -> String {
        let c: Vec<char> = source.chars().collect();
        let at = |i: usize| c.get(i).copied().unwrap_or('\0');
        let find =
            |from: usize, close: &[char]| (from..c.len()).find(|&j| c[j..].starts_with(close));
        let quoted = |mut j: usize, quote: char| {
            while j < c.len() && c[j] != quote {
                j += if c[j] == '\\' { 2 } else { 1 };
            }
            j + 1
        };
        let (mut out, mut i) = (String::new(), 0);
        while i < c.len() {
            let ident_before = i > 0 && (c[i - 1].is_alphanumeric() || c[i - 1] == '_');
            let hashes = c[i + 1..].iter().take_while(|&&h| h == '#').count();
            let end = match (c[i], at(i + 1)) {
                ('/', '/') => find(i, &['\n']).unwrap_or(c.len()),
                ('/', '*') => find(i + 2, &['*', '/']).map_or(c.len(), |j| j + 2),
                ('r', _) if !ident_before && at(i + 1 + hashes) == '"' => {
                    let close: Vec<char> = std::iter::once('"')
                        .chain(std::iter::repeat_n('#', hashes))
                        .collect();
                    find(i + 2 + hashes, &close).map_or(c.len(), |j| j + close.len())
                }
                ('"', _) => quoted(i + 1, '"'),
                ('\'', next) if next == '\\' || at(i + 2) == '\'' => quoted(i + 1, '\''),
                (code, _) => {
                    out.push(code);
                    i += 1;
                    continue;
                }
            };
            out.push(' ');
            i = end;
        }
        out
    }

    /// Whether `code` names the `windows` crate's `SendSAS` or glob-imports its `Identity` module.
    fn links_send_sas(code: &str) -> bool {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let named = code.match_indices("SendSAS").any(|(at, _)| {
            let before = code[..at].chars().next_back().is_none_or(|c| !ident(c));
            before && code[at + 7..].chars().next().is_none_or(|c| !ident(c))
        });
        named
            || code
                .split_whitespace()
                .collect::<String>()
                .contains("Identity::*")
    }

    fn sources(dir: &Path, found: &mut Vec<String>) {
        for path in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(std::fs::read_to_string(&path).unwrap());
            }
        }
    }

    #[test]
    fn nothing_links_send_sas() {
        for (code, links) in [
            (
                "use windows::Win32::Security::Authentication::Identity::SendSAS;",
                true,
            ),
            (
                "use windows::Win32::Security::Authentication::Identity :: *;",
                true,
            ),
            (
                "let f = s!(\"SendSAS\"); // SendSAS\n/* Identity::* */",
                false,
            ),
            (
                "let p = r#\"Identity::*\"#; let q = '\"'; type SendSas = ();",
                false,
            ),
        ] {
            assert_eq!(links_send_sas(&code_only(code)), links, "{code}");
        }
        let mut found = Vec::new();
        sources(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut found,
        );
        assert!(found.len() > 10, "the crate's sources were not found");
        assert!(
            !found
                .iter()
                .any(|source| links_send_sas(&code_only(source)))
        );
    }
}
