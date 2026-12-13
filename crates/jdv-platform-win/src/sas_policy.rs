//! The attention sequence's policy value and its crash marker, the real calls (gates PA-04 and PA-65).
//!
//! [`SasPolicy::read`] reads the DWORD `SoftwareSASGeneration` under
//! `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` each time, never from memory, and gives it as
//! a [`Policy`] for [`decide`]. [`SasPolicy::write`] and [`SasPolicy::delete`] set and remove it around one
//! sequence. The marker, the DWORD `SasPolicyWritten` under the service's own
//! `HKLM\SYSTEM\CurrentControlSet\Services\<service>\Parameters`, says that a write may still be in place. The
//! service's name is always the caller's argument, the installer's constant, never a literal here. Nothing here
//! decides or orders the calls: `sas_guard` sets the marker, writes, deletes and clears it, and recovers at service
//! start. Nothing is cached, and each call opens its key and closes it before it returns.
//!
//! The seam and its fake build on every target; only `Win32SasPolicy` is `cfg(windows)`.
//!
//! [`decide`]: crate::sas_plan::decide

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::probe::Code;
use crate::sas_plan::Policy;

/// The policy value and the marker, each asked for each time; a failure is its Windows code.
pub trait SasPolicy {
    /// `SoftwareSASGeneration` as read now: a missing key or value is `Absent`; a value that is not a DWORD, and any
    /// other failure, is `Unreadable` with the code.
    fn read(&self) -> Policy;
    /// Sets `SoftwareSASGeneration` to the DWORD `value`.
    fn write(&self, value: u32) -> Result<(), u32>;
    /// Removes `SoftwareSASGeneration`; one already absent is success.
    fn delete(&self) -> Result<(), u32>;
    /// Whether `service`'s marker is set: present as a DWORD. A missing `Parameters` key or value is `false`.
    fn marker(&self, service: &str) -> Result<bool, u32>;
    /// Sets `service`'s marker to 1, creating its `Parameters` key when absent (the installer does not create it).
    fn set_marker(&self, service: &str) -> Result<(), u32>;
    /// Removes `service`'s marker; one already absent is success.
    fn clear_marker(&self, service: &str) -> Result<(), u32>;
}

/// One call of the seam, with its argument, as [`FakeSasPolicy`] records it and as its script names a failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    Read,
    Write(u32),
    Delete,
    Marker(String),
    SetMarker(String),
    ClearMarker(String),
}

/// The seam for tests: a policy value and the services' markers in memory, which the calls change as the registry
/// would. A call equal to one [`failing`](Fake::failing) names returns that code and changes nothing (a read gives
/// `Unreadable` with it); every call is recorded.
#[derive(Debug)]
pub struct FakeSasPolicy(Mutex<State>);

pub use FakeSasPolicy as Fake;

#[derive(Debug)]
struct State {
    policy: Policy,
    markers: BTreeSet<String>,
    failing: Vec<(Call, u32)>,
    calls: Vec<Call>,
}

impl FakeSasPolicy {
    /// The value starts as `policy`, with no marker set.
    pub fn new(policy: Policy) -> Self {
        let markers = BTreeSet::new();
        let (failing, calls) = (Vec::new(), Vec::new());
        Self(Mutex::new(State {
            policy,
            markers,
            failing,
            calls,
        }))
    }

    /// `service`'s marker starts set, as a crash between the write and the delete leaves it.
    pub fn with_marker(self, service: &str) -> Self {
        self.state().markers.insert(service.to_owned());
        self
    }

    /// Each call equal to `call` fails with `code`.
    pub fn failing(self, call: Call, code: u32) -> Self {
        self.state().failing.push((call, code));
        self
    }

    /// Changes the value from outside the seam, as an administrator or a Group Policy refresh would.
    pub fn set(&self, policy: Policy) {
        self.state().policy = policy;
    }

    /// The value now.
    pub fn policy(&self) -> Policy {
        self.state().policy
    }

    /// Whether `service`'s marker is set now.
    pub fn marked(&self, service: &str) -> bool {
        self.state().markers.contains(service)
    }

    /// The calls made, in order.
    pub fn calls(&self) -> Vec<Call> {
        self.state().calls.clone()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records `call`, then gives the state to change, or the code scripted for it.
    fn call(&self, call: Call) -> Result<MutexGuard<'_, State>, u32> {
        let mut state = self.state();
        let failing = state.failing.iter().find(|(c, _)| *c == call).map(|f| f.1);
        state.calls.push(call);
        failing.map_or(Ok(state), Err)
    }
}

impl SasPolicy for FakeSasPolicy {
    fn read(&self) -> Policy {
        self.call(Call::Read)
            .map_or_else(|code| Policy::Unreadable(Code::Win32(code)), |s| s.policy)
    }

    fn write(&self, value: u32) -> Result<(), u32> {
        self.call(Call::Write(value))?.policy = Policy::Value(value);
        Ok(())
    }

    fn delete(&self) -> Result<(), u32> {
        self.call(Call::Delete)?.policy = Policy::Absent;
        Ok(())
    }

    fn marker(&self, service: &str) -> Result<bool, u32> {
        Ok(self
            .call(Call::Marker(service.to_owned()))?
            .markers
            .contains(service))
    }

    fn set_marker(&self, service: &str) -> Result<(), u32> {
        let mut state = self.call(Call::SetMarker(service.to_owned()))?;
        state.markers.insert(service.to_owned());
        Ok(())
    }

    fn clear_marker(&self, service: &str) -> Result<(), u32> {
        self.call(Call::ClearMarker(service.to_owned()))?
            .markers
            .remove(service);
        Ok(())
    }
}

#[cfg(windows)]
pub use win32::{Win32SasPolicy, Win32SasPolicy as Win32};

#[cfg(windows)]
mod win32 {
    use windows::Win32::Foundation::{
        ERROR_DATATYPE_MISMATCH, ERROR_FILE_NOT_FOUND, ERROR_INVALID_NAME, ERROR_SUCCESS,
        WIN32_ERROR,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_CREATE_SUB_KEY, KEY_QUERY_VALUE, KEY_SET_VALUE,
        KEY_WOW64_64KEY, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, RRF_RT_REG_DWORD,
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
    };
    use windows::core::{PCWSTR, w};

    use super::SasPolicy;
    use crate::probe::Code;
    use crate::sas_plan::Policy;

    /// The policy value's key, under `HKEY_LOCAL_MACHINE`.
    const POLICY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    /// The services' keys, under `HKEY_LOCAL_MACHINE`.
    const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
    /// The marker's key, under the service's.
    const PARAMETERS: &str = "Parameters";
    const SAS: PCWSTR = w!("SoftwareSASGeneration");
    const MARKER: PCWSTR = w!("SasPolicyWritten");

    /// The seam as registry calls on `HKEY_LOCAL_MACHINE`: [`RegOpenKeyExW`], [`RegGetValueW`], [`RegSetValueExW`],
    /// [`RegDeleteValueW`] and, for the marker's key, [`RegCreateKeyExW`]; every key opened is closed again.
    ///
    /// [`RegOpenKeyExW`]: windows::Win32::System::Registry::RegOpenKeyExW
    /// [`RegGetValueW`]: windows::Win32::System::Registry::RegGetValueW
    /// [`RegSetValueExW`]: windows::Win32::System::Registry::RegSetValueExW
    /// [`RegDeleteValueW`]: windows::Win32::System::Registry::RegDeleteValueW
    /// [`RegCreateKeyExW`]: windows::Win32::System::Registry::RegCreateKeyExW
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Win32SasPolicy;

    impl SasPolicy for Win32SasPolicy {
        fn read(&self) -> Policy {
            read_at(HKEY_LOCAL_MACHINE, POLICY)
        }

        fn write(&self, value: u32) -> Result<(), u32> {
            set(HKEY_LOCAL_MACHINE, POLICY, SAS, value)
        }

        fn delete(&self) -> Result<(), u32> {
            unset(HKEY_LOCAL_MACHINE, POLICY, SAS)
        }

        fn marker(&self, service: &str) -> Result<bool, u32> {
            marker_at(HKEY_LOCAL_MACHINE, &service_key(service)?)
        }

        fn set_marker(&self, service: &str) -> Result<(), u32> {
            set_marker_at(HKEY_LOCAL_MACHINE, &service_key(service)?)
        }

        fn clear_marker(&self, service: &str) -> Result<(), u32> {
            clear_marker_at(HKEY_LOCAL_MACHINE, &service_key(service)?)
        }
    }

    /// `service`'s key under [`SERVICES`]. A name that is empty or holds a `\` or a NUL would name another key, so
    /// it is `ERROR_INVALID_NAME` before any call.
    fn service_key(service: &str) -> Result<String, u32> {
        if service.is_empty() || service.contains(['\\', '\0']) {
            return Err(ERROR_INVALID_NAME.0);
        }
        Ok(format!(r"{SERVICES}\{service}"))
    }

    /// `SoftwareSASGeneration` under `key` of `root`, as [`SasPolicy::read`] gives it.
    fn read_at(root: HKEY, key: &str) -> Policy {
        match get(root, key, SAS) {
            Ok(None) => Policy::Absent,
            Ok(Some(value)) => Policy::Value(value),
            Err(code) => Policy::Unreadable(Code::Win32(code)),
        }
    }

    /// Whether the marker is set under `service`, a service's key of `root`.
    fn marker_at(root: HKEY, service: &str) -> Result<bool, u32> {
        get(root, &format!(r"{service}\{PARAMETERS}"), MARKER).map(|value| value.is_some())
    }

    /// Sets the marker under `service`, which must exist; only its `Parameters` key is created.
    fn set_marker_at(root: HKEY, service: &str) -> Result<(), u32> {
        let service =
            Key::open(root, service, KEY_CREATE_SUB_KEY)?.ok_or(ERROR_FILE_NOT_FOUND.0)?;
        service.create(PARAMETERS)?.put(MARKER, 1)
    }

    fn clear_marker_at(root: HKEY, service: &str) -> Result<(), u32> {
        unset(root, &format!(r"{service}\{PARAMETERS}"), MARKER)
    }

    /// The DWORD `name` under `key` of `root`; `None` when the value or the key is absent.
    fn get(root: HKEY, key: &str, name: PCWSTR) -> Result<Option<u32>, u32> {
        Key::open(root, key, KEY_QUERY_VALUE)?.map_or(Ok(None), |key| key.get(name))
    }

    /// Sets the DWORD `name` under `key` of `root`, which must exist.
    fn set(root: HKEY, key: &str, name: PCWSTR, value: u32) -> Result<(), u32> {
        Key::open(root, key, KEY_SET_VALUE)?
            .ok_or(ERROR_FILE_NOT_FOUND.0)?
            .put(name, value)
    }

    /// Removes `name` under `key` of `root`; an absent value or key is success.
    fn unset(root: HKEY, key: &str, name: PCWSTR) -> Result<(), u32> {
        Key::open(root, key, KEY_SET_VALUE)?.map_or(Ok(()), |key| key.remove(name))
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    fn check(result: WIN32_ERROR) -> Result<(), u32> {
        if result == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(result.0)
        }
    }

    /// An open registry key, closed when dropped.
    struct Key(HKEY);

    impl Key {
        /// `path` under `root`, opened for `access` in the 64-bit view, as every key here is (so a 32-bit build reads
        /// and writes the keys Windows reads); `None` when it is absent.
        fn open(root: HKEY, path: &str, access: REG_SAM_FLAGS) -> Result<Option<Self>, u32> {
            let (path, mut key) = (wide(path), HKEY::default());
            let access = access | KEY_WOW64_64KEY;
            // SAFETY: `path` is NUL-terminated UTF-16 that outlives the call; `key` is a live HKEY the call writes.
            match unsafe { RegOpenKeyExW(root, PCWSTR(path.as_ptr()), None, access, &mut key) } {
                ERROR_SUCCESS => Ok(Some(Self(key))),
                ERROR_FILE_NOT_FOUND => Ok(None),
                error => Err(error.0),
            }
        }

        /// The subkey `name`, created when it is absent, opened to set values.
        fn create(&self, name: &str) -> Result<Self, u32> {
            let (name, mut key) = (wide(name), HKEY::default());
            let (class, options) = (PCWSTR::null(), REG_OPTION_NON_VOLATILE);
            // SAFETY: `self.0` is open with KEY_CREATE_SUB_KEY; `name` is NUL-terminated UTF-16 that outlives the
            // call; no class, security attributes or disposition; `key` is a live HKEY the call writes.
            let made = unsafe {
                let name = PCWSTR(name.as_ptr());
                RegCreateKeyExW(
                    self.0,
                    name,
                    None,
                    class,
                    options,
                    KEY_SET_VALUE | KEY_WOW64_64KEY,
                    None,
                    &mut key,
                    None,
                )
            };
            check(made).map(|()| Self(key))
        }

        /// The DWORD `name`; `None` when it is absent. A value of another type is `ERROR_UNSUPPORTED_TYPE`, and a read
        /// that gives other than four bytes `ERROR_DATATYPE_MISMATCH`.
        fn get(&self, name: PCWSTR) -> Result<Option<u32>, u32> {
            let (mut value, mut bytes) = (0u32, size_of::<u32>() as u32);
            let (data, size) = (Some((&raw mut value).cast()), Some(&raw mut bytes));
            // SAFETY: `self.0` is open with KEY_QUERY_VALUE; `name` is a NUL-terminated literal; `data` points to
            // `value`, a live u32 of `bytes` bytes, the most a REG_DWORD (all RRF_RT_REG_DWORD accepts) needs; `size`
            // points to `bytes`, which the call writes.
            let read = unsafe {
                RegGetValueW(
                    self.0,
                    PCWSTR::null(),
                    name,
                    RRF_RT_REG_DWORD,
                    None,
                    data,
                    size,
                )
            };
            match read {
                ERROR_SUCCESS if bytes == 4 => Ok(Some(value)),
                ERROR_SUCCESS => Err(ERROR_DATATYPE_MISMATCH.0),
                ERROR_FILE_NOT_FOUND => Ok(None),
                error => Err(error.0),
            }
        }

        fn put(&self, name: PCWSTR, value: u32) -> Result<(), u32> {
            let data = value.to_le_bytes();
            // SAFETY: `self.0` is open with KEY_SET_VALUE; `name` is a NUL-terminated literal; `data` is the DWORD's
            // four bytes, live for the call.
            check(unsafe { RegSetValueExW(self.0, name, None, REG_DWORD, Some(&data[..])) })
        }

        /// Removes `name`; an absent value is success.
        fn remove(&self, name: PCWSTR) -> Result<(), u32> {
            // SAFETY: `self.0` is open with KEY_SET_VALUE; `name` is a NUL-terminated literal.
            match unsafe { RegDeleteValueW(self.0, name) } {
                ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
                error => Err(error.0),
            }
        }
    }

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful RegOpenKeyExW or RegCreateKeyExW and is closed once, here; a
            // failure leaves nothing to undo.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }

    #[cfg(test)]
    mod tests {
        use windows::Win32::Foundation::ERROR_UNSUPPORTED_TYPE;
        use windows::Win32::System::Registry::{HKEY_CURRENT_USER, REG_SZ, RegDeleteTreeW};

        use super::*;

        const ROOT: HKEY = HKEY_CURRENT_USER;

        /// A key of the current user's that the test creates, and removes with all under it on drop. It stands for
        /// the policy value's key or for a service's, so no test touches the real ones.
        struct Scratch(String);

        impl Scratch {
            fn new(test: &str) -> Self {
                let name = format!("jdv-sas-policy-test-{}-{test}", std::process::id());
                let software = Key::open(ROOT, "Software", KEY_CREATE_SUB_KEY)
                    .unwrap()
                    .unwrap();
                software.create(&name).unwrap();
                Self(format!(r"Software\{name}"))
            }

            fn under(&self, name: &str) -> String {
                format!(r"{}\{name}", self.0)
            }
        }

        impl Drop for Scratch {
            fn drop(&mut self) {
                let path = wide(&self.0);
                // SAFETY: `path` is NUL-terminated UTF-16 that outlives the call.
                let _ = unsafe { RegDeleteTreeW(ROOT, PCWSTR(path.as_ptr())) };
            }
        }

        #[test]
        fn a_missing_value_is_absent() {
            let scratch = Scratch::new("missing");
            assert_eq!(read_at(ROOT, &scratch.0), Policy::Absent);
            assert_eq!(
                read_at(ROOT, &scratch.under("absent")),
                Policy::Absent,
                "a missing key"
            );
        }

        #[test]
        fn write_then_read_gives_3() {
            let scratch = Scratch::new("write");
            set(ROOT, &scratch.0, SAS, 3).unwrap();
            assert_eq!(read_at(ROOT, &scratch.0), Policy::Value(3));
            unset(ROOT, &scratch.0, SAS).unwrap();
            assert_eq!(read_at(ROOT, &scratch.0), Policy::Absent);
            let missing = scratch.under("absent");
            assert_eq!(
                set(ROOT, &missing, SAS, 3),
                Err(ERROR_FILE_NOT_FOUND.0),
                "the key isn't made"
            );
        }

        #[test]
        fn deleting_an_absent_value_succeeds() {
            let scratch = Scratch::new("delete");
            assert_eq!(unset(ROOT, &scratch.0, SAS), Ok(()));
            assert_eq!(
                unset(ROOT, &scratch.under("absent"), SAS),
                Ok(()),
                "a missing key"
            );
        }

        #[test]
        fn a_string_is_unreadable() {
            let scratch = Scratch::new("string");
            let key = Key::open(ROOT, &scratch.0, KEY_SET_VALUE).unwrap().unwrap();
            // "3" and its NUL, four bytes as a DWORD has, so only the type is wrong.
            let text: Vec<u8> = "3\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
            // SAFETY: `key` is open with KEY_SET_VALUE; `SAS` is a NUL-terminated literal; `text` is live for the
            // call.
            let made = unsafe { RegSetValueExW(key.0, SAS, None, REG_SZ, Some(&text[..])) };
            assert_eq!(made, ERROR_SUCCESS);
            let code = Code::Win32(ERROR_UNSUPPORTED_TYPE.0);
            assert_eq!(read_at(ROOT, &scratch.0), Policy::Unreadable(code));
        }

        #[test]
        fn the_marker_round_trips_and_creates_its_key() {
            // The scratch key stands for the service's, with no `Parameters` under it yet.
            let scratch = Scratch::new("marker");
            let (service, parameters) = (&scratch.0, scratch.under(PARAMETERS));
            assert!(
                Key::open(ROOT, &parameters, KEY_QUERY_VALUE)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(marker_at(ROOT, service), Ok(false));
            set_marker_at(ROOT, service).unwrap();
            assert!(
                Key::open(ROOT, &parameters, KEY_QUERY_VALUE)
                    .unwrap()
                    .is_some()
            );
            assert_eq!(get(ROOT, &parameters, MARKER), Ok(Some(1)));
            assert_eq!(marker_at(ROOT, service), Ok(true));
            assert_eq!(clear_marker_at(ROOT, service), Ok(()));
            assert_eq!(marker_at(ROOT, service), Ok(false));
            assert_eq!(clear_marker_at(ROOT, service), Ok(()), "already clear");

            // A service with no key gets none: only `Parameters` is ever created.
            let missing = scratch.under("no-such-service");
            assert_eq!(set_marker_at(ROOT, &missing), Err(ERROR_FILE_NOT_FOUND.0));
            assert!(
                Key::open(ROOT, &missing, KEY_QUERY_VALUE)
                    .unwrap()
                    .is_none()
            );
            // A name that would name another key is refused before any call.
            let svc = r"SYSTEM\CurrentControlSet\Services\svc";
            assert_eq!(service_key("svc").as_deref(), Ok(svc));
            for name in ["", r"svc\Parameters", "svc\0"] {
                assert_eq!(service_key(name), Err(ERROR_INVALID_NAME.0), "{name:?}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fake_scripts_each_state() {
        let svc = || "svc".to_owned();
        // Absent: written, read back, deleted, and deleted again; the marker set and cleared, per service.
        let fake = FakeSasPolicy::new(Policy::Absent);
        assert_eq!(fake.read(), Policy::Absent);
        assert_eq!(fake.set_marker("svc"), Ok(()));
        assert_eq!(
            (fake.marker("svc"), fake.marker("other")),
            (Ok(true), Ok(false))
        );
        assert_eq!(fake.write(3), Ok(()));
        assert_eq!(
            (fake.read(), fake.policy()),
            (Policy::Value(3), Policy::Value(3))
        );
        assert_eq!((fake.delete(), fake.delete()), (Ok(()), Ok(())));
        assert_eq!(fake.clear_marker("svc"), Ok(()));
        assert_eq!((fake.read(), fake.marked("svc")), (Policy::Absent, false));
        let calls = [Call::Read, Call::SetMarker(svc()), Call::Marker(svc())];
        let calls =
            calls
                .into_iter()
                .chain([Call::Marker("other".into()), Call::Write(3), Call::Read]);
        let calls = calls.chain([
            Call::Delete,
            Call::Delete,
            Call::ClearMarker(svc()),
            Call::Read,
        ]);
        assert_eq!(fake.calls(), calls.collect::<Vec<_>>());

        // An unreadable value and a marker left set; a scripted failure changes nothing, and fails only that call.
        let unreadable = Policy::Unreadable(Code::Win32(1630));
        let fake = FakeSasPolicy::new(unreadable).with_marker("svc");
        let fake = fake.failing(Call::Write(3), 5).failing(Call::Delete, 6);
        let fake = fake
            .failing(Call::ClearMarker(svc()), 7)
            .failing(Call::Marker(svc()), 8);
        assert_eq!(fake.read(), unreadable);
        assert_eq!((fake.write(3), fake.read()), (Err(5), unreadable));
        assert_eq!(
            (fake.clear_marker("svc"), fake.marked("svc")),
            (Err(7), true)
        );
        assert_eq!(
            (fake.marker("svc"), fake.marker("other")),
            (Err(8), Ok(false))
        );
        assert_eq!(fake.write(1), Ok(()));
        assert_eq!((fake.delete(), fake.read()), (Err(6), Policy::Value(1)));

        // A value changed from outside, as a Group Policy refresh would, is what the next read gives; a failed read
        // is unreadable with its code.
        let fake = FakeSasPolicy::new(Policy::Value(2)).failing(Call::SetMarker(svc()), 5);
        assert_eq!(
            (fake.set_marker("svc"), fake.marked("svc")),
            (Err(5), false)
        );
        fake.set(Policy::Value(3));
        assert_eq!(fake.read(), Policy::Value(3));
        let fake = FakeSasPolicy::new(Policy::Value(3)).failing(Call::Read, 2);
        assert_eq!(fake.read(), Policy::Unreadable(Code::Win32(2)));
    }
}
