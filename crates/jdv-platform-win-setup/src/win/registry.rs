//! The Uninstall key.
//!
//! `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\JollyDV`, in the 64-bit view, written, read and deleted
//! with the installer's values. The uninstall commands name `powershell.exe` by its absolute path under the system
//! directory. Each failure is a named [`SystemError`] carrying the call and its code, as `spec/win32-contract.md`
//! lists them.

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::*;
use windows::core::{Owned, PCWSTR};

use super::process::system_dir;
use crate::names::UNINSTALL_KEY_NAME;
use crate::system::{SysResult, SystemError};

// #1521 adds these two to names.rs as UNINSTALL_DISPLAY_NAME and PUBLISHER; until it merges, its values are here.
/// The key's `DisplayName`.
const DISPLAY_NAME: &str = "JollyDV for Windows";
/// The key's `Publisher`.
const PUBLISHER: &str = "JollyDV";

#[rustfmt::skip]
fn failed(call: &str, code: u32) -> SystemError {
    let what = match code { 2 => "not found", 5 => "access denied: run elevated", 234 => "the value is too long", _ => "error" };
    SystemError(format!("{call}: {what} ({code})"))
}

fn check(call: &str, got: WIN32_ERROR) -> SysResult<()> {
    if got == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(failed(call, got.0))
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn key_path() -> Vec<u16> {
    wide(&format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{UNINSTALL_KEY_NAME}"
    ))
}

/// Creates the key if missing and sets every value, replacing what an earlier install wrote.
#[rustfmt::skip]
pub fn write(version: &str, install_dir: &str) -> SysResult<()> {
    let (key, system) = (key_path(), system_dir()?);
    let mut hkey = HKEY::default();
    // SAFETY: the subkey is NUL-terminated UTF-16 that outlives the call; no class, security attributes or
    // disposition; `hkey` is a live local the call writes.
    let got = unsafe {
        RegCreateKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(key.as_ptr()), None, PCWSTR::null(), REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY, None, &mut hkey, None)
    };
    check("RegCreateKeyExW", got)?;
    // SAFETY: the call succeeded, so the key handle is ours to close once, on drop.
    let hkey = unsafe { Owned::new(hkey) };
    for (name, value) in values(version, install_dir, &system) {
        let (kind, data) = match value {
            Value::Text(s) => (REG_SZ, wide(&s).iter().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>()),
            Value::Number(n) => (REG_DWORD, n.to_le_bytes().to_vec()),
        };
        let name_w = wide(name);
        // SAFETY: the key is open with KEY_SET_VALUE; the name is NUL-terminated UTF-16 and `data` the value's
        // bytes (a REG_SZ with its NUL), both outliving the call.
        let got = unsafe { RegSetValueExW(*hkey, PCWSTR(name_w.as_ptr()), None, kind, Some(&data)) };
        check(&format!("RegSetValueExW({name})"), got)?;
    }
    Ok(())
}

/// The key's `DisplayVersion` and `InstallLocation` (empty when missing), or `None` only when the key itself isn't
/// there, so a first install's refusal and the uninstall's lines see a key that lost its version (#1542 item 7).
pub fn read() -> SysResult<Option<(String, String)>> {
    if !exists()? {
        return Ok(None);
    }
    let version = value("DisplayVersion")?.unwrap_or_default();
    Ok(Some((
        version,
        value("InstallLocation")?.unwrap_or_default(),
    )))
}

/// Whether the key exists, in the 64-bit view.
fn exists() -> SysResult<bool> {
    let (key, mut hkey) = (key_path(), HKEY::default());
    // SAFETY: the subkey is NUL-terminated UTF-16 that outlives the call; `hkey` is a live local the call writes.
    let got = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            None,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if got == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    check("RegOpenKeyExW", got)?;
    // SAFETY: the call succeeded, so the key handle is ours to close once, here.
    drop(unsafe { Owned::new(hkey) });
    Ok(true)
}

/// Deletes the key; a key already gone is the outcome asked for.
pub fn delete() -> SysResult<()> {
    let key = key_path();
    // SAFETY: the subkey is NUL-terminated UTF-16 that outlives the call.
    let got = unsafe {
        RegDeleteKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            KEY_WOW64_64KEY.0,
            None,
        )
    };
    if got == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    check("RegDeleteKeyExW", got)
}

/// A string value of the key, `None` when the key or the value is missing.
#[rustfmt::skip]
fn value(name: &str) -> SysResult<Option<String>> {
    let (key, name_w) = (key_path(), wide(name));
    let mut buffer = [0u16; 1024];
    let mut bytes = (buffer.len() * 2) as u32;
    let flags = RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY;
    // SAFETY: the names are NUL-terminated UTF-16 that outlive the call; the data pointer is the live buffer of
    // `bytes` bytes, and `bytes` a live local the call updates. RRF_RT_REG_SZ makes the call NUL-terminate it.
    let got = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, PCWSTR(key.as_ptr()), PCWSTR(name_w.as_ptr()), flags, None,
            Some(buffer.as_mut_ptr().cast()), Some(&mut bytes))
    };
    if got == ERROR_FILE_NOT_FOUND { return Ok(None); }
    check(&format!("RegGetValueW({name})"), got)?;
    let units = (bytes as usize / 2).min(buffer.len());
    Ok(Some(String::from_utf16_lossy(&buffer[..units]).trim_end_matches('\0').to_owned()))
}

/// One value of the key.
#[derive(Debug, PartialEq, Eq)]
enum Value {
    Text(String),
    Number(u32),
}

/// The values, in the order they are written.
#[rustfmt::skip]
fn values(version: &str, install_dir: &str, system_dir: &str) -> Vec<(&'static str, Value)> {
    let text = |s: &str| Value::Text(s.to_owned());
    vec![
        ("DisplayName", text(DISPLAY_NAME)), ("DisplayVersion", text(version)), ("Publisher", text(PUBLISHER)),
        ("InstallLocation", text(install_dir)),
        ("UninstallString", Value::Text(command(system_dir, install_dir, false))),
        ("QuietUninstallString", Value::Text(command(system_dir, install_dir, true))),
        ("NoModify", Value::Number(1)), ("NoRepair", Value::Number(1)),
    ]
}

/// The installed `uninstall.ps1` through Windows PowerShell by its absolute path, `-Yes` for the quiet one.
fn command(system_dir: &str, install_dir: &str, quiet: bool) -> String {
    let (system, dir) = (
        system_dir.trim_end_matches('\\'),
        install_dir.trim_end_matches('\\'),
    );
    let yes = if quiet { " -Yes" } else { "" };
    format!(
        r#""{system}\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "{dir}\uninstall.ps1"{yes}"#
    )
}

#[cfg(test)]
#[rustfmt::skip]
mod tests {
    use super::{Value, command, values};

    #[test]
    fn the_commands_name_powershell_and_the_script_by_absolute_quoted_paths() {
        let (sys, dir) = (r"C:\Windows\system32", r"C:\Program Files\JollyDV");
        assert_eq!(command(sys, dir, false),
            r#""C:\Windows\system32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "C:\Program Files\JollyDV\uninstall.ps1""#);
        assert_eq!(command(r"C:\Windows\system32\", r"C:\Program Files\JollyDV\", true),
            r#""C:\Windows\system32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "C:\Program Files\JollyDV\uninstall.ps1" -Yes"#);
    }

    #[test]
    fn the_values_are_the_uninstall_keys() {
        let v = values("0.2.0", r"C:\Program Files\JollyDV", r"C:\Windows\system32");
        let names: Vec<&str> = v.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, ["DisplayName", "DisplayVersion", "Publisher", "InstallLocation", "UninstallString",
            "QuietUninstallString", "NoModify", "NoRepair"]);
        assert_eq!(v[0].1, Value::Text("JollyDV for Windows".into()));
        assert_eq!(v[1].1, Value::Text("0.2.0".into()));
        assert_eq!(v[2].1, Value::Text("JollyDV".into()));
        assert_eq!(v[3].1, Value::Text(r"C:\Program Files\JollyDV".into()));
        assert!(matches!(&v[5].1, Value::Text(s) if s.ends_with(" -Yes")));
        assert_eq!((&v[6].1, &v[7].1), (&Value::Number(1), &Value::Number(1)));
    }
}
