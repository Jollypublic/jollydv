//! Directories and access lists.
//!
//! A directory is created by one `CreateDirectoryW` call carrying its protected descriptor from SDDL, never created
//! and then secured; an object is read through one handle that doesn't follow a reparse point, and the plan judges
//! what it grants. Each failure names the call, the path and the code `spec/win32-contract.md` lists.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::*;
use windows::core::{BOOL, Owned, PCWSTR, PWSTR, w};

use crate::access::{Ace, name_accounts, principal, writers};
use crate::system::{DirAccess, Security, SysResult, SystemError, Walk, vdd_dir_seen};

/// The descriptors: owner Administrators, protected, one entry per principal inherited by everything inside.
fn sddl(access: DirAccess) -> PCWSTR {
    match access {
        DirAccess::Install => w!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"),
        DirAccess::Data => w!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
    }
}

#[rustfmt::skip]
fn failed(call: &str, path: &str, code: u32) -> SystemError {
    let what = match code {
        2 | 3 => "not found", 5 => "access denied: run elevated", 183 => "already exists",
        1307 => "Administrators can't be made the owner by this account", _ => "error",
    };
    SystemError(format!("{call} {path}: {what} ({code})"))
}

fn code(error: &windows::core::Error) -> u32 {
    WIN32_ERROR::from_error(error).map_or(error.code().0.cast_unsigned(), |c| c.0)
}

fn named<'a>(call: &'a str, path: &'a str) -> impl Fn(windows::core::Error) -> SystemError + 'a {
    move |e| failed(call, path, code(&e))
}

/// `path` as NUL-terminated UTF-16; a NUL inside it is refused, since Windows would use the shorter path before it.
#[rustfmt::skip]
fn wide(path: &str) -> SysResult<Vec<u16>> {
    if path.contains('\0') { return Err(failed("path", path, ERROR_INVALID_PARAMETER.0)); }
    Ok(path.encode_utf16().chain([0]).collect())
}

/// `access`'s descriptor, and its owner that frees it with `LocalFree` on drop.
#[rustfmt::skip]
fn descriptor(access: DirAccess, path: &str) -> SysResult<(PSECURITY_DESCRIPTOR, Owned<HLOCAL>)> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the SDDL is a NUL-terminated literal; `sd` is a live local the call writes; no size wanted.
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl(access), SDDL_REVISION_1, &mut sd, None) }
        .map_err(named("ConvertStringSecurityDescriptorToSecurityDescriptorW", path))?;
    // SAFETY: the call succeeded, so the descriptor is ours to free once, with LocalFree.
    Ok((sd, unsafe { Owned::new(HLOCAL(sd.0)) }))
}

/// Creates the one directory at `path` with `access`'s descriptor in the same call; "already exists" is its own
/// error, never trusted; the new directory is then checked to be empty.
pub fn create(path: &str, access: DirAccess) -> SysResult<()> {
    create_new(path, access).map_err(|(_, e)| e)
}

/// As [`create`], where anything already at `path` is an error and never adopted, a reparse point too (#1712).
/// Microsoft's page gives `CreateDirectoryW` 183 for a directory that exists, and doesn't say what the call
/// does at a link whose target is gone: so `path` is looked for as itself first, and what was made is checked after.
/// Something there that denies the look is there too ([`attributes`]): "already exists", never "run elevated".
#[rustfmt::skip]
pub fn create_absent(path: &str, access: DirAccess) -> SysResult<()> {
    if attributes(path)?.is_some() { return Err(SystemError(format!("create directory {path}: already exists"))); }
    create(path, access)?;
    let made = attributes(path)?.map(|attributes| attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT).0);
    if made == Some(FILE_ATTRIBUTE_DIRECTORY.0) { return Ok(()); }
    Err(SystemError(format!("create directory {path}: made through a link put there meanwhile, or gone again; nothing is removed")))
}

/// As [`create`], with `CreateDirectoryW`'s code beside its error (0 for any other failure), so the protected copy
/// can try another name on 183.
#[rustfmt::skip]
pub fn create_new(path: &str, access: DirAccess) -> Result<(), (u32, SystemError)> {
    let other = |e: SystemError| (0, e);
    let (name, (sd, _free)) = (wide(path).map_err(other)?, descriptor(access, path).map_err(other)?);
    let attributes = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
    // SAFETY: `name` is NUL-terminated UTF-16 and `attributes` points to the live descriptor; both outlive the call.
    unsafe { CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&raw const attributes)) }.map_err(|e| (code(&e), failed("CreateDirectoryW", path, code(&e))))?;
    if std::fs::read_dir(path).map_err(|e| other(SystemError(format!("read_dir {path}: {e}"))))?.next().is_some() {
        return Err(other(SystemError(format!("CreateDirectoryW {path}: the new directory isn't empty"))));
    }
    Ok(())
}

/// Sets a directory's protected access list to `access`'s again, through a handle that didn't follow a reparse
/// point; a reparse point or a file at `path` is refused.
#[rustfmt::skip]
pub fn set_access(path: &str, access: DirAccess) -> SysResult<()> {
    let (sd, _free) = descriptor(access, path)?;
    let (mut present, mut dacl, mut defaulted) = (BOOL(0), std::ptr::null_mut(), BOOL(0));
    // SAFETY: `sd` is the live descriptor; the three out-pointers are to live locals.
    unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) }.map_err(named("GetSecurityDescriptorDacl", path))?;
    // A NULL list would grant everyone everything: refused, though the installer's SDDL always holds one (#1533).
    if !present.as_bool() || dacl.is_null() { return Err(SystemError(format!("GetSecurityDescriptorDacl {path}: no access list"))); }
    let (handle, attributes) = open(path, WRITE_DAC.0)?.ok_or_else(|| failed("CreateFileW", path, 2))?;
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 || attributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
        return Err(SystemError(format!("SetSecurityInfo {path}: not a directory, or a reparse point")));
    }
    let info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    // SAFETY: the handle is open with WRITE_DAC; `dacl` points into the live descriptor.
    let set = unsafe { SetSecurityInfo(HANDLE(handle.as_raw_handle()), SE_FILE_OBJECT, info, None, None, Some(dacl), None) };
    if set != ERROR_SUCCESS { return Err(failed("SetSecurityInfo", path, set.0)); }
    Ok(())
}

/// Makes Administrators the owner of the file at `path`, the SID from the descriptors' `O:BA`, through
/// a handle that didn't follow a reparse point; a reparse point or a directory at `path` is refused before the call.
#[rustfmt::skip]
pub fn set_owner(path: &str) -> SysResult<()> {
    let (sd, _free) = descriptor(DirAccess::Install, path)?;
    let (mut owner, mut defaulted) = (PSID::default(), BOOL(0));
    // SAFETY: `sd` is the live descriptor; both out-pointers are to live locals.
    unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) }.map_err(named("GetSecurityDescriptorOwner", path))?;
    if owner.is_invalid() { return Err(SystemError(format!("GetSecurityDescriptorOwner {path}: no owner"))); }
    let (handle, attributes) = open(path, WRITE_OWNER.0)?.ok_or_else(|| failed("CreateFileW", path, 2))?;
    if attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY).0 != 0 {
        return Err(SystemError(format!("SetSecurityInfo {path}: a directory, or a reparse point")));
    }
    // SAFETY: the handle is open with WRITE_OWNER; `owner` points into the live descriptor.
    let set = unsafe { SetSecurityInfo(HANDLE(handle.as_raw_handle()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(owner), None, None, None) };
    if set != ERROR_SUCCESS { return Err(failed("SetSecurityInfo", path, set.0)); }
    Ok(())
}

/// The attributes of what is at `path`, looked at as itself; `None` when nothing is there. For the one path
/// `C:\VirtualDisplayDriver`: an open that is denied (5) says something is there, its attributes unread and so 0
/// (#1712).
pub fn attributes(path: &str) -> SysResult<Option<u32>> {
    let found = |found: Option<(OwnedHandle, u32)>| found.map(|(_, attributes)| attributes);
    vdd_dir_seen(open_coded(path, 0).map(found))
}

/// The object at `path` opened with READ_CONTROL, FILE_READ_ATTRIBUTES and `extra`, not following a reparse point,
/// and its attributes; `None` when nothing is there.
fn open(path: &str, extra: u32) -> SysResult<Option<(OwnedHandle, u32)>> {
    open_coded(path, extra).map_err(|(_, e)| e)
}

/// As [`open`], with `CreateFileW`'s code beside its error (0 for any other failure).
#[rustfmt::skip]
fn open_coded(path: &str, extra: u32) -> Result<Option<(OwnedHandle, u32)>, (u32, SystemError)> {
    let name = wide(path).map_err(|e| (0, e))?;
    let access = (READ_CONTROL | FILE_READ_ATTRIBUTES).0 | extra;
    let (share, flags) = (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    // SAFETY: `name` is NUL-terminated UTF-16 that outlives the call; no security attributes or template.
    let handle = match unsafe { CreateFileW(PCWSTR(name.as_ptr()), access, share, None, OPEN_EXISTING, flags, None) } {
        Ok(handle) => handle,
        Err(e) if matches!(code(&e), 2 | 3) => return Ok(None),
        Err(e) => return Err((code(&e), failed("CreateFileW", path, code(&e)))),
    };
    // SAFETY: the call succeeded, so the handle is new and ours alone; it is closed on drop.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle.0) };
    let (mut tag, size) = (FILE_ATTRIBUTE_TAG_INFO::default(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32);
    // SAFETY: the handle is open; the pointer is to the live `tag` of `size` bytes.
    unsafe { GetFileInformationByHandleEx(HANDLE(handle.as_raw_handle()), FileAttributeTagInfo, (&raw mut tag).cast(), size) }
        .map_err(|e| (0, named("GetFileInformationByHandleEx", path)(e)))?;
    Ok(Some((handle, tag.FileAttributes)))
}

/// The owner and writers of the object at `path` (a file or a directory, not followed if a reparse point), and its
/// attributes; `None` when nothing is there.
#[rustfmt::skip]
pub fn read(path: &str) -> SysResult<Option<(u32, Security)>> {
    let Some((handle, attributes)) = open(path, 0)? else { return Ok(None) };
    let (mut owner, mut dacl, mut sd) = (PSID::default(), std::ptr::null_mut(), PSECURITY_DESCRIPTOR::default());
    let (raw, wanted) = (HANDLE(handle.as_raw_handle()), OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION);
    // SAFETY: `raw` is open with READ_CONTROL; the three out-pointers are to live locals the call writes.
    let got = unsafe { GetSecurityInfo(raw, SE_FILE_OBJECT, wanted, Some(&mut owner), None, Some(&mut dacl), None, Some(&mut sd)) };
    if got != ERROR_SUCCESS { return Err(failed("GetSecurityInfo", path, got.0)); }
    // SAFETY: the call succeeded, so the descriptor is ours to free once; the owner and the list point into it.
    let _free = unsafe { Owned::new(HLOCAL(sd.0)) };
    // SAFETY: the owner is NULL or a SID in the live descriptor.
    let owner = principal(&unsafe { sid_text(owner, path) }?);
    if dacl.is_null() { return Ok(Some((attributes, name_accounts(writers(owner, None), account)))); }
    let mut aces = Vec::new();
    // SAFETY: a non-NULL ACL in the live descriptor.
    for index in 0..u32::from(unsafe { (*dacl).AceCount }) {
        let mut ace = std::ptr::null_mut();
        // SAFETY: `index` is below the ACL's count; `ace` is a live local the call writes.
        unsafe { GetAce(dacl, index, &mut ace) }.map_err(named("GetAce", path))?;
        // SAFETY: GetAce points into the live ACL at an entry starting with ACE_HEADER; only allow (0) and deny (1)
        // entries are read further, and they have ACCESS_ALLOWED_ACE's layout: the mask, then a SID at `SidStart`.
        // Another type's entry may be shorter than a mask, so nothing past its header is read (#1533).
        aces.push(unsafe {
            let (header, allowed) = (*ace.cast::<ACE_HEADER>(), ace.cast::<ACCESS_ALLOWED_ACE>());
            let inherit_only = header.AceFlags & INHERIT_ONLY_ACE.0 as u8 != 0;
            if header.AceType > 1 { Ace { kind: header.AceType, inherit_only, mask: 0, sid: String::new() } } else {
                Ace { kind: header.AceType, inherit_only, mask: (*allowed).Mask, sid: sid_text(PSID((&raw mut (*allowed).SidStart).cast()), path)? }
            }
        });
    }
    Ok(Some((attributes, name_accounts(writers(owner, Some(&aces)), account))))
}

/// `dir` and everything below it, each with its owner and writers, never entering a reparse point; and every reparse
/// point among them. Every path is returned, since the plan lists `--source` from it and judges each.
#[rustfmt::skip]
pub fn walk(dir: &str) -> SysResult<Walk> {
    let (mut objects, mut reparse, mut todo) = (Vec::new(), Vec::new(), vec![dir.to_owned()]);
    while let Some(path) = todo.pop() {
        let (attributes, security) = read(&path)?.ok_or_else(|| failed("CreateFileW", &path, 2))?;
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            reparse.push(path.clone());
        } else if attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
            let io = |e: std::io::Error| SystemError(format!("read_dir {path}: {e}"));
            for entry in std::fs::read_dir(&path).map_err(io)? {
                let name = entry.map_err(io)?.file_name();
                let name = name.to_str().ok_or_else(|| SystemError(format!("{path}: a name that isn't Unicode")))?;
                todo.push(format!("{path}{}{name}", if path.ends_with('\\') { "" } else { "\\" }));
            }
        }
        objects.push((path, security));
    }
    objects.sort_by(|a, b| a.0.cmp(&b.0));
    reparse.sort();
    Ok((objects, reparse))
}

/// The account a SID's text names, `DOMAIN\name` (the local name alone when there is no domain), for a refusal to
/// print beside the SID; `None` when either call fails, a SID no account maps to (1332) included.
#[rustfmt::skip]
fn account(sid: &str) -> Option<String> {
    let text: Vec<u16> = sid.encode_utf16().chain([0]).collect();
    let mut psid = PSID::default();
    // SAFETY: `text` is NUL-terminated UTF-16 that outlives the call; `psid` is a live local the call writes.
    unsafe { ConvertStringSidToSidW(PCWSTR(text.as_ptr()), &mut psid) }.ok()?;
    // SAFETY: the call succeeded, so the SID is ours to free once, with LocalFree.
    let _free = unsafe { Owned::new(HLOCAL(psid.0)) };
    let (mut name_len, mut domain_len, mut kind) = (0u32, 0u32, SID_NAME_USE::default());
    // SAFETY: `psid` is the live SID; no buffers, so the call only writes the sizes it needs into the live locals.
    let _ = unsafe { LookupAccountSidW(PCWSTR::null(), psid, None, &mut name_len, None, &mut domain_len, &mut kind) };
    if name_len == 0 { return None; }
    domain_len = domain_len.max(1);
    let (mut name, mut domain) = (vec![0u16; name_len as usize], vec![0u16; domain_len as usize]);
    // SAFETY: each buffer holds as many UTF-16 units as its length says; the locals outlive the call.
    unsafe { LookupAccountSidW(PCWSTR::null(), psid, Some(PWSTR(name.as_mut_ptr())), &mut name_len, Some(PWSTR(domain.as_mut_ptr())), &mut domain_len, &mut kind) }.ok()?;
    let (name, domain) = (String::from_utf16_lossy(name.get(..name_len as usize)?), String::from_utf16_lossy(domain.get(..domain_len as usize)?));
    Some(if domain.is_empty() { name } else { format!("{domain}\\{name}") })
}

/// A SID as text (`S-1-…`), or `(none)` for NULL.
///
/// # Safety
/// `sid` is NULL or a valid SID that stays alive during the call.
#[rustfmt::skip]
unsafe fn sid_text(sid: PSID, path: &str) -> SysResult<String> {
    if sid.is_invalid() { return Ok("(none)".to_owned()); }
    let mut text = PWSTR::null();
    // SAFETY: the caller's guarantee; `text` is a live local the call writes.
    unsafe { ConvertSidToStringSidW(sid, &mut text) }.map_err(named("ConvertSidToStringSidW", path))?;
    // SAFETY: the call succeeded: a NUL-terminated string it allocated, read once, then freed once with LocalFree.
    let (s, _free) = unsafe { (String::from_utf16_lossy(text.as_wide()), Owned::new(HLOCAL(text.0.cast()))) };
    Ok(s)
}

#[cfg(test)]
#[rustfmt::skip]
mod tests {
    use super::*;

    /// In a temporary directory, changing nothing else (#1712): a folder, a file and a junction whose
    /// target is gone are each refused as already there, and nothing is created behind the junction.
    #[test]
    fn a_path_that_holds_anything_is_never_created_over_or_through() {
        let root = std::env::temp_dir().join(format!("jdv-acl-{}", std::process::id()));
        let at = |name: &str| root.join(name).to_str().unwrap().to_owned();
        std::fs::create_dir_all(at("dir")).and_then(|()| std::fs::write(at("file"), b"x")).unwrap();
        let cmd = std::path::Path::new(&std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
        let linked = std::process::Command::new(cmd).args(["/C", "mklink", "/J", &at("link"), &at("gone")]).output().unwrap();
        let refused = ["dir", "file", "link"].map(|name| create_absent(&at(name), DirAccess::Install));
        let behind = root.join("gone").exists();
        let _ = std::fs::remove_dir(at("link")); // the junction itself
        std::fs::remove_dir_all(&root).unwrap();
        assert!(linked.status.success() && !behind, "mklink /J: {linked:?}; made behind the junction: {behind}");
        for result in refused { assert!(result.as_ref().is_err_and(|e| e.0.ends_with(": already exists")), "{result:?}"); }
    }

    /// A temporary directory of its own for `test`, made afresh.
    fn scratch(test: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("jdv-acl-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    /// A file the test wrote is then owned by Administrators.
    #[test]
    fn set_owner_makes_administrators_the_owner() {
        let root = scratch("owner");
        let file = root.join("file").to_str().unwrap().to_owned();
        std::fs::write(&file, b"x").unwrap();
        let (set, owner) = (set_owner(&file), read(&file).map(|r| r.map(|(_, s)| s.owner)));
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!((set, owner), (Ok(()), Ok(Some(crate::system::Principal::Administrators))));
    }

    /// A junction (its target gone) and a directory are each refused before the call.
    #[test]
    fn a_junction_and_a_directory_are_refused() {
        let root = scratch("refused");
        let at = |name: &str| root.join(name).to_str().unwrap().to_owned();
        std::fs::create_dir(at("dir")).unwrap();
        let cmd = std::path::Path::new(&std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
        let linked = std::process::Command::new(cmd).args(["/C", "mklink", "/J", &at("link"), &at("gone")]).output().unwrap();
        let refused = ["dir", "link"].map(|name| set_owner(&at(name)));
        let _ = std::fs::remove_dir(at("link")); // the junction itself
        std::fs::remove_dir_all(&root).unwrap();
        assert!(linked.status.success(), "mklink /J: {linked:?}");
        for result in refused { assert!(result.as_ref().is_err_and(|e| e.0.ends_with(": a directory, or a reparse point")), "{result:?}"); }
    }

    /// Nothing at the path is a named error, never done.
    #[test]
    fn a_missing_file_is_a_named_error() {
        let missing = r"C:\jdv-no-such-dir\setup-manifest.txt";
        assert_eq!(set_owner(missing), Err(SystemError(format!("CreateFileW {missing}: not found (2)"))));
    }
}
