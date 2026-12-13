//! The data directory's path and its check. A user may create a folder in `C:\ProgramData` and own it, so `jdvd` takes
//! its data and TLS directories' [`DirFacts`] and [`judge`]s them before any read or write. The `DataDir` seam,
//! its fake and `judge` build on every target; only `Win32DataDir` is `cfg(windows)`. A missing one is created with its
//! list given at creation, then checked like a found one.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::membership::{ADMINISTRATORS, Sid};

/// SYSTEM, S-1-5-18: revision 1, one sub-authority, the NT authority (5), then 18, little-endian.
pub(crate) const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];

/// `ERROR_FILE_NOT_FOUND`, `CreateFileW`'s code for a missing directory: the fake's answer for an unscripted path.
pub const NOT_FOUND: u32 = 2;

/// One entry of a directory's access list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// `ACCESS_ALLOWED_ACE_TYPE`: the SID and the mask it is granted.
    Allow(Sid, u32),
    /// `ACCESS_DENIED_ACE_TYPE`.
    Deny(Sid),
    /// Any other `AceType`. It may grant to a SID this reader does not decode, so [`judge`] refuses it.
    Other(u8),
}

/// What [`judge`] needs of a directory, read from one handle that did not follow a reparse point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirFacts {
    /// `FILE_ATTRIBUTE_REPARSE_POINT` is set: a junction, a symbolic link or another reparse point.
    pub reparse_point: bool,
    /// `FILE_ATTRIBUTE_DIRECTORY` is set: not a file at the path (#1516 c).
    pub directory: bool,
    /// The owner; empty when the security descriptor names none.
    pub owner: Sid,
    /// The access list; `None` for a NULL DACL, which grants everyone everything.
    pub dacl: Option<Vec<Entry>>,
}

/// Why [`judge`] refused a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirRefused {
    ReparsePoint,
    NotDirectory,
    /// The owner, neither SYSTEM nor Administrators.
    Owner(Sid),
    NullDacl,
    /// An allow entry for another SID, with its mask.
    Grants(Sid, u32),
    /// An entry of this `AceType`, neither allow nor deny.
    UnknownEntry(u8),
}

/// One entry from its `AceType`. `grant` reads the SID and the mask, and is called for an allow (0) or a deny (1)
/// entry only: an entry of another type may be shorter than a mask, so nothing past its header is read.
#[cfg(any(windows, test))]
pub(crate) fn entry(kind: u8, grant: impl FnOnce() -> (Sid, u32)) -> Entry {
    match kind {
        0 => {
            let (sid, mask) = grant();
            Entry::Allow(sid, mask)
        }
        1 => Entry::Deny(grant().0),
        other => Entry::Other(other),
    }
}

/// SYSTEM or Administrators, the two SIDs `jdvd` trusts as owners and in allow entries (also `trusted::judge`'s).
pub(crate) fn trusted(sid: &Sid) -> bool {
    sid.as_bytes() == SYSTEM || sid == &ADMINISTRATORS
}

/// Passes a directory that is not a reparse point, is a directory, is owned by SYSTEM or Administrators, and has an access list
/// (an empty one grants nothing) whose allow entries name only those two, for any right. Deny entries pass.
pub fn judge(facts: &DirFacts) -> Result<(), DirRefused> {
    if facts.reparse_point {
        return Err(DirRefused::ReparsePoint);
    }
    if !facts.directory {
        return Err(DirRefused::NotDirectory);
    }
    if !trusted(&facts.owner) {
        return Err(DirRefused::Owner(facts.owner.clone()));
    }
    for entry in facts.dacl.as_ref().ok_or(DirRefused::NullDacl)? {
        match entry {
            Entry::Allow(sid, mask) if !trusted(sid) => {
                return Err(DirRefused::Grants(sid.clone(), *mask));
            }
            Entry::Other(kind) => return Err(DirRefused::UnknownEntry(*kind)),
            Entry::Allow(..) | Entry::Deny(_) => {}
        }
    }
    Ok(())
}

/// What [`DataDir::create`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Created {
    /// Made now, with the protected list.
    New,
    /// "Already exists": neither success nor an error. The caller checks it with `facts` and `judge`, never trusts it.
    Existed,
}

/// Where the data directory goes, a directory's facts, and creating one.
pub trait DataDir {
    /// The machine's ProgramData folder.
    fn program_data(&self) -> Result<PathBuf, u32>;
    /// The facts of the directory at `path`, or the failed call's code.
    fn facts(&self, path: &Path) -> Result<DirFacts, u32>;
    /// Makes the one missing directory at `path`, never its parents, or reports that it exists; any other failure
    /// is its code.
    fn create(&self, path: &Path) -> Result<Created, u32>;
}

/// The seam for tests: its ProgramData folder, and each scripted path's answers: facts ([`NOT_FOUND`] for any
/// other path) and `create` ([`Created::New`] for any other).
#[derive(Clone, Debug, Default)]
pub struct FakeDataDir {
    pub program_data: PathBuf,
    pub facts: HashMap<PathBuf, Result<DirFacts, u32>>,
    pub create: HashMap<PathBuf, Result<Created, u32>>,
}

impl DataDir for FakeDataDir {
    fn program_data(&self) -> Result<PathBuf, u32> {
        Ok(self.program_data.clone())
    }

    fn facts(&self, path: &Path) -> Result<DirFacts, u32> {
        self.facts.get(path).cloned().unwrap_or(Err(NOT_FOUND))
    }

    fn create(&self, path: &Path) -> Result<Created, u32> {
        self.create.get(path).cloned().unwrap_or(Ok(Created::New))
    }
}

#[cfg(windows)]
pub use win32::{Win32DataDir, Win32DataDir as Win32};
#[cfg(windows)]
pub(crate) use win32::{code, sid};

#[cfg(windows)]
mod win32 {
    use std::ffi::{OsString, c_void};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};

    use windows::Win32::Foundation::*;
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT,
    };
    use windows::Win32::Security::*;
    use windows::Win32::Storage::FileSystem::*;
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
    use windows::core::{Owned, PCWSTR, w};

    use super::{Created, DataDir, DirFacts, Entry, entry};
    use crate::membership::Sid;

    /// The seam as Win32 calls: [`SHGetKnownFolderPath`]; [`CreateFileW`], then [`GetFileInformationByHandleEx`]
    /// and [`GetSecurityInfo`] on that one handle, never the path again; [`CreateDirectoryW`] with [`LIST`].
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Win32DataDir;

    impl Win32DataDir {
        /// The object at `path`, opened once as itself (a reparse point is not followed) for reading its attributes
        /// and its security, and for `extra`, sharing `share`; with its facts, each read from that handle and never
        /// from the path again. The handle is returned for a caller that reads more from it (`trusted`).
        pub(crate) fn opened(
            path: &Path,
            extra: u32,
            share: FILE_SHARE_MODE,
        ) -> Result<(OwnedHandle, DirFacts), u32> {
            let wide = wide(path)?;
            // FILE_READ_ATTRIBUTES for FileAttributeTagInfo; READ_CONTROL for GetSecurityInfo.
            let access = (READ_CONTROL | FILE_READ_ATTRIBUTES).0 | extra;
            let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
            let name = PCWSTR(wide.as_ptr());
            // SAFETY: `name` is NUL-terminated UTF-16 that outlives the call; no security attributes or template.
            let handle =
                unsafe { CreateFileW(name, access, share, None, OPEN_EXISTING, flags, None) }
                    .map_err(|e| code(&e))?;
            // SAFETY: the call succeeded, so the handle is new and ours alone; it is closed on every return.
            let handle = unsafe { OwnedHandle::from_raw_handle(handle.0) };
            let raw = HANDLE(handle.as_raw_handle());
            let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
            let info = (&raw mut tag).cast();
            let size = size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32;
            // SAFETY: `raw` is open; `info` points to the live `tag` of `size` bytes.
            unsafe { GetFileInformationByHandleEx(raw, FileAttributeTagInfo, info, size) }
                .map_err(|e| code(&e))?;
            let mut owner = PSID::default();
            let mut dacl = std::ptr::null_mut();
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let (o, d, out) = (Some(&raw mut owner), Some(&raw mut dacl), Some(&raw mut sd));
            let wanted = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
            // SAFETY: `raw` is open with READ_CONTROL; the three out-pointers are to live locals the call writes.
            let read =
                unsafe { GetSecurityInfo(raw, SE_FILE_OBJECT, wanted, o, None, d, None, out) };
            if read != ERROR_SUCCESS {
                return Err(read.0);
            }
            // SAFETY: the call succeeded, so the descriptor is ours to free once, when this returns. The owner and
            // the list point into it.
            let _descriptor = unsafe { Owned::new(HLOCAL(sd.0)) };
            // SAFETY: NULL, or a SID in the live descriptor.
            let owner = unsafe { sid(owner) };
            // SAFETY: a non-NULL ACL in the live descriptor.
            let dacl = (!dacl.is_null())
                .then(|| unsafe { entries(dacl) })
                .transpose()?;
            let reparse_point = tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0;
            let directory = tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
            let facts = DirFacts {
                reparse_point,
                directory,
                owner,
                dacl,
            };
            Ok((handle, facts))
        }
    }

    impl DataDir for Win32DataDir {
        fn program_data(&self) -> Result<PathBuf, u32> {
            // SAFETY: a GUID constant and no token. Microsoft says to free the out-pointer with CoTaskMemFree
            // whether the call succeeds or not; on a failure the wrapper returns only the error, so a buffer it may
            // have held can't be freed. At worst that is one small leak on a start that then stops (#1516 a).
            let path =
                unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None) }
                    .map_err(|e| code(&e))?;
            // SAFETY: the call succeeded, so `path` is a NUL-terminated string it allocated.
            let text = OsString::from_wide(unsafe { path.as_wide() });
            // SAFETY: the call's buffer, freed once, here, and not read afterwards.
            unsafe { CoTaskMemFree(Some(path.0.cast_const().cast())) };
            Ok(PathBuf::from(text))
        }

        fn facts(&self, path: &Path) -> Result<DirFacts, u32> {
            let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
            Self::opened(path, 0, share).map(|(_, facts)| facts)
        }

        fn create(&self, path: &Path) -> Result<Created, u32> {
            let wide = wide(path)?;
            let mut sd = PSECURITY_DESCRIPTOR::default();
            // SAFETY: `LIST` is a NUL-terminated literal; `sd` is a live local the call writes; no size wanted.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    LIST,
                    SDDL_REVISION_1,
                    &mut sd,
                    None,
                )
            }
            .map_err(|e| code(&e))?;
            // SAFETY: the call succeeded, so the descriptor is ours to free once, with LocalFree, when this returns.
            let _descriptor = unsafe { Owned::new(HLOCAL(sd.0)) };
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: false.into(),
            };
            // SAFETY: `wide` is NUL-terminated UTF-16 and `attributes` points to the live descriptor; both outlive
            // the call. It makes the last component only, so a missing parent is an error.
            match unsafe { CreateDirectoryW(PCWSTR(wide.as_ptr()), Some(&raw const attributes)) } {
                Ok(()) => Ok(Created::New),
                Err(e) if code(&e) == ERROR_ALREADY_EXISTS.0 => Ok(Created::Existed),
                Err(e) => Err(code(&e)),
            }
        }
    }

    /// The list a created directory gets, protected from inheritance, so it never has the parent's entries: full
    /// control for SYSTEM and Administrators only, inherited by everything inside, and no CREATOR OWNER entry. No
    /// owner is named: the creator's default applies, and `judge` checks it (an administrator can't name SYSTEM).
    const LIST: PCWSTR = w!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");

    /// `path` as NUL-terminated UTF-16; a NUL inside it is `ERROR_INVALID_PARAMETER`, since Windows would use the
    /// shorter path before it.
    fn wide(path: &Path) -> Result<Vec<u16>, u32> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        if wide[..wide.len() - 1].contains(&0) {
            return Err(ERROR_INVALID_PARAMETER.0);
        }
        Ok(wide)
    }

    /// A failed call's code as `GetLastError` gave it.
    pub(crate) fn code(error: &windows::core::Error) -> u32 {
        WIN32_ERROR::from_error(error).map_or(error.code().0.cast_unsigned(), |c| c.0)
    }

    /// The entries of the ACL at `acl`, each allow or deny entry's SID copied.
    ///
    /// # Safety
    /// `acl` points to a valid ACL that stays alive during the call.
    unsafe fn entries(acl: *const ACL) -> Result<Vec<Entry>, u32> {
        // SAFETY: the caller's guarantee.
        let count = u32::from(unsafe { (*acl).AceCount });
        let mut entries = Vec::new();
        for index in 0..count {
            let mut ace: *mut c_void = std::ptr::null_mut();
            // SAFETY: `index` is below the ACL's count; `ace` is a live pointer the call writes.
            unsafe { GetAce(acl, index, &mut ace) }.map_err(|e| code(&e))?;
            // SAFETY: GetAce points into the live ACL, at an entry that starts with an ACE_HEADER.
            let kind = unsafe { (*ace.cast::<ACE_HEADER>()).AceType };
            entries.push(entry(kind, || {
                let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                // SAFETY: `entry` calls this for allow (0) and deny (1) entries only, and they have
                // ACCESS_ALLOWED_ACE's layout: the mask, then a SID at `SidStart`, in the live ACL.
                unsafe { (sid(PSID((&raw mut (*ace).SidStart).cast())), (*ace).Mask) }
            }));
        }
        Ok(entries)
    }

    /// A copy of the SID at `psid`; empty for NULL.
    ///
    /// # Safety
    /// `psid` is NULL or points to a valid SID that stays alive during the call.
    pub(crate) unsafe fn sid(psid: PSID) -> Sid {
        if psid.is_invalid() {
            return Sid::new(Vec::new());
        }
        // SAFETY: the caller's guarantee; GetLengthSid gives the SID's length in bytes.
        let len = unsafe { GetLengthSid(psid) } as usize;
        // SAFETY: the SID's `len` bytes are readable, per the caller's guarantee.
        Sid::new(unsafe { std::slice::from_raw_parts(psid.0.cast::<u8>(), len) }.to_vec())
    }

    #[cfg(test)]
    mod tests {
        use std::ffi::OsStr;

        use super::*;
        use crate::datadir::{SYSTEM, judge};

        /// A path under the runner's temporary folder that does not exist yet.
        fn missing(name: &str) -> PathBuf {
            std::env::temp_dir().join(format!("jdv-datadir-{name}-{}", std::process::id()))
        }

        #[test]
        fn a_created_directory_passes_judge() {
            let dir = missing("created");
            assert_eq!(Win32DataDir.create(&dir), Ok(Created::New));
            let facts = Win32DataDir.facts(&dir);
            std::fs::remove_dir(&dir).expect("remove the directory");
            // The runner's own owner is not jdvd's: compared only as SYSTEM, the owner jdvd's create gives.
            let mut facts = facts.expect("facts");
            facts.owner = Sid::new(SYSTEM.to_vec());
            assert_eq!(judge(&facts), Ok(()));
        }

        #[test]
        fn creating_twice_reports_existed() {
            let dir = missing("twice");
            let (first, second) = (Win32DataDir.create(&dir), Win32DataDir.create(&dir));
            std::fs::remove_dir(&dir).expect("remove the directory");
            assert_eq!((first, second), (Ok(Created::New), Ok(Created::Existed)));
        }

        #[test]
        fn a_missing_parent_is_an_error_not_a_tree() {
            let parent = missing("parent");
            let made = Win32DataDir.create(&parent.join("child"));
            assert_eq!(made, Err(ERROR_PATH_NOT_FOUND.0));
            assert!(!parent.exists());
        }

        /// A new directory under the runner's temporary folder.
        fn scratch(name: &str) -> PathBuf {
            let dir =
                std::env::temp_dir().join(format!("jdv-datadir-{name}-{}", std::process::id()));
            std::fs::create_dir(&dir).expect("create the directory");
            dir
        }

        #[test]
        fn program_data_is_absolute() {
            assert!(
                Win32DataDir
                    .program_data()
                    .expect("ProgramData")
                    .is_absolute()
            );
        }

        #[test]
        fn a_directory_the_runner_made_is_refused() {
            let dir = scratch("made");
            let facts = Win32DataDir.facts(&dir);
            std::fs::remove_dir(&dir).expect("remove the directory");
            assert!(judge(&facts.expect("facts")).is_err());
        }

        #[test]
        fn a_junction_is_seen_as_a_reparse_point() {
            let target = scratch("target");
            let link = target.with_file_name(format!("jdv-datadir-link-{}", std::process::id()));
            let args = [
                OsStr::new("/C"),
                "mklink".as_ref(),
                "/J".as_ref(),
                link.as_ref(),
                target.as_ref(),
            ];
            let made = std::process::Command::new("cmd")
                .args(args)
                .status()
                .expect("mklink");
            let facts = Win32DataDir.facts(&link);
            let _ = std::fs::remove_dir(&link);
            std::fs::remove_dir(&target).expect("remove the target");
            assert!(made.success(), "mklink /J failed");
            assert!(facts.expect("facts").reparse_point);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DirRefused::{Grants, NotDirectory, NullDacl, Owner, ReparsePoint, UnknownEntry};
    use super::*;

    /// S-1-5-32-545, BUILTIN\Users.
    const USERS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x21, 0x02, 0, 0];
    /// S-1-5-21-1-2-3-1001, a local user.
    const USER: &[u8] = &[
        1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3, 0, 0,
    ];
    /// FILE_GENERIC_READ | FILE_EXECUTE, which icacls shows as (RX).
    const READ: u32 = 0x0012_00A9;

    fn sid(bytes: &[u8]) -> Sid {
        Sid::new(bytes.to_vec())
    }

    /// The protected list (SYSTEM and Administrators, full control, owned by SYSTEM), changed, then judged.
    fn judged(change: impl FnOnce(&mut DirFacts)) -> Result<(), DirRefused> {
        let dacl = vec![
            Entry::Allow(sid(SYSTEM), 0x001F_01FF),
            Entry::Allow(ADMINISTRATORS, 0x001F_01FF),
        ];
        let mut facts = DirFacts {
            reparse_point: false,
            directory: true,
            owner: sid(SYSTEM),
            dacl: Some(dacl),
        };
        change(&mut facts);
        judge(&facts)
    }

    fn add(entry: Entry) -> impl FnOnce(&mut DirFacts) {
        |facts| facts.dacl.get_or_insert_default().push(entry)
    }

    #[test]
    fn a_reparse_point_is_refused() {
        assert_eq!(judged(|f| f.reparse_point = true), Err(ReparsePoint));
    }

    #[test]
    fn a_file_is_refused() {
        assert_eq!(judged(|f| f.directory = false), Err(NotDirectory));
    }

    #[test]
    fn a_directory_owned_by_a_user_is_refused() {
        assert_eq!(judged(|f| f.owner = sid(USER)), Err(Owner(sid(USER))));
    }

    #[test]
    fn a_read_only_entry_for_users_is_refused() {
        let refused = Err(Grants(sid(USERS), READ));
        assert_eq!(judged(add(Entry::Allow(sid(USERS), READ))), refused);
    }

    #[test]
    fn a_null_dacl_is_refused() {
        assert_eq!(judged(|f| f.dacl = None), Err(NullDacl));
    }

    #[test]
    fn an_empty_list_passes() {
        assert_eq!(judged(|f| f.dacl = Some(Vec::new())), Ok(()));
    }

    #[test]
    fn system_and_administrators_alone_pass() {
        assert_eq!(judged(|_| {}), Ok(()));
        assert_eq!(judged(|f| f.owner = ADMINISTRATORS), Ok(()));
    }

    #[test]
    fn a_deny_entry_passes_and_an_unknown_entry_is_refused() {
        assert_eq!(judged(add(Entry::Deny(sid(USERS)))), Ok(()));
        assert_eq!(judged(add(Entry::Other(9))), Err(UnknownEntry(9)));
    }

    #[test]
    fn an_entry_maps_by_its_type_and_only_allow_and_deny_are_read() {
        let grant = || (sid(USERS), READ);
        assert_eq!(entry(0, grant), Entry::Allow(sid(USERS), READ));
        assert_eq!(entry(1, grant), Entry::Deny(sid(USERS)));
        for kind in 2..=u8::MAX {
            let unread = || panic!("type {kind} was read past its header");
            assert_eq!(entry(kind, unread), Entry::Other(kind));
            assert_eq!(judged(add(entry(kind, unread))), Err(UnknownEntry(kind)));
        }
    }

    #[test]
    fn the_fake_gives_its_script_and_not_found_otherwise() {
        let mut fake = FakeDataDir::default();
        fake.facts
            .insert(PathBuf::from(r"C:\ProgramData\jdv"), Err(5));
        assert_eq!(fake.facts(Path::new(r"C:\ProgramData\jdv")), Err(5));
        assert_eq!(fake.facts(Path::new(r"C:\other")), Err(NOT_FOUND));
    }

    #[test]
    fn the_fake_reports_existed_when_scripted() {
        let (made, there) = (
            Path::new(r"C:\ProgramData\jdv"),
            Path::new(r"C:\ProgramData\jdv\tls"),
        );
        let mut fake = FakeDataDir::default();
        fake.create
            .insert(there.to_path_buf(), Ok(Created::Existed));
        fake.create.insert(PathBuf::from(r"C:\x\y"), Err(3));
        assert_eq!(fake.create(there), Ok(Created::Existed));
        assert_eq!(fake.create(made), Ok(Created::New));
        assert_eq!(fake.create(Path::new(r"C:\x\y")), Err(3));
    }
}
