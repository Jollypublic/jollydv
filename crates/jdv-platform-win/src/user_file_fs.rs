//! File calls under the guard.
//!
//! [`Win32`] is [`UserFs`] with [`crate::userfile`]'s guard. The folders are opened without following a reparse point
//! or sharing deletion, so neither can be renamed or deleted; an empty one can still become a mount point in place,
//! so nothing after `jdv-files` is reached by path (issue #1559). `.partial` and the partial are opened by
//! `NtCreateFile` relative to their held parent, the rename (`NtSetInformationFile`) names the held folder as its
//! root, and the free bytes
//! are the held folder's volume's. The partial is new and unshared, and renamed and removed
//! on its own handle (issue #1524), so the file stored is the one written. 183 and 80 mean the name is taken.
//! The folder is listed on its held handle too (`NtQueryDirectoryFile`), and a download's file is opened relative
//! to it, the reparse point itself if it is one, shared for reading and deletion but not for writing. A listed
//! name's size and kind are read on an open that asks for no data and shares everything.
#![cfg(windows)]

use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
    FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
    FileFsFullSizeInformation, FileIdBothDirectoryInformation, FileRenameInformation,
    NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
    NtQueryDirectoryFile, NtQueryVolumeInformationFile, NtSetInformationFile,
};
use windows::Wdk::System::SystemServices::FILE_FS_FULL_SIZE_INFORMATION;
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_FILENAME_EXCED_RANGE, ERROR_MORE_DATA, HANDLE,
    NTSTATUS, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, STATUS_NO_MORE_FILES, STATUS_SUCCESS,
    UNICODE_STRING,
};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_INFO_BY_HANDLE_CLASS,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_MODE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    FileDispositionInfo, SYNCHRONIZE, SetFileInformationByHandle,
};
use windows::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows::core::PWSTR;

use crate::userfile::{Guard, Token, TokenSource, code, impersonate, profile_code};
use crate::userfile_plan::{Entry, RenameError, Renamed, Stat, UserFs, entries};

/// The files of the user `source` gives: `jdv-files` under `base`, which is the token's profile when `None`.
pub struct Win32<S> {
    pub source: S,
    pub base: Option<PathBuf>,
}

/// The impersonation guard, with the directory `jdv-files` goes in, resolved with the same token.
pub struct FsGuard {
    _guard: Guard,
    root: PathBuf,
}

/// An open directory or file, with the path it was opened by.
pub struct Handle {
    file: File,
    path: PathBuf,
    dir: bool,
}

type Fallible = Result<(), u32>;

/// The bytes one `NtQueryDirectoryFile` call may fill: over a hundred records, each at most 104 + 510 bytes.
const LIST_BUFFER: usize = 64 * 1024;

/// An I/O error's Windows code.
fn io_code(e: &std::io::Error) -> u32 {
    e.raw_os_error().map_or(0, i32::cast_unsigned)
}

/// Opens `path` with `options`, never following a reparse point.
fn open(options: &mut OpenOptions, path: PathBuf, dir: bool) -> Result<Handle, u32> {
    let backup = if dir { FILE_FLAG_BACKUP_SEMANTICS.0 } else { 0 };
    let options = options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | backup);
    let file = options.open(&path).map_err(|e| io_code(&e))?;
    Ok(Handle { file, path, dir })
}

/// Creates `path` as a directory unless something is there, then opens it unshared for deletion.
fn open_dir(path: PathBuf) -> Result<Handle, u32> {
    match fs::create_dir(&path) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(io_code(&e)),
        _ => {}
    }
    let access = FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0;
    let share = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;
    let mut options = OpenOptions::new();
    options.read(true).access_mode(access).share_mode(share);
    open(&mut options, path, true)
}

/// A failed NT call's Windows code.
fn nt_code(status: NTSTATUS) -> u32 {
    // SAFETY: the call takes the status by value and writes no memory of ours; it also sets the calling thread's
    // last status (its TEB's), which nothing here reads.
    unsafe { RtlNtStatusToDosError(status) }
}

/// Opens (or with `FILE_CREATE` creates) `name` in the held directory `parent` with `NtCreateFile`, relative to its
/// handle, so no path is walked again; a reparse point at `name` is opened, not followed (issue #1559).
/// A relative open under a held folder that was re-pointed fails with 1921 (issue #1737).
fn open_in(
    parent: &Handle,
    name: &str,
    access: u32,
    share: u32,
    how: NTCREATEFILE_CREATE_DISPOSITION,
    dir: bool,
) -> Result<Handle, u32> {
    let wide: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(size_of_val(&wide[..])).map_err(|_| ERROR_FILENAME_EXCED_RANGE.0)?;
    let buffer = PWSTR(wide.as_ptr().cast_mut());
    let object = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: buffer,
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(parent.file.as_raw_handle()),
        ObjectName: &raw const object,
        Attributes: OBJ_CASE_INSENSITIVE, // as Win32 names are
        ..OBJECT_ATTRIBUTES::default()
    };
    let kind = if dir {
        FILE_DIRECTORY_FILE
    } else {
        FILE_NON_DIRECTORY_FILE
    };
    let options = kind.0 | FILE_OPEN_REPARSE_POINT.0 | FILE_SYNCHRONOUS_IO_NONALERT.0;
    let access = FILE_ACCESS_RIGHTS(access | SYNCHRONIZE.0 | FILE_READ_ATTRIBUTES.0);
    let (mut raw, mut io) = (HANDLE::default(), IO_STATUS_BLOCK::default());
    // SAFETY: `object` and `wide` outlive the call, and `attributes` points at `object`; `parent`'s handle is open
    // while it lives; `raw` and `io` are writable; no allocation size and no extended attributes.
    let status = unsafe {
        let (attrs, share, options) = (
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_MODE(share),
            NTCREATEFILE_CREATE_OPTIONS(options),
        );
        NtCreateFile(
            &raw mut raw,
            access,
            &raw const attributes,
            &raw mut io,
            None,
            attrs,
            share,
            how,
            options,
            None,
            0,
        )
    };
    if status.0 < 0 {
        return Err(nt_code(status));
    }
    // SAFETY: `raw` is the new handle NtCreateFile returned, which nothing else owns.
    let file = unsafe { File::from_raw_handle(raw.0) };
    Ok(Handle {
        file,
        path: parent.path.join(name),
        dir,
    })
}

/// A new file `name` in `partial`, unshared, with the right to rename and delete it on its handle.
fn create_in(partial: &Handle, name: &str) -> Result<Handle, u32> {
    let access = FILE_GENERIC_WRITE.0 | DELETE.0;
    open_in(partial, name, access, 0, FILE_CREATE, false)
}

/// `name` in `dir` opened with no data access, so its sharing is not checked against other opens (CreateFileW's
/// `dwShareMode`: "Access requests to attributes or extended attributes are not affected by this flag"), and
/// shared every way, so it stops no writer, reader or delete. A directory's name fails.
fn open_attributes(dir: &Handle, name: &str) -> Result<Handle, u32> {
    let share = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0;
    open_in(dir, name, 0, share, FILE_OPEN, false)
}

/// Sets `class` on `h` from `info`, `size` bytes.
fn set(h: &Handle, class: FILE_INFO_BY_HANDLE_CLASS, info: *const c_void, size: usize) -> Fallible {
    let raw = HANDLE(h.file.as_raw_handle());
    // SAFETY: `raw` is open while `h` lives; `info` points to `size` readable bytes holding `class`'s structure.
    unsafe { SetFileInformationByHandle(raw, class, info.cast(), size as u32) }
        .map_err(|e| code(&e))
}

/// The bytes free to the caller (its quota counts) and the total, on the volume of `h`'s open file.
fn space(h: &Handle) -> Result<(u64, u64), u32> {
    let mut info = FILE_FS_FULL_SIZE_INFORMATION::default();
    let mut io = IO_STATUS_BLOCK::default();
    let (raw, size) = (HANDLE(h.file.as_raw_handle()), size_of_val(&info) as u32);
    // SAFETY: `raw` is open while `h` lives; `info` is writable for `size` bytes, the class's structure.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            raw,
            &raw mut io,
            (&raw mut info).cast(),
            size,
            FileFsFullSizeInformation,
        )
    };
    if status.0 < 0 {
        return Err(nt_code(status));
    }
    let unit = u64::from(info.SectorsPerAllocationUnit) * u64::from(info.BytesPerSector);
    let units = |n: i64| u64::try_from(n).unwrap_or(0).saturating_mul(unit);
    Ok((
        units(info.CallerAvailableAllocationUnits),
        units(info.TotalAllocationUnits),
    ))
}

impl<S: TokenSource<Token = Token>> UserFs for Win32<S> {
    type Token = Token;
    type Guard = FsGuard;
    type Handle = Handle;

    fn token(&mut self) -> Result<Token, u32> {
        self.source.token()
    }

    fn impersonate(&mut self, token: &Token) -> Result<FsGuard, u32> {
        let root = match &self.base {
            Some(base) => base.clone(),
            None => profile_code(token)?,
        };
        let _guard = impersonate(token)?;
        Ok(FsGuard { _guard, root })
    }

    fn open_folder(&mut self, g: &FsGuard) -> Result<Handle, u32> {
        // A `\\?\` path, so a 255-byte name fits.
        let root = fs::canonicalize(&g.root).map_err(|e| io_code(&e))?;
        open_dir(root.join("jdv-files"))
    }

    fn open_partial(&mut self, _: &FsGuard, dir: &Handle) -> Result<Handle, u32> {
        let access = FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0;
        let share = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;
        open_in(dir, ".partial", access, share, FILE_OPEN_IF, true)
    }

    fn is_reparse_point(&mut self, _: &FsGuard, h: &Handle) -> Result<bool, u32> {
        let metadata = h.file.metadata().map_err(|e| io_code(&e))?;
        let attributes = metadata.file_attributes();
        let reparse = attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0;
        Ok(reparse || h.dir != (attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0))
    }

    fn create_new(&mut self, _: &FsGuard, partial: &Handle) -> Result<Handle, u32> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = UNIX_EPOCH.elapsed().map_or(0, |d| d.as_nanos());
        let n = NEXT.fetch_add(1, Ordering::Relaxed) ^ nanos as u64;
        create_in(partial, &format!("{}-{n:016x}", std::process::id()))
    }

    fn write(&mut self, _: &FsGuard, file: &mut Handle, bytes: &[u8]) -> Fallible {
        file.file.write_all(bytes).map_err(|e| io_code(&e))
    }

    fn flush(&mut self, _: &FsGuard, file: &mut Handle) -> Fallible {
        file.file.sync_all().map_err(|e| io_code(&e))
    }

    fn rename_no_replace(
        &mut self,
        _: &FsGuard,
        folder: &Handle,
        file: &Handle,
        to: &str,
    ) -> Renamed {
        // The bare name, relative to the held folder (issue #1559). The NT call, because SetFileInformationByHandle
        // turns FileRenameInfo's name into a full path (RtlDosPathNameToNtPathName_U), so a bare name with a root
        // fails with 87. The NT level takes the name by its length in bytes, with no NUL.
        let name: Vec<u16> = to.encode_utf16().collect();
        let head = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
        let bytes = size_of_val(&name[..]);
        let size = (head + bytes).max(size_of::<FILE_RENAME_INFORMATION>());
        let mut buffer = vec![0u64; size.div_ceil(8)];
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
        // SAFETY: the buffer is zeroed (ReplaceIfExists FALSE), aligned for FILE_RENAME_INFORMATION and holds its
        // header and the name after it; `folder`'s handle is open while it lives.
        unsafe {
            (*info).RootDirectory = HANDLE(folder.file.as_raw_handle());
            (*info).FileNameLength = bytes as u32;
            let at = (&raw mut (*info).FileName).cast::<u16>();
            std::ptr::copy_nonoverlapping(name.as_ptr(), at, name.len());
        }
        let (raw, mut io) = (
            HANDLE(file.file.as_raw_handle()),
            IO_STATUS_BLOCK::default(),
        );
        // SAFETY: `raw` is open, with DELETE, while `file` lives; the buffer holds `size` readable bytes of the
        // class's structure; `io` is writable.
        let status = unsafe {
            NtSetInformationFile(
                raw,
                &raw mut io,
                buffer.as_ptr().cast(),
                size as u32,
                FileRenameInformation,
            )
        };
        // STATUS_OBJECT_NAME_COLLISION reads as 183.
        match status.0 {
            0.. => Ok(()),
            _ => match nt_code(status) {
                c if c == ERROR_ALREADY_EXISTS.0 || c == ERROR_FILE_EXISTS.0 => {
                    Err(RenameError::Taken)
                }
                c => Err(RenameError::Failed(c)),
            },
        }
    }

    fn remove(&mut self, _: &FsGuard, file: Handle) -> Fallible {
        let delete = FILE_DISPOSITION_INFO { DeleteFile: true };
        let (info, size) = ((&raw const delete).cast(), size_of_val(&delete));
        set(&file, FileDispositionInfo, info, size) // and deleted as `file` closes, here
    }

    fn free_bytes(&mut self, _: &FsGuard, dir: &Handle) -> Result<u64, u32> {
        space(dir).map(|(free, _)| free)
    }

    fn list(&mut self, _: &FsGuard, dir: &Handle, max: usize) -> Result<Vec<Entry>, u32> {
        // On the held handle, never by path (issue #1559). A buffer of u64s is aligned for the records.
        let mut buffer = vec![0u64; LIST_BUFFER / 8];
        let raw = HANDLE(dir.file.as_raw_handle());
        let (mut out, mut left, mut restart) = (Vec::new(), max, true);
        while left > 0 {
            let mut io = IO_STATUS_BLOCK::default();
            // SAFETY: `raw` is open while `dir` lives, a directory opened to list it and for synchronous I/O, so
            // the call has finished when it returns; `buffer` is writable for LIST_BUFFER bytes and `io` is
            // writable; no event, completion routine or name pattern is passed.
            let status = unsafe {
                NtQueryDirectoryFile(
                    raw,
                    None,
                    None,
                    None,
                    &raw mut io,
                    buffer.as_mut_ptr().cast(),
                    LIST_BUFFER as u32,
                    FileIdBothDirectoryInformation,
                    false,
                    None,
                    restart,
                )
            };
            match status {
                STATUS_NO_MORE_FILES => break,
                // A success that wrote nothing: the buffer is too small for one record.
                STATUS_SUCCESS if io.Information == 0 => return Err(ERROR_MORE_DATA.0),
                STATUS_SUCCESS => {}
                _ => return Err(nt_code(status)),
            }
            let bytes = buffer.iter().flat_map(|w| w.to_ne_bytes());
            let (mut found, read) = entries(&bytes.take(io.Information).collect::<Vec<u8>>(), left);
            out.append(&mut found);
            (left, restart) = (left - read, false);
        }
        Ok(out)
    }

    fn open_read(&mut self, _: &FsGuard, dir: &Handle, name: &str) -> Result<Handle, u32> {
        // Relative to the held folder (issue #1559). Others may read or delete the file meanwhile, not write it.
        let share = FILE_SHARE_READ.0 | FILE_SHARE_DELETE.0;
        open_in(dir, name, FILE_READ_DATA.0, share, FILE_OPEN, false)
    }

    fn size(&mut self, _: &FsGuard, file: &Handle) -> Result<u64, u32> {
        let metadata = file.file.metadata().map_err(|e| io_code(&e))?;
        Ok(metadata.len())
    }

    fn read(&mut self, _: &FsGuard, f: &mut Handle, buf: &mut [u8]) -> Result<usize, u32> {
        f.file.read(buf).map_err(|e| io_code(&e))
    }

    fn stat(&mut self, _: &FsGuard, dir: &Handle, name: &str) -> Result<Stat, u32> {
        // `open_in` adds only FILE_READ_ATTRIBUTES and SYNCHRONIZE, which is all the metadata needs.
        let file = open_attributes(dir, name)?;
        let metadata = file.file.metadata().map_err(|e| io_code(&e))?;
        let kind = FILE_ATTRIBUTE_REPARSE_POINT.0 | FILE_ATTRIBUTE_DIRECTORY.0;
        let regular = metadata.file_attributes() & kind == 0;
        Ok(Stat {
            size: metadata.len(),
            regular,
        })
    }
}

/// Makes the empty directory `dir` a mount point (a junction) to `target`, an absolute path with no `\\?\` prefix,
/// as any user can: `FSCTL_SET_REPARSE_POINT` on a handle that does not follow a reparse point at `dir`, and no
/// shell, so no part of either path is read as a command. The selftest plants one this way while
/// impersonating the console's user. `dir` is opened shared, so this works on a folder [`Win32`] holds too
/// (issue #1559).
pub fn mount_point(dir: &Path, target: &Path) -> Fallible {
    let substitute: Vec<u16> = r"\??\"
        .encode_utf16()
        .chain(target.as_os_str().encode_wide())
        .collect();
    // The substitute name and its NUL, then an empty print name and its NUL.
    let names: Vec<u16> = substitute.iter().copied().chain([0, 0]).collect();
    // MAXIMUM_REPARSE_DATA_BUFFER_SIZE is 16 KiB with the two 8-byte headers, so every length below fits a u16.
    if size_of_val(&names[..]) > 16 * 1024 - 16 {
        return Err(ERROR_FILENAME_EXCED_RANGE.0);
    }
    let mut options = OpenOptions::new();
    let options = options
        .access_mode(FILE_WRITE_DATA.0 | FILE_WRITE_ATTRIBUTES.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0);
    let file = options.open(dir).map_err(|e| io_code(&e))?;
    let length = size_of_val(&substitute[..]) as u16;
    // The substitute name's offset and length, then the print name's.
    let mut data: Vec<u8> = [0, length, length + 2, 0]
        .iter()
        .flat_map(|f| f.to_le_bytes())
        .collect();
    data.extend(names.iter().flat_map(|c| c.to_le_bytes()));
    let mut buffer = 0xA000_0003u32.to_le_bytes().to_vec(); // IO_REPARSE_TAG_MOUNT_POINT
    buffer.extend((data.len() as u16).to_le_bytes().into_iter().chain([0, 0]));
    buffer.extend(data);
    let (raw, size, mut returned) = (HANDLE(file.as_raw_handle()), buffer.len() as u32, 0u32);
    // SAFETY: `raw` is open while `file` lives; the input is `buffer`, readable for `size` bytes; there is no output
    // buffer and no OVERLAPPED, so the call writes only `returned`, a live u32. 0x900A4 is FSCTL_SET_REPARSE_POINT.
    unsafe {
        let input = Some(buffer.as_ptr().cast());
        DeviceIoControl(
            raw,
            0x900A4,
            input,
            size,
            None,
            0,
            Some(&raw mut returned),
            None,
        )
    }
    .map_err(|e| code(&e))
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;
    use std::sync::PoisonError;

    use super::*;
    use crate::userfile::{OwnProcess, TOKENS};
    use crate::userfile_plan::{DIRECTORY, MAX_ENTRIES, RECORD, REPARSE_POINT, list};
    use crate::userfile_plan::{ReadError, open_read};
    use crate::userfile_plan::{StoreError, Stored, store};

    struct Temp(PathBuf);

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp(name: &str) -> Temp {
        let dir = std::env::temp_dir().join(format!("jdv-userfile-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("a temporary directory");
        Temp(dir)
    }

    /// Runs `f` as the runner's own user, with `jdv-files` under `dir`.
    fn with<T>(dir: &Path, f: impl FnOnce(&mut Win32<OwnProcess>) -> T) -> T {
        let _lock = TOKENS.lock().unwrap_or_else(PoisonError::into_inner);
        let base = Some(dir.to_path_buf());
        f(&mut Win32 {
            source: OwnProcess,
            base,
        })
    }

    fn opened(s: &mut Win32<OwnProcess>) -> (FsGuard, Handle, Handle) {
        let token = s.token().expect("a token");
        let g = s.impersonate(&token).expect("impersonation");
        let folder = s.open_folder(&g).expect("the folder");
        let partial = s.open_partial(&g, &folder).expect(".partial");
        (g, folder, partial)
    }

    fn count(dir: &Path) -> usize {
        fs::read_dir(dir).expect("a directory").count()
    }

    #[test]
    fn a_junction_in_place_of_the_folder_is_refused() {
        let t = temp("junction");
        let (target, link) = (t.0.join("elsewhere"), t.0.join("jdv-files"));
        fs::create_dir(&target).expect("the target");
        fs::create_dir(&link).expect("the folder");
        mount_point(&link, &target).expect("the junction");
        // A working junction: a plain open follows it to the target.
        fs::write(target.join("seen"), "x").expect("a file in the target");
        assert!(
            link.join("seen").is_file(),
            "the junction does not reach its target"
        );
        fs::remove_file(target.join("seen")).expect("the file removed");
        let result = with(&t.0, |s| store(s, "a.txt", b"x"));
        assert_eq!((result, count(&target)), (Err(StoreError::Refused), 0));
    }

    #[test]
    fn a_target_too_long_for_a_reparse_buffer_is_refused() {
        let t = temp("long");
        let target = PathBuf::from(format!(r"C:\{}", "a".repeat(9000)));
        assert_eq!(
            mount_point(&t.0, &target),
            Err(ERROR_FILENAME_EXCED_RANGE.0)
        );
        assert!(!fs::symlink_metadata(&t.0).expect("the folder").is_symlink());
    }

    #[test]
    fn a_name_differing_only_in_case_collides_at_the_rename() {
        let t = temp("case");
        let old = t.0.join("jdv-files").join("REPORT.TXT");
        fs::create_dir(t.0.join("jdv-files")).expect("the folder");
        fs::write(&old, "old").expect("a file");
        let result = with(&t.0, |s| store(s, "Report.txt", b"new"));
        assert_eq!(
            result,
            Ok(Stored {
                name: "Report (1).txt".into()
            })
        );
        assert_eq!(fs::read_to_string(&old).expect("the old file"), "old");
    }

    #[test]
    fn a_junction_set_on_the_held_partial_folder_is_not_followed() {
        let t = temp("held");
        let target = t.0.join("elsewhere");
        fs::create_dir(&target).expect("the target");
        let target = fs::canonicalize(&target).expect("the target's path");
        let target = PathBuf::from(target.to_string_lossy().trim_start_matches(r"\\?\"));
        with(&t.0, |s| {
            let (g, _folder, partial) = opened(s);
            assert_eq!(s.is_reparse_point(&g, &partial), Ok(false));
            mount_point(&partial.path, &target).expect("the junction set");
            // Windows sees the mount point on the held folder and refuses to resolve it for an open relative to
            // that handle (1921, STATUS_REPARSE_POINT_NOT_RESOLVED, on Server 2025); a create in the
            // held folder itself is also safe. Either way nothing is followed.
            let created = s.create_new(&g, &partial);
            assert_eq!(count(&target), 0, "a file was created through the junction");
            match created {
                Ok(file) => s.remove(&g, file).expect("the partial removed"),
                Err(code) => assert_eq!(code, 1921, "an unexpected refusal"),
            }
        });
    }

    #[test]
    fn create_new_fails_on_an_existing_file() {
        let t = temp("create");
        with(&t.0, |s| {
            let (_g, _folder, partial) = opened(s);
            drop(create_in(&partial, "taken").expect("a new file"));
            let again = create_in(&partial, "taken").map(drop);
            // NtCreateFile's name collision reads as 183; CreateFileW's CREATE_NEW gave 80.
            assert!(
                matches!(again, Err(c) if c == ERROR_ALREADY_EXISTS.0 || c == ERROR_FILE_EXISTS.0)
            );
        });
    }

    #[test]
    fn a_rename_onto_an_existing_file_returns_183_or_80_and_replaces_nothing() {
        let t = temp("rename");
        with(&t.0, |s| {
            let (g, folder, partial) = opened(s);
            fs::write(folder.path.join("a.txt"), "old").expect("a file");
            let mut file = s.create_new(&g, &partial).expect("a partial");
            s.write(&g, &mut file, b"new").expect("a write");
            s.flush(&g, &mut file).expect("a flush");
            let renamed = s.rename_no_replace(&g, &folder, &file, "a.txt");
            assert_eq!(renamed, Err(RenameError::Taken));
            let old = fs::read_to_string(folder.path.join("a.txt"));
            assert_eq!(old.expect("the old file"), "old");
            s.remove(&g, file).expect("the partial removed");
            assert_eq!(count(&partial.path), 0);
        });
    }

    #[test]
    fn a_temporary_folder_has_free_bytes() {
        let t = temp("free");
        with(&t.0, |s| {
            let (g, folder, _partial) = opened(s);
            let free = s.free_bytes(&g, &folder).expect("the free bytes");
            let (_, total) = space(&folder).expect("the volume");
            assert!(free > 0 && free < total, "{free} free of {total}");
        });
    }

    #[test]
    fn the_partial_folder_is_never_listed_as_a_regular_file() {
        let t = temp("listing");
        let result = with(&t.0, |s| store(s, "a.txt", b"abc"));
        assert_eq!(
            result,
            Ok(Stored {
                name: "a.txt".into()
            })
        );
        let folder = t.0.join("jdv-files");
        let entries = fs::read_dir(&folder).expect("the folder").flatten();
        let files = entries.filter(|e| e.file_type().is_ok_and(|t| t.is_file()));
        let names: Vec<_> = files.map(|e| e.file_name()).collect();
        assert_eq!(names, ["a.txt"]);
        assert!(folder.join(".partial").is_dir());
        assert_eq!(count(&folder.join(".partial")), 0);
    }

    #[test]
    fn the_offsets_are_the_structure_s() {
        use std::mem::offset_of;
        use windows::Wdk::Storage::FileSystem::FILE_ID_BOTH_DIR_INFORMATION as R;
        let (next, written) = (offset_of!(R, NextEntryOffset), offset_of!(R, LastWriteTime));
        let (size, attributes) = (offset_of!(R, EndOfFile), offset_of!(R, FileAttributes));
        let (len, id) = (offset_of!(R, FileNameLength), offset_of!(R, FileId));
        let name = offset_of!(R, FileName);
        assert_eq!(RECORD, [next, written, size, attributes, len, id, name]);
    }

    #[test]
    fn a_junction_and_the_partial_folder_are_not_listed() {
        let t = temp("regular");
        let (target, files) = (t.0.join("elsewhere"), t.0.join("jdv-files"));
        fs::create_dir(&target).expect("the target");
        fs::write(target.join("outside.txt"), "x").expect("a file outside");
        with(&t.0, |s| {
            let (g, folder, _partial) = opened(s);
            fs::write(files.join("a.txt"), "abc").expect("a file");
            fs::create_dir(files.join("sub")).expect("a folder");
            let (mut mklink, link) = (Command::new("cmd"), files.join("away"));
            mklink.args(["/C", "mklink", "/J"]).arg(&link).arg(&target);
            assert!(mklink.output().expect("mklink").status.success());
            // The junction's own record, not its target's; the file's size, id and time.
            let raw = s.list(&g, &folder, MAX_ENTRIES).expect("the records");
            let bits = |name: &str| raw.iter().find(|e| e.name == name).map(|e| e.attributes);
            assert!(bits("away").is_some_and(|b| b & REPARSE_POINT != 0));
            assert!(bits(".partial").is_some_and(|b| b & DIRECTORY != 0));
            let listed = list(s, &g, &folder).expect("a listing");
            let files: Vec<_> = listed.iter().map(|e| (&e.name[..], e.size)).collect();
            assert_eq!(files, [("a.txt", 3)]);
            assert!(listed[0].id != 0 && listed[0].written > 0, "{listed:?}");
        });
    }

    #[test]
    fn a_listing_longer_than_one_buffer_is_whole() {
        let t = temp("long");
        with(&t.0, |s| {
            let (g, folder, _partial) = opened(s);
            // 300 records of over 400 bytes each: more than one buffer.
            for n in 0..300 {
                let name = format!("{n:03}-{}", "x".repeat(150));
                fs::write(folder.path.join(name), "").expect("a file");
            }
            let all = s.list(&g, &folder, MAX_ENTRIES).expect("a listing");
            assert_eq!(all.len(), 301, "300 files and .partial");
            assert_eq!(s.list(&g, &folder, 10).map(|l| l.len()), Ok(10));
            // The capped listing left the scan part-way: the next one starts again.
            assert_eq!(s.list(&g, &folder, MAX_ENTRIES), Ok(all));
        });
    }

    #[test]
    fn a_stored_file_reads_back() {
        let t = temp("read");
        assert!(with(&t.0, |s| store(s, "a.txt", b"abc")).is_ok());
        with(&t.0, |s| {
            let (g, folder, _partial) = opened(s);
            // NTFS matches the name whatever its case; a missing name's code is 2.
            let mut file = open_read(s, &g, &folder, "A.TXT", 3).expect("the file");
            let mut buf = [0; 8];
            assert_eq!(
                (s.read(&g, &mut file, &mut buf), &buf[..3]),
                (Ok(3), &b"abc"[..])
            );
            assert_eq!(s.read(&g, &mut file, &mut buf), Ok(0));
            let other = |s: &mut _, name, size| open_read(s, &g, &folder, name, size).err();
            assert_eq!(other(s, "a.txt", 4), Some(ReadError::Gone));
            assert_eq!(other(s, "b.txt", 3), Some(ReadError::Gone));
            // Open to read, the file can be deleted but not written.
            assert!(fs::write(folder.path.join("a.txt"), "x").is_err());
            fs::remove_file(folder.path.join("a.txt")).expect("the file deleted");
        });
    }

    #[test]
    fn a_file_symlink_is_refused_and_not_followed() {
        let t = temp("symlink");
        let (target, files) = (t.0.join("outside.txt"), t.0.join("jdv-files"));
        fs::write(&target, "secret").expect("a file outside");
        with(&t.0, |s| {
            let (g, folder, _partial) = opened(s);
            // The hosted runner may create a symbolic link; no skip, so a pass means the link was refused.
            let made = std::os::windows::fs::symlink_file(&target, files.join("link.txt"));
            made.expect("the symbolic link");
            let opened = open_read(s, &g, &folder, "link.txt", 6).err();
            assert_eq!(opened, Some(ReadError::Refused));
        });
    }

    #[test]
    fn a_folder_s_name_does_not_open() {
        let t = temp("folder");
        let (target, files) = (t.0.join("elsewhere"), t.0.join("jdv-files"));
        fs::create_dir(&target).expect("the target");
        with(&t.0, |s| {
            let (g, folder, _partial) = opened(s);
            fs::create_dir(files.join("sub")).expect("a folder");
            let (mut mklink, link) = (Command::new("cmd"), files.join("away"));
            mklink.args(["/C", "mklink", "/J"]).arg(&link).arg(&target);
            assert!(mklink.output().expect("mklink").status.success());
            // STATUS_FILE_IS_A_DIRECTORY reads as 5, for a folder and for a junction, which is not followed.
            for name in ["sub", "away"] {
                let opened = open_read(s, &g, &folder, name, 0).err();
                assert_eq!(opened, Some(ReadError::Failed("open_read", 5)), "{name}");
            }
        });
    }

    /// `path` opened to write, shared with nobody, as an editor saving into `jdv-files` may.
    fn unshared_writer(path: &Path) -> std::io::Result<File> {
        OpenOptions::new().write(true).share_mode(0).open(path)
    }

    #[test]
    fn stat_reads_a_file_held_unshared() {
        let t = temp("stat-held");
        with(&t.0, |s| {
            let (g, folder, _partial) = opened(s);
            fs::write(folder.path.join("a.txt"), "abc").expect("a file");
            let _writer = unshared_writer(&folder.path.join("a.txt")).expect("the writer");
            let stat = s.stat(&g, &folder, "a.txt");
            assert_eq!(
                stat,
                Ok(Stat {
                    size: 3,
                    regular: true
                })
            );
        });
    }

    #[test]
    fn an_attributes_only_open_stops_no_writer() {
        let t = temp("stat-writer");
        with(&t.0, |s| {
            let (_g, folder, _partial) = opened(s);
            fs::write(folder.path.join("a.txt"), "abc").expect("a file");
            let _held = open_attributes(&folder, "a.txt").expect("the attributes-only open");
            let writer = unshared_writer(&folder.path.join("a.txt"));
            assert!(writer.is_ok(), "{writer:?}");
        });
    }

    #[test]
    fn a_file_symlink_is_not_regular() {
        let t = temp("stat-symlink");
        let (target, files) = (t.0.join("outside.txt"), t.0.join("jdv-files"));
        fs::write(&target, "secret").expect("a file outside");
        with(&t.0, |s| {
            let (g, folder, _partial) = opened(s);
            // As in `a_file_symlink_is_refused_and_not_followed`: no skip.
            let made = std::os::windows::fs::symlink_file(&target, files.join("link.txt"));
            made.expect("the symbolic link");
            let stat = s.stat(&g, &folder, "link.txt");
            assert_eq!(stat.map(|s| s.regular), Ok(false));
        });
    }

    #[test]
    fn a_folder_s_name_fails() {
        let t = temp("stat-folder");
        let (target, files) = (t.0.join("elsewhere"), t.0.join("jdv-files"));
        fs::create_dir(&target).expect("the target");
        with(&t.0, |s| {
            let (g, folder, _partial) = opened(s);
            fs::create_dir(files.join("sub")).expect("a folder");
            let (mut mklink, link) = (Command::new("cmd"), files.join("away"));
            mklink.args(["/C", "mklink", "/J"]).arg(&link).arg(&target);
            assert!(mklink.output().expect("mklink").status.success());
            // STATUS_FILE_IS_A_DIRECTORY, 5, as for `open_read`: never `regular: false`.
            for name in ["sub", "away"] {
                assert_eq!(s.stat(&g, &folder, name), Err(5), "{name}");
            }
        });
    }
}
