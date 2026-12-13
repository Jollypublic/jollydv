//! The file store's decisions on a Windows host: one folder both ways, and no upload ever overwrites a file.
//!
//! No OS call. [`UserFs`] is the seam `userfile_fs` fills: every file method takes the [`UserFs::Guard`] that
//! [`UserFs::impersonate`] returns, so no file call compiles without impersonation in effect. [`store`]
//! takes one upload through it: created in `.partial`, written, flushed, then renamed into the folder without
//! replacing; a taken name is found by the rename failing, never by comparing names. Its steps are
//! public for an upload that arrives in chunks: [`open`] gives the [`Session`] every transfer of the file thread
//! shares, and the session begins, writes and commits or abandons each upload. [`list`] is the
//! download list, the folder's regular files, and [`entries`] parses the directory records `Win32` reads for it.
//! [`open_read`] opens one of those files for a download, by the same guard and the same reparse-point rule.

use std::cell::Cell;
use std::rc::Rc;

use jdv_proto::file::{MAX_FILE_BYTES, MAX_OFFERS};
use jdv_proto::file_name;

/// Suffixes tried after the name itself: `stem (1).ext` to `stem (99).ext`, never an overwrite.
pub const SUFFIXES: u32 = 99;

/// Why a rename into the folder did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameError {
    /// The name is taken (the handle rename's 183 or 80): the next name is tried.
    Taken,
    Failed(u32),
}

/// The signed-in user's files, on the one file thread; `g` is the guard. Each failure carries its Win32 code.
pub trait UserFs {
    type Token;
    /// Impersonation in effect; it reverts on drop.
    type Guard;
    /// An open directory or file.
    type Handle;

    /// The console session user's token; any failure means nobody is signed in.
    fn token(&mut self) -> Result<Self::Token, u32>;
    fn impersonate(&mut self, token: &Self::Token) -> Result<Self::Guard, u32>;
    /// `jdv-files` under the user's profile, created if missing, opened without following a reparse point.
    fn open_folder(&mut self, g: &Self::Guard) -> Result<Self::Handle, u32>;
    /// `.partial` in the folder, created if missing, opened the same way.
    fn open_partial(&mut self, g: &Self::Guard, dir: &Self::Handle) -> Result<Self::Handle, u32>;
    fn is_reparse_point(&mut self, g: &Self::Guard, h: &Self::Handle) -> Result<bool, u32>;
    /// A new file in `.partial`, named by the implementation; it fails if the name exists.
    fn create_new(&mut self, g: &Self::Guard, partial: &Self::Handle) -> Result<Self::Handle, u32>;
    fn write(&mut self, g: &Self::Guard, file: &mut Self::Handle, bytes: &[u8]) -> Result<(), u32>;
    fn flush(&mut self, g: &Self::Guard, file: &mut Self::Handle) -> Result<(), u32>;
    /// Move the partial into `folder`, the opened folder, as `to`, never replacing what is there.
    fn rename_no_replace(
        &mut self,
        g: &Self::Guard,
        folder: &Self::Handle,
        file: &Self::Handle,
        to: &str,
    ) -> Renamed;
    /// Close and remove the partial.
    fn remove(&mut self, g: &Self::Guard, file: Self::Handle) -> Result<(), u32>;
    /// The bytes free to the user on the volume of `dir`, the opened folder. [`store`] doesn't call it: the agent's
    /// shared reserve check does, and chooses the reason.
    fn free_bytes(&mut self, g: &Self::Guard, dir: &Self::Handle) -> Result<u64, u32>;
    /// At most `max` records of `dir`, the opened folder, other than `.` and `..`, in the directory's order.
    fn list(&mut self, g: &Self::Guard, dir: &Self::Handle, max: usize) -> Result<Vec<Entry>, u32>;
    /// `name` in `dir`, the opened folder, opened to read; a reparse point is opened itself, not followed.
    fn open_read(&mut self, g: &Self::Guard, dir: &Self::Handle, name: &str) -> Opened<Self>;
    /// The open file's size in bytes.
    fn size(&mut self, g: &Self::Guard, file: &Self::Handle) -> Result<u64, u32>;
    /// Reads from the file's position into `buf`; 0 is the end of the file.
    fn read(&mut self, g: &Self::Guard, f: &mut Self::Handle, buf: &mut [u8])
    -> Result<usize, u32>;
    /// `name` in `dir`, the opened folder: its size and whether it is regular, from an open that reads no data and
    /// stops no writer; a directory's name fails. By default `open_read`, `is_reparse_point`
    /// and `size`.
    fn stat(&mut self, g: &Self::Guard, dir: &Self::Handle, name: &str) -> Result<Stat, u32> {
        let file = self.open_read(g, dir, name)?;
        let regular = !self.is_reparse_point(g, &file)?;
        let size = self.size(g, &file)?;
        Ok(Stat { size, regular })
    }
}

pub type Opened<F> = Result<<F as UserFs>::Handle, u32>;

/// What [`UserFs::stat`] reads of a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub size: u64,
    /// Not a reparse point.
    pub regular: bool,
}

/// Why a file was not opened for a download. Each reaches the client as `gone`, as on Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// No such file, a name the protocol refuses, or a size other than the offer's.
    Gone,
    /// The file is a reparse point.
    Refused,
    /// The named call failed with this code.
    Failed(&'static str, u32),
}

/// `ERROR_FILE_NOT_FOUND`: the folder has no such name.
const NOT_FOUND: u32 = 2;

/// Opens `name` in `h`, the opened folder, for a download offered at `size` bytes, through the guard and the
/// reparse-point rule an upload has; the size is the open file's own.
pub fn open_read<F: UserFs>(
    fs: &mut F,
    g: &F::Guard,
    h: &F::Handle,
    name: &str,
    size: u64,
) -> Result<F::Handle, ReadError> {
    file_name::check(name).map_err(|_| ReadError::Gone)?;
    let failed = |call| move |code| ReadError::Failed(call, code);
    let file = fs.open_read(g, h, name).map_err(|code| match code {
        NOT_FOUND => ReadError::Gone,
        code => ReadError::Failed("open_read", code),
    })?;
    if fs
        .is_reparse_point(g, &file)
        .map_err(failed("is_reparse_point"))?
    {
        return Err(ReadError::Refused);
    }
    let same = fs.size(g, &file).map_err(failed("size"))? == size;
    same.then_some(file).ok_or(ReadError::Gone)
}

/// One record of the folder: a file, a folder or a reparse point.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    /// The last write, in 100 ns since 1601.
    pub written: i64,
    /// The file's id on its volume.
    pub id: u64,
    /// The record's `FILE_ATTRIBUTE_*` bits.
    pub attributes: u32,
}

/// At most this many records are read for one listing, as on Linux.
pub const MAX_ENTRIES: usize = 4096;
/// `FILE_ATTRIBUTE_DIRECTORY` and `FILE_ATTRIBUTE_REPARSE_POINT`: a record with either is not a regular file.
pub const DIRECTORY: u32 = 0x10;
pub const REPARSE_POINT: u32 = 0x400;

/// The download list: the folder's regular files, so never `.partial` nor a reparse point,
/// whose name the protocol accepts and whose size a transfer allows; the newest first, ties by name, at most
/// `MAX_OFFERS`, as Linux's listing is. `h` is the opened folder.
pub fn list<F: UserFs>(fs: &mut F, g: &F::Guard, h: &F::Handle) -> Result<Vec<Entry>, StoreError> {
    let mut files = fs.list(g, h, MAX_ENTRIES).map_err(failed("list"))?;
    let regular = |e: &Entry| e.attributes & (DIRECTORY | REPARSE_POINT) == 0;
    files.retain(|e| regular(e) && e.size <= MAX_FILE_BYTES && file_name::check(&e.name).is_ok());
    files.sort_by(|a, b| b.written.cmp(&a.written).then_with(|| a.name.cmp(&b.name)));
    files.truncate(MAX_OFFERS);
    Ok(files)
}

/// Offsets in a `FILE_ID_BOTH_DIR_INFORMATION` record, whose fields are little-endian: `NextEntryOffset`,
/// `LastWriteTime`, `EndOfFile`, `FileAttributes`, `FileNameLength`, `FileId` and `FileName`.
pub const RECORD: [usize; 7] = [0, 24, 40, 56, 60, 96, 104];

/// The records of `buffer`, one buffer of `FILE_ID_BOTH_DIR_INFORMATION` as `NtQueryDirectoryFile` wrote it, and how
/// many were read, at most `max`: `.` and `..` are neither returned nor counted, and a name that is not UTF-16 is
/// counted and left out. Every offset and length is checked: a record that runs past the buffer ends the parse.
pub fn entries(buffer: &[u8], max: usize) -> (Vec<Entry>, usize) {
    const DOT: u16 = b'.' as u16;
    let (mut out, mut read, mut at) = (Vec::new(), 0, 0);
    while read < max {
        let Some((units, mut entry, next)) = buffer.get(at..).and_then(record) else {
            break;
        };
        if !matches!(units[..], [DOT] | [DOT, DOT]) {
            read += 1;
            if let Ok(name) = String::from_utf16(&units) {
                entry.name = name;
                out.push(entry);
            }
        }
        at = match next {
            0 => break,
            n => at.saturating_add(n),
        };
    }
    (out, read)
}

/// The record at the start of `r`: its name's units, its other fields, and the next record's offset from it (0
/// for the last); `None` when a field or the name runs past `r`.
fn record(r: &[u8]) -> Option<(Vec<u16>, Entry, usize)> {
    let [next, written, size, attributes, name_len, id, name] = RECORD;
    let u32_at = |at: usize| Some(u32::from_le_bytes(r.get(at..)?.get(..4)?.try_into().ok()?));
    let u64_at = |at: usize| Some(u64::from_le_bytes(r.get(at..)?.get(..8)?.try_into().ok()?));
    let name = r.get(name..)?.get(..u32_at(name_len)? as usize)?;
    let (units, _) = name.as_chunks();
    let entry = Entry {
        name: String::new(),
        size: u64_at(size)?,
        written: u64_at(written)?.cast_signed(),
        id: u64_at(id)?,
        attributes: u32_at(attributes)?,
    };
    let units = units.iter().map(|&c| u16::from_le_bytes(c)).collect();
    Some((units, entry, u32_at(next)? as usize))
}

pub type Renamed = Result<(), RenameError>;

/// An upload stored under this name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    pub name: String,
}

/// Why an upload was not stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// Nobody signed in, or impersonation failed: no file call was made.
    Unavailable,
    /// The folder, `.partial` or the file is a reparse point, or `.partial` is not a folder.
    Refused,
    /// The name and its 99 suffixed forms are taken: the reply `exists`.
    Exists,
    /// The name breaks a rule of `jdv_proto::file_name::check`: no call was made (issue #1524).
    BadName,
    /// The named call failed with this code.
    Failed(&'static str, u32),
}

/// Impersonation in effect and the user's folder held open and checked: what every transfer of the one file thread
/// shares, since a thread has one impersonation. Dropping it closes the folder, then ends the impersonation.
pub struct Session<F: UserFs> {
    folder: F::Handle,
    guard: F::Guard,
    _token: F::Token,
}

/// One upload's partial, new in `.partial`, which stays open with it.
#[must_use = "commit or abandon it, or its partial is left in `.partial`"]
pub struct Upload<F: UserFs> {
    file: F::Handle,
    _partial: F::Handle,
}

/// Takes the user's token, impersonates and opens the folder. Any failure of the first two is `Unavailable`, with
/// no file call made; a folder that is a reparse point is `Refused`.
pub fn open<F: UserFs>(fs: &mut F) -> Result<Session<F>, StoreError> {
    let unavailable = |_: u32| StoreError::Unavailable;
    let token = fs.token().map_err(unavailable)?;
    let guard = fs.impersonate(&token).map_err(unavailable)?;
    let folder = fs.open_folder(&guard).map_err(failed("open_folder"))?;
    real(fs, &guard, &folder)?;
    Ok(Session {
        folder,
        guard,
        _token: token,
    })
}

impl<F: UserFs> Session<F> {
    pub fn guard(&self) -> &F::Guard {
        &self.guard
    }

    pub fn folder(&self) -> &F::Handle {
        &self.folder
    }

    /// A new partial: `.partial` opened and checked, the file created in it and checked. A file that fails its
    /// check is removed. A failure leaves the session as it was.
    pub fn begin(&self, fs: &mut F) -> Result<Upload<F>, StoreError> {
        let g = &self.guard;
        let partial = fs.open_partial(g, &self.folder).map_err(|c| match c {
            NOT_A_FOLDER => StoreError::Refused,
            c => StoreError::Failed("open_partial", c),
        })?;
        real(fs, g, &partial)?;
        let file = fs.create_new(g, &partial).map_err(|c| match c {
            REPARSED_PARENT => StoreError::Refused,
            c => StoreError::Failed("create_new", c),
        })?;
        match real(fs, g, &file) {
            Ok(()) => Ok(Upload {
                file,
                _partial: partial,
            }),
            Err(e) => {
                let _ = fs.remove(g, file);
                Err(e)
            }
        }
    }

    /// Appends `bytes`. A failure keeps its code and removes nothing: the caller abandons the upload.
    pub fn write(&self, fs: &mut F, up: &mut Upload<F>, bytes: &[u8]) -> Result<(), StoreError> {
        let written = fs.write(&self.guard, &mut up.file, bytes);
        written.map_err(failed("write"))
    }

    /// Flushes the partial and renames it to `name` or the first free suffixed name. On any failure, a name the
    /// protocol refuses among them, the partial is removed.
    pub fn commit(&self, fs: &mut F, mut up: Upload<F>, name: &str) -> Result<Stored, StoreError> {
        let result = finish(fs, &self.guard, &self.folder, &mut up.file, name);
        if result.is_err() {
            // The store's own error is the answer; a partial left behind is the agent's sweep's.
            let _ = self.abandon(fs, up);
        }
        result
    }

    /// Removes the partial of an upload that will not be stored.
    pub fn abandon(&self, fs: &mut F, up: Upload<F>) -> Result<(), StoreError> {
        fs.remove(&self.guard, up.file).map_err(failed("remove"))
    }
}

/// Store `bytes` as `name` in the user's folder: the session's steps in order. Impersonation lasts for the whole
/// upload and ends on return, after every handle; on any failure once the partial exists, the partial is removed.
pub fn store<F: UserFs>(fs: &mut F, name: &str, bytes: &[u8]) -> Result<Stored, StoreError> {
    // The relay has checked it already; this keeps a name like `..\x` from any path built from it.
    file_name::check(name).map_err(|_| StoreError::BadName)?;
    let session = open(fs)?;
    let mut up = session.begin(fs)?;
    match session.write(fs, &mut up, bytes) {
        Ok(()) => session.commit(fs, up, name),
        Err(e) => {
            let _ = session.abandon(fs, up);
            Err(e)
        }
    }
}

/// `ERROR_DIRECTORY`, which `STATUS_NOT_A_DIRECTORY` reads as: `.partial` is a regular file.
const NOT_A_FOLDER: u32 = 267;

/// 1921 (`STATUS_REPARSE_POINT_NOT_RESOLVED`): Windows Server 2025 gives it to a relative `NtCreateFile` under a held
/// folder that was re-pointed since it was checked (issue #1737).
const REPARSED_PARENT: u32 = 1921;

fn failed(call: &'static str) -> impl Fn(u32) -> StoreError {
    move |code| StoreError::Failed(call, code)
}

/// `Refused` when `h` is a reparse point.
fn real<F: UserFs>(fs: &mut F, g: &F::Guard, h: &F::Handle) -> Result<(), StoreError> {
    let reparse = fs
        .is_reparse_point(g, h)
        .map_err(failed("is_reparse_point"))?;
    (!reparse).then_some(()).ok_or(StoreError::Refused)
}

/// Check the name, flush the partial, then rename it to the first free name.
fn finish<F: UserFs>(
    fs: &mut F,
    g: &F::Guard,
    folder: &F::Handle,
    file: &mut F::Handle,
    name: &str,
) -> Result<Stored, StoreError> {
    file_name::check(name).map_err(|_| StoreError::BadName)?;
    fs.flush(g, file).map_err(failed("flush"))?;
    let mut to = name.to_string();
    for n in 1..=SUFFIXES + 1 {
        match fs.rename_no_replace(g, folder, file, &to) {
            Ok(()) => return Ok(Stored { name: to }),
            Err(RenameError::Failed(code)) => return Err(failed("rename_no_replace")(code)),
            // A suffixed name over the length limit is `exists`, as on Linux.
            Err(RenameError::Taken) if n <= SUFFIXES => {
                to = file_name::suffixed(name, n).ok_or(StoreError::Exists)?;
            }
            Err(RenameError::Taken) => {}
        }
    }
    Err(StoreError::Exists)
}

/// The fake's guard: impersonation is in effect while one is alive.
#[derive(Debug)]
pub struct FakeGuard(Rc<Cell<bool>>);

impl Drop for FakeGuard {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

type H = &'static str;

/// A scripted [`UserFs`] whose handles are `"folder"`, `"partial"` and `"file"`. It records each call by its
/// method's name (a write with its length, a rename with its target), and panics on a file call whose guard is not
/// its own live one.
#[derive(Debug, Default)]
pub struct FakeUserFs {
    /// A call whose record starts with one of these names fails with its code.
    pub fails: Vec<(&'static str, u32)>,
    /// The handles that are reparse points.
    pub reparse: Vec<H>,
    /// The folder's names, matched without regard to case as NTFS does; the store itself never compares names.
    pub taken: Vec<String>,
    /// What `free_bytes` returns when it doesn't fail.
    pub free: u64,
    /// The folder's records, in the directory's order.
    pub entries: Vec<Entry>,
    /// What `read` gives, from its start, for any file.
    pub content: Vec<u8>,
    /// The size of the file `open_read` opened last.
    size: u64,
    pub calls: Vec<String>,
    live: Rc<Cell<bool>>,
}

pub use FakeUserFs as Fake;

impl FakeUserFs {
    /// Whether a guard is alive now.
    pub fn impersonating(&self) -> bool {
        self.live.get()
    }

    fn step(&mut self, g: Option<&FakeGuard>, call: &str) -> Result<(), u32> {
        let guarded = g.is_none_or(|g| Rc::ptr_eq(&g.0, &self.live) && g.0.get());
        assert!(guarded, "{call} without impersonation");
        self.calls.push(call.to_string());
        let fail = self.fails.iter().find(|(name, _)| call.starts_with(name));
        fail.map_or(Ok(()), |&(_, code)| Err(code))
    }
}

impl UserFs for FakeUserFs {
    type Token = ();
    type Guard = FakeGuard;
    type Handle = H;

    fn token(&mut self) -> Result<(), u32> {
        self.step(None, "token")
    }

    fn impersonate(&mut self, (): &()) -> Result<FakeGuard, u32> {
        self.step(None, "impersonate")?;
        self.live.set(true);
        Ok(FakeGuard(self.live.clone()))
    }

    fn open_folder(&mut self, g: &FakeGuard) -> Result<H, u32> {
        self.step(Some(g), "open_folder").map(|()| "folder")
    }

    fn open_partial(&mut self, g: &FakeGuard, _: &H) -> Result<H, u32> {
        self.step(Some(g), "open_partial").map(|()| "partial")
    }

    fn is_reparse_point(&mut self, g: &FakeGuard, h: &H) -> Result<bool, u32> {
        let reparse = self.reparse.contains(h);
        self.step(Some(g), &format!("is_reparse_point {h}"))
            .map(|()| reparse)
    }

    fn create_new(&mut self, g: &FakeGuard, _: &H) -> Result<H, u32> {
        self.step(Some(g), "create_new").map(|()| "file")
    }

    fn write(&mut self, g: &FakeGuard, _: &mut H, bytes: &[u8]) -> Result<(), u32> {
        self.step(Some(g), &format!("write {}", bytes.len()))
    }

    fn flush(&mut self, g: &FakeGuard, _: &mut H) -> Result<(), u32> {
        self.step(Some(g), "flush")
    }

    fn rename_no_replace(&mut self, g: &FakeGuard, folder: &H, _: &H, to: &str) -> Renamed {
        assert_eq!(*folder, "folder", "a rename into {folder}");
        self.step(Some(g), &format!("rename {to}"))
            .map_err(RenameError::Failed)?;
        if self.taken.iter().any(|t| t.eq_ignore_ascii_case(to)) {
            return Err(RenameError::Taken);
        }
        self.taken.push(to.to_string());
        Ok(())
    }

    fn remove(&mut self, g: &FakeGuard, _: H) -> Result<(), u32> {
        self.step(Some(g), "remove")
    }

    fn free_bytes(&mut self, g: &FakeGuard, _: &H) -> Result<u64, u32> {
        self.step(Some(g), "free_bytes").map(|()| self.free)
    }

    fn list(&mut self, g: &FakeGuard, dir: &H, max: usize) -> Result<Vec<Entry>, u32> {
        assert_eq!(*dir, "folder", "a listing of {dir}");
        self.step(Some(g), &format!("list {max}"))?;
        Ok(self.entries.iter().take(max).cloned().collect())
    }

    fn open_read(&mut self, g: &FakeGuard, dir: &H, name: &str) -> Result<H, u32> {
        assert_eq!(*dir, "folder", "an open in {dir}");
        self.step(Some(g), &format!("open_read {name}"))?;
        let named = |e: &&Entry| e.name.eq_ignore_ascii_case(name);
        self.size = self.entries.iter().find(named).ok_or(NOT_FOUND)?.size;
        Ok("download")
    }

    fn size(&mut self, g: &FakeGuard, file: &H) -> Result<u64, u32> {
        self.step(Some(g), &format!("size {file}"))
            .map(|()| self.size)
    }

    fn read(&mut self, g: &FakeGuard, _: &mut H, buf: &mut [u8]) -> Result<usize, u32> {
        let n = buf.len().min(self.content.len());
        self.step(Some(g), &format!("read {n}"))?;
        buf[..n].copy_from_slice(&self.content[..n]);
        self.content.drain(..n);
        Ok(n)
    }

    /// From the name's entry: a folder's name fails with 5, as `Win32`'s does.
    fn stat(&mut self, g: &FakeGuard, dir: &H, name: &str) -> Result<Stat, u32> {
        assert_eq!(*dir, "folder", "a stat in {dir}");
        self.step(Some(g), &format!("stat {name}"))?;
        let named = |e: &&Entry| e.name.eq_ignore_ascii_case(name);
        let entry = self.entries.iter().find(named).ok_or(NOT_FOUND)?;
        if entry.attributes & DIRECTORY != 0 {
            return Err(5);
        }
        let regular = entry.attributes & REPARSE_POINT == 0;
        Ok(Stat {
            size: entry.size,
            regular,
        })
    }
}

#[cfg(test)]
mod tests;
