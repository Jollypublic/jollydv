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

use jdv_proto::file::{MAX_FILE, MAX_OFFERS};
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
    files.retain(|e| regular(e) && e.size <= MAX_FILE && file_name::check(&e.name).is_ok());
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
pub struct Fake {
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

impl Fake {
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

impl UserFs for Fake {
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
mod tests {
    use std::panic::AssertUnwindSafe;

    use super::*;

    const HEAD: &str = "token,impersonate,open_folder,is_reparse_point folder,open_partial,\
                        is_reparse_point partial,create_new";

    fn calls(tail: &str) -> Vec<String> {
        let all = format!("{HEAD},{tail}");
        all.split(',').map(String::from).collect()
    }

    fn fake(fails: &[(&'static str, u32)], taken: &[&str]) -> Fake {
        let taken = taken.iter().map(|&n| n.to_string()).collect();
        Fake {
            fails: fails.to_vec(),
            taken,
            ..Fake::default()
        }
    }

    fn all_taken() -> Fake {
        let mut fs = fake(&[], &["a.txt"]);
        let more = (1..=SUFFIXES).map(|n| format!("a ({n}).txt"));
        fs.taken.extend(more);
        fs
    }

    fn stored(name: &str) -> Result<Stored, StoreError> {
        Ok(Stored { name: name.into() })
    }

    #[test]
    fn no_token_is_unavailable_and_writes_nothing() {
        let mut fs = fake(&[("token", 1008)], &[]);
        assert_eq!(store(&mut fs, "a.txt", b"x"), Err(StoreError::Unavailable));
        assert_eq!(fs.calls, ["token"]);
    }

    #[test]
    fn a_bad_name_makes_no_call() {
        for name in ["..\\a.txt", "a/b.txt", "", "CON"] {
            let mut fs = Fake::default();
            assert_eq!(
                store(&mut fs, name, b"x"),
                Err(StoreError::BadName),
                "{name}"
            );
            assert!(fs.calls.is_empty(), "{name}");
        }
    }

    #[test]
    fn a_failed_impersonation_makes_no_file_call() {
        let mut fs = fake(&[("impersonate", 1346)], &[]);
        assert_eq!(store(&mut fs, "a.txt", b"x"), Err(StoreError::Unavailable));
        assert_eq!(fs.calls, ["token", "impersonate"]);
    }

    #[test]
    fn a_reparse_point_folder_is_refused() {
        let all = calls("is_reparse_point file");
        for (handle, len) in [("folder", 4), ("partial", 6), ("file", 8)] {
            let mut fs = fake(&[], &[]);
            fs.reparse = vec![handle];
            assert_eq!(store(&mut fs, "a.txt", b"x"), Err(StoreError::Refused));
            let removed = fs.calls.get(len).cloned();
            assert_eq!(fs.calls[..len], all[..len], "{handle}");
            assert_eq!(removed.as_deref(), (handle == "file").then_some("remove"));
        }
    }

    #[test]
    fn a_partial_folder_that_is_a_file_is_refused() {
        // NtCreateFile's STATUS_NOT_A_DIRECTORY for a regular file named `.partial` reads as 267 (issue #1569).
        let mut fs = fake(&[("open_partial", 267)], &[]);
        assert_eq!(store(&mut fs, "a.txt", b"x"), Err(StoreError::Refused));
        assert_eq!(fs.calls, calls("")[..5]);
        let mut fs = fake(&[("open_partial", 5)], &[]);
        assert_eq!(
            store(&mut fs, "a.txt", b"x"),
            Err(StoreError::Failed("open_partial", 5))
        );
    }

    #[test]
    fn a_partial_re_pointed_before_create_new_is_refused() {
        // Windows Server 2025 gives 1921 to a relative open under a held folder that became a mount point (#1737).
        let mut fs = fake(&[("create_new", 1921)], &[]);
        assert_eq!(store(&mut fs, "a.txt", b"x"), Err(StoreError::Refused));
        assert_eq!(fs.calls, calls("")[..7]);
        let mut fs = fake(&[("create_new", 5)], &[]);
        assert_eq!(
            store(&mut fs, "a.txt", b"x"),
            Err(StoreError::Failed("create_new", 5))
        );
    }

    #[test]
    fn a_taken_name_becomes_stem_1() {
        // `Report.txt` beside `REPORT.TXT` is 1 new file and 0 overwritten.
        let mut fs = fake(&[], &["REPORT.TXT"]);
        let result = store(&mut fs, "Report.txt", b"abc");
        assert_eq!(result, stored("Report (1).txt"));
        assert_eq!(fs.taken, ["REPORT.TXT", "Report (1).txt"]);
    }

    #[test]
    fn ninety_nine_taken_names_give_exists() {
        let mut fs = all_taken();
        assert_eq!(store(&mut fs, "a.txt", b"x"), Err(StoreError::Exists));
        let renames = fs.calls.iter().filter(|c| c.starts_with("rename"));
        assert_eq!(renames.count(), 100);
        fs.taken.retain(|t| t != "a (99).txt");
        assert_eq!(store(&mut fs, "a.txt", b"x"), stored("a (99).txt"));
    }

    #[test]
    fn the_fake_is_never_asked_to_compare_names() {
        // The collision is found by the rename alone: no other call names a file.
        let mut fs = fake(&[], &["a.txt"]);
        assert_eq!(store(&mut fs, "a.txt", b"xy"), stored("a (1).txt"));
        let tail = "is_reparse_point file,write 2,flush,rename a.txt,rename a (1).txt";
        assert_eq!(fs.calls, calls(tail));
    }

    #[test]
    fn the_partial_is_removed_when_the_write_fails() {
        let mut fs = fake(&[("write", 112)], &[]);
        let failed = Err(StoreError::Failed("write", 112));
        assert_eq!(store(&mut fs, "a.txt", b"x"), failed);
        assert_eq!(fs.calls, calls("is_reparse_point file,write 1,remove"));
        assert!(fs.taken.is_empty());
    }

    #[test]
    fn the_partial_is_removed_when_every_name_is_taken() {
        let mut fs = all_taken();
        assert_eq!(store(&mut fs, "a.txt", b"x"), Err(StoreError::Exists));
        assert_eq!(fs.calls.last().map(String::as_str), Some("remove"));
        assert_eq!(fs.taken.len(), 100);
    }

    #[test]
    fn free_bytes_needs_the_guard() {
        let mut fs = Fake {
            free: 5 << 30,
            ..Fake::default()
        };
        let g = fs.impersonate(&()).expect("the fake's guard");
        assert_eq!(fs.free_bytes(&g, &"folder"), Ok(5 << 30));
        assert_eq!(fs.calls, ["impersonate", "free_bytes"]);
        let stray = Fake::default()
            .impersonate(&())
            .expect("another fake's guard");
        let call = std::panic::catch_unwind(AssertUnwindSafe(|| fs.free_bytes(&stray, &"folder")));
        assert!(call.is_err(), "free_bytes ran under a guard not its own");
    }

    #[test]
    fn a_scripted_error_is_returned() {
        let mut fs = fake(&[("free_bytes", 21)], &[]);
        let g = fs.impersonate(&()).expect("the fake's guard");
        assert_eq!(fs.free_bytes(&g, &"folder"), Err(21));
        assert_eq!(fs.calls.last().map(String::as_str), Some("free_bytes"));
    }

    fn entry(name: &str, size: u64, written: i64, attributes: u32) -> Entry {
        let (name, id) = (name.to_string(), 7);
        Entry {
            name,
            size,
            written,
            id,
            attributes,
        }
    }

    fn listed(entries: impl IntoIterator<Item = Entry>) -> Vec<String> {
        let mut fs = fake(&[], &[]);
        fs.entries = entries.into_iter().collect();
        let g = fs.impersonate(&()).expect("the fake's guard");
        let files = list(&mut fs, &g, &"folder").expect("a listing");
        assert_eq!(fs.calls, ["impersonate", "list 4096"]);
        files.into_iter().map(|e| e.name).collect()
    }

    #[test]
    fn the_list_is_the_folder_s_regular_files() {
        // A name the protocol refuses and a file over the transfer limit are not offered.
        let small = [entry("a.txt", 3, 2, 0x20), entry("CON", 1, 5, 0x20)];
        let large = [
            entry("big", MAX_FILE + 1, 9, 0x20),
            entry("full", MAX_FILE, 1, 0x20),
        ];
        assert_eq!(listed(small.into_iter().chain(large)), ["a.txt", "full"]);
    }

    #[test]
    fn the_partial_folder_and_a_reparse_point_are_never_listed() {
        let links = [
            entry("link.txt", 0, 4, 0x20 | REPARSE_POINT),
            entry("away", 0, 5, 0x410),
        ];
        let rest = [
            entry(".partial", 0, 6, DIRECTORY),
            entry("a.txt", 3, 2, 0x20),
        ];
        assert_eq!(listed(links.into_iter().chain(rest)), ["a.txt"]);
    }

    #[test]
    fn the_newest_64_are_listed_newest_first() {
        let old = (0..70).map(|n| entry(&format!("f{n:02}"), 1, n, 0));
        let names = listed(old.chain([entry("b", 1, 69, 0), entry("a", 1, 69, 0)]));
        assert_eq!((names.len(), &names[63][..]), (MAX_OFFERS, "f08"));
        assert_eq!(names[..4], ["a", "b", "f69", "f68"]);
    }

    #[test]
    fn a_failed_listing_keeps_its_code() {
        let mut fs = fake(&[("list", 5)], &[]);
        let g = fs.impersonate(&()).expect("the fake's guard");
        let failed = Err(StoreError::Failed("list", 5));
        assert_eq!(list(&mut fs, &g, &"folder"), failed);
    }

    /// One record of a 3-byte file as `NtQueryDirectoryFile` writes it, the next one following it unless it is
    /// `last`. Each field is written as eight bytes in the record's order, so the next one overwrites its zeros.
    fn raw(name: &[u16], last: bool) -> Vec<u8> {
        let mut r = vec![0; RECORD[6]];
        r.extend(name.iter().flat_map(|u| u.to_le_bytes()));
        r.resize(r.len().next_multiple_of(8), 0);
        let next = if last { 0 } else { r.len() as u64 };
        let fields = [next, 11, 3, 0x20, name.len() as u64 * 2, 7];
        for (at, value) in RECORD.into_iter().zip(fields) {
            r[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        r
    }

    #[test]
    fn a_record_that_overruns_the_buffer_ends_the_parse() {
        // `.` and `..` are not counted; a lone surrogate, the fourth name, is counted and left out.
        let mut names = [".", "..", "a.txt", "?", "b"].map(|s| s.encode_utf16().collect());
        names[3] = vec![0xD800];
        let records = names.iter().enumerate().map(|(i, n)| raw(n, i == 4));
        let buffer: Vec<u8> = records.flatten().collect();
        let (a, b) = (entry("a.txt", 3, 11, 0x20), entry("b", 3, 11, 0x20));
        assert_eq!(entries(&buffer, 9), (vec![a.clone(), b], 3));
        assert_eq!(entries(&buffer, 2), (vec![a.clone()], 2));
        assert_eq!(entries(&buffer, 0), (vec![], 0));
        // The last record's name cut off; a next offset past the end; a name longer than the buffer; half a header.
        let cut = &buffer[..buffer.len() - 8];
        assert_eq!(entries(cut, 9), (vec![a.clone()], 2));
        let mut far = raw(&names[2], false);
        assert_eq!(entries(&far, 9), (vec![a], 1));
        far[RECORD[4]..RECORD[4] + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(entries(&far, 9), (vec![], 0));
        assert_eq!(entries(&far[..RECORD[6] - 1], 9), (vec![], 0));
    }

    /// What `open_read` answers for `name` at `size` in a folder holding `a.txt` of 3 bytes, and the calls made.
    fn read_open(fs: &mut Fake, name: &str, size: u64) -> (Result<H, ReadError>, Vec<String>) {
        fs.entries = vec![entry("a.txt", 3, 2, 0x20)];
        let g = fs.impersonate(&()).expect("the fake's guard");
        let opened = open_read(fs, &g, &"folder", name, size);
        (opened, std::mem::take(&mut fs.calls).split_off(1))
    }

    #[test]
    fn a_missing_file_is_gone() {
        let (opened, calls) = read_open(&mut Fake::default(), "b.txt", 3);
        assert_eq!(
            (opened, calls),
            (Err(ReadError::Gone), vec!["open_read b.txt".into()])
        );
    }

    #[test]
    fn a_bad_name_is_gone_and_makes_no_call() {
        for name in ["..\\a.txt", "a/b.txt", "a.txt:s", "", "CON"] {
            let (opened, calls) = read_open(&mut Fake::default(), name, 3);
            assert_eq!((opened, calls), (Err(ReadError::Gone), vec![]), "{name}");
        }
    }

    #[test]
    fn a_reparse_point_is_refused_for_a_download() {
        let mut fs = fake(&[], &[]);
        fs.reparse = vec!["download"];
        let (opened, calls) = read_open(&mut fs, "a.txt", 3);
        assert_eq!(opened, Err(ReadError::Refused));
        assert_eq!(calls, ["open_read a.txt", "is_reparse_point download"]);
    }

    #[test]
    fn another_size_is_gone() {
        let (opened, calls) = read_open(&mut Fake::default(), "A.TXT", 4);
        assert_eq!(opened, Err(ReadError::Gone));
        assert_eq!(
            calls,
            [
                "open_read A.TXT",
                "is_reparse_point download",
                "size download"
            ]
        );
        assert_eq!(
            read_open(&mut Fake::default(), "a.txt", 3).0,
            Ok("download")
        );
    }

    #[test]
    fn any_other_failure_keeps_its_call_and_code() {
        for (call, code) in [("open_read", 32), ("is_reparse_point", 5), ("size", 6)] {
            let (opened, _) = read_open(&mut fake(&[(call, code)], &[]), "a.txt", 3);
            assert_eq!(opened, Err(ReadError::Failed(call, code)));
        }
    }

    #[test]
    fn a_read_needs_the_guard() {
        let mut fs = fake(&[], &[]);
        fs.content = b"abc".to_vec();
        let (g, mut buf) = (fs.impersonate(&()).expect("the fake's guard"), [0; 2]);
        let mut read = |fs: &mut Fake, g| {
            fs.read(g, &mut "download", &mut buf)
                .map(|n| buf[..n].to_vec())
        };
        assert_eq!(read(&mut fs, &g), Ok(b"ab".to_vec()));
        assert_eq!(
            (read(&mut fs, &g), read(&mut fs, &g)),
            (Ok(b"c".to_vec()), Ok(vec![]))
        );
        let stray = Fake::default()
            .impersonate(&())
            .expect("another fake's guard");
        let call = std::panic::catch_unwind(AssertUnwindSafe(|| read(&mut fs, &stray)));
        assert!(call.is_err(), "read ran under a guard not its own");
    }

    #[test]
    fn the_guard_is_dropped_at_the_end() {
        let mut fs = Fake::default();
        assert!(store(&mut fs, "a.txt", b"x").is_ok());
        assert!(!fs.impersonating());
        fs.fails = vec![("write", 112)];
        assert!(store(&mut fs, "b.txt", b"x").is_err());
        assert!(!fs.impersonating());
    }

    /// A session on `fs` with one upload begun.
    fn begun(fs: &mut Fake) -> (Session<Fake>, Upload<Fake>) {
        let session = open(fs).expect("a session");
        let up = session.begin(fs).expect("an upload");
        (session, up)
    }

    #[test]
    fn the_steps_make_the_calls_of_store_in_order() {
        let mut fs = Fake::default();
        let (session, mut up) = begun(&mut fs);
        assert_eq!(session.write(&mut fs, &mut up, b"ab"), Ok(()));
        assert_eq!(session.write(&mut fs, &mut up, b"c"), Ok(()));
        assert_eq!(session.commit(&mut fs, up, "a.txt"), stored("a.txt"));
        let tail = "is_reparse_point file,write 2,write 1,flush,rename a.txt";
        assert_eq!(fs.calls, calls(tail));
        // With nobody signed in there is no session, and no file call.
        for call in ["token", "impersonate"] {
            let mut fs = fake(&[(call, 1008)], &[]);
            assert_eq!(open(&mut fs).err(), Some(StoreError::Unavailable));
            assert_eq!(fs.calls.last().map(String::as_str), Some(call));
        }
    }

    #[test]
    fn two_uploads_share_one_session_and_one_impersonation() {
        let mut fs = Fake::default();
        let (session, first) = begun(&mut fs);
        let second = session.begin(&mut fs).expect("a second upload");
        assert_eq!(session.commit(&mut fs, first, "a.txt"), stored("a.txt"));
        assert_eq!(
            session.commit(&mut fs, second, "a.txt"),
            stored("a (1).txt")
        );
        let count = |call: &str| fs.calls.iter().filter(|c| c.starts_with(call)).count();
        assert_eq!(
            (count("token"), count("impersonate"), count("open_folder")),
            (1, 1, 1)
        );
        assert_eq!((count("open_partial"), count("create_new")), (2, 2));
    }

    #[test]
    fn the_guard_lives_until_the_session_is_dropped() {
        let mut fs = Fake::default();
        let (session, up) = begun(&mut fs);
        assert_eq!(session.commit(&mut fs, up, "a.txt"), stored("a.txt"));
        let up = session.begin(&mut fs).expect("an upload");
        assert_eq!(session.abandon(&mut fs, up), Ok(()));
        assert!(fs.impersonating(), "a transfer's end is not the session's");
        drop(session);
        assert!(!fs.impersonating());
        // A session that does not open leaves no impersonation behind.
        fs.reparse = vec!["folder"];
        assert_eq!(open(&mut fs).err(), Some(StoreError::Refused));
        assert!(!fs.impersonating());
    }

    #[test]
    fn a_failed_begin_leaves_the_session_usable() {
        let mut fs = fake(&[("create_new", 1921)], &[]);
        let session = open(&mut fs).expect("a session");
        assert_eq!(session.begin(&mut fs).err(), Some(StoreError::Refused));
        fs.fails.clear();
        fs.reparse = vec!["file"];
        assert_eq!(session.begin(&mut fs).err(), Some(StoreError::Refused));
        assert_eq!(fs.calls.last().map(String::as_str), Some("remove"));
        fs.reparse.clear();
        let up = session.begin(&mut fs).expect("an upload");
        assert!(fs.impersonating());
        assert_eq!(session.commit(&mut fs, up, "a.txt"), stored("a.txt"));
    }

    #[test]
    fn abandon_removes_the_partial() {
        let mut fs = Fake::default();
        let (session, mut up) = begun(&mut fs);
        assert_eq!(session.write(&mut fs, &mut up, b"x"), Ok(()));
        assert_eq!(session.abandon(&mut fs, up), Ok(()));
        assert_eq!(fs.calls, calls("is_reparse_point file,write 1,remove"));
        assert!(fs.taken.is_empty());
    }

    #[test]
    fn a_failed_commit_removes_the_partial() {
        // Every name taken, a name the protocol refuses (before any call), and a flush that fails.
        let cases = [
            (all_taken(), "a.txt", StoreError::Exists),
            (Fake::default(), "..\\a.txt", StoreError::BadName),
            (
                fake(&[("flush", 5)], &[]),
                "a.txt",
                StoreError::Failed("flush", 5),
            ),
        ];
        for (mut fs, name, error) in cases {
            let (session, up) = begun(&mut fs);
            assert_eq!(session.commit(&mut fs, up, name), Err(error), "{name}");
            assert_eq!(
                fs.calls.last().map(String::as_str),
                Some("remove"),
                "{name}"
            );
        }
    }

    #[test]
    fn a_full_disk_write_keeps_112() {
        let mut fs = fake(&[("write", 112)], &[]);
        let (session, mut up) = begun(&mut fs);
        let full = Err(StoreError::Failed("write", 112));
        assert_eq!(session.write(&mut fs, &mut up, b"x"), full);
        // The write removes nothing itself: the caller abandons the upload.
        assert_eq!(fs.calls.last().map(String::as_str), Some("write 1"));
        assert_eq!(session.abandon(&mut fs, up), Ok(()));
        assert_eq!(fs.calls.last().map(String::as_str), Some("remove"));
    }

    #[test]
    fn stat_answers_from_the_entry() {
        let mut fs = fake(&[], &[]);
        fs.entries = vec![
            entry("a.txt", 3, 2, 0x20),
            entry("link", 0, 1, REPARSE_POINT),
            entry("sub", 0, 1, DIRECTORY),
        ];
        let g = fs.impersonate(&()).expect("the fake's guard");
        let stat = |size, regular| Ok(Stat { size, regular });
        assert_eq!(fs.stat(&g, &"folder", "A.TXT"), stat(3, true));
        assert_eq!(fs.stat(&g, &"folder", "link"), stat(0, false));
        assert_eq!(fs.stat(&g, &"folder", "sub"), Err(5));
        assert_eq!(fs.stat(&g, &"folder", "b.txt"), Err(NOT_FOUND));
        let stats = ["stat A.TXT", "stat link", "stat sub", "stat b.txt"];
        assert_eq!(fs.calls[1..], stats);
    }

    #[test]
    fn a_failed_stat_keeps_its_code() {
        let mut fs = fake(&[("stat", 32)], &[]);
        fs.entries = vec![entry("a.txt", 3, 2, 0x20)];
        let g = fs.impersonate(&()).expect("the fake's guard");
        assert_eq!(fs.stat(&g, &"folder", "a.txt"), Err(32));
        assert_eq!(fs.calls, ["impersonate", "stat a.txt"]);
    }
}
