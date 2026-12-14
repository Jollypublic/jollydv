use std::path::Path;
use std::process::Command;
use std::sync::PoisonError;

use super::*;
use crate::user_file::{OwnProcess, TOKENS};
use crate::user_file_plan::{DIRECTORY, MAX_ENTRIES, RECORD, REPARSE_POINT, list};
use crate::user_file_plan::{ReadError, open_read};
use crate::user_file_plan::{StoreError, Stored, store};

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
fn with<T>(dir: &Path, f: impl FnOnce(&mut Win32UserFs<OwnProcess>) -> T) -> T {
    let _lock = TOKENS.lock().unwrap_or_else(PoisonError::into_inner);
    let base = Some(dir.to_path_buf());
    f(&mut Win32UserFs {
        source: OwnProcess,
        base,
    })
}

fn opened(s: &mut Win32UserFs<OwnProcess>) -> (FsGuard, Handle, Handle) {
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
        assert!(matches!(again, Err(c) if c == ERROR_ALREADY_EXISTS.0 || c == ERROR_FILE_EXISTS.0));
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
