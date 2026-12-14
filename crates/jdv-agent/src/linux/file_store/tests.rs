use super::*;
use rustix::fs::symlinkat;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

struct Home(PathBuf);
impl Home {
    fn new(tag: &str) -> Home {
        let p = std::env::temp_dir().join(format!("jdv-storage-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Home(p)
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn creates_folder_at_0700() {
    let h = Home::new("mk");
    Storage::open(&h.0, euid()).unwrap();
    assert_eq!(mode(&h.0.join("jdv-files")), 0o700);
    assert_eq!(mode(&h.0.join("jdv-files/.partial")), 0o700);
    // Reopening an existing folder is fine.
    Storage::open(&h.0, euid()).unwrap();
}

#[test]
fn symlinked_folder_is_refused() {
    let h = Home::new("ln");
    let other = h.0.join("other");
    std::fs::create_dir(&other).unwrap();
    symlinkat(&other, rustix::fs::CWD, h.0.join("jdv-files")).unwrap();
    assert!(Storage::open(&h.0, euid()).is_err());
    assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
    let _ = unlinkat(rustix::fs::CWD, h.0.join("jdv-files"), AtFlags::empty());
}

#[test]
fn group_writable_folder_is_refused() {
    let h = Home::new("gw");
    let d = h.0.join("jdv-files");
    std::fs::create_dir(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(Storage::open(&h.0, euid()).is_err());
}

#[test]
fn open_empties_partial_without_following_links() {
    let h = Home::new("clr");
    Storage::open(&h.0, euid()).unwrap();
    let p = h.0.join("jdv-files/.partial");
    let victim = h.0.join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    std::fs::write(p.join("stale-1"), b"x").unwrap();
    symlinkat(&victim, rustix::fs::CWD, p.join("link")).unwrap();
    std::fs::create_dir(p.join("sub")).unwrap();
    Storage::open(&h.0, euid()).unwrap();
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    let left: Vec<_> = std::fs::read_dir(&p)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, vec![std::ffi::OsString::from("sub")]);
}

#[test]
fn partials_are_0600_unique_and_discardable() {
    let h = Home::new("part");
    let s = Storage::open(&h.0, euid()).unwrap();
    let a = s.create_partial(7).unwrap();
    let b = s.create_partial(7).unwrap();
    assert_ne!(a.name, b.name);
    let p = h.0.join("jdv-files/.partial");
    assert_eq!(mode(&p.join(&a.name)), 0o600);
    s.discard(a).unwrap();
    s.discard(b).unwrap();
    assert_eq!(std::fs::read_dir(&p).unwrap().count(), 0);
}

fn my_pid() -> i32 {
    rustix::process::getpid().as_raw_nonzero().get()
}

#[test]
fn second_open_keeps_a_live_partial() {
    let h = Home::new("two");
    let s1 = Storage::open(&h.0, euid()).unwrap();
    let p = put(&s1, b"first");
    let name = p.name.clone();
    let _s2 = Storage::open(&h.0, euid()).unwrap();
    assert!(h.0.join("jdv-files/.partial").join(&name).exists());
    let got = s1.commit(p, "up.txt").unwrap();
    assert_eq!(
        std::fs::read(h.0.join("jdv-files").join(got)).unwrap(),
        b"first"
    );
}

#[test]
fn open_sweeps_dead_and_foreign_names_and_keeps_own() {
    let h = Home::new("sweep");
    Storage::open(&h.0, euid()).unwrap();
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let dead = child.id();
    child.wait().unwrap();
    let p = h.0.join("jdv-files/.partial");
    let gone = format!("{dead}-0123456789abcdef-1");
    let mine = format!("{}-0123456789abcdef-2", my_pid());
    for n in [gone.as_str(), "9-0", mine.as_str()] {
        std::fs::write(p.join(n), b"x").unwrap();
    }
    Storage::open(&h.0, euid()).unwrap();
    assert!(!p.join(&gone).exists());
    assert!(!p.join("9-0").exists());
    assert!(p.join(&mine).exists());
}

#[test]
fn partial_names_start_with_this_pid_and_differ() {
    let h = Home::new("pid");
    let s = Storage::open(&h.0, euid()).unwrap();
    let a = s.create_partial(5).unwrap();
    let b = s.create_partial(5).unwrap();
    let prefix = format!("{}-", my_pid());
    assert!(a.name.starts_with(&prefix), "{}", a.name);
    assert!(b.name.starts_with(&prefix), "{}", b.name);
    assert!(a.name.ends_with("-5"), "{}", a.name);
    assert_eq!(parse_partial(&a.name), Some(rustix::process::getpid()));
    assert_ne!(a.name, b.name);
}

#[test]
fn own_partial_older_than_an_hour_is_swept() {
    let h = Home::new("old");
    Storage::open(&h.0, euid()).unwrap();
    let path = h.0.join(format!(
        "jdv-files/.partial/{}-0123456789abcdef-3",
        my_pid()
    ));
    let f = std::fs::File::create(&path).unwrap();
    let two_hours = std::time::Duration::from_secs(2 * 3600);
    f.set_modified(std::time::SystemTime::now() - two_hours)
        .unwrap();
    drop(f);
    Storage::open(&h.0, euid()).unwrap();
    assert!(!path.exists());
}

#[test]
fn free_bytes_is_nonzero() {
    let h = Home::new("free");
    let s = Storage::open(&h.0, euid()).unwrap();
    assert!(s.free_bytes().unwrap() > 0);
}

fn put(s: &Storage, body: &[u8]) -> Partial {
    let p = s.create_partial(1).unwrap();
    rustix::io::write(&p.fd, body).unwrap();
    p
}

fn partial_count(h: &Home) -> usize {
    std::fs::read_dir(h.0.join("jdv-files/.partial"))
        .unwrap()
        .count()
}

#[test]
fn commit_beside_existing_name_is_suffixed() {
    let h = Home::new("c1");
    let s = Storage::open(&h.0, euid()).unwrap();
    std::fs::write(h.0.join("jdv-files/a.txt"), b"old").unwrap();
    let got = s.commit(put(&s, b"new"), "a.txt").unwrap();
    assert_eq!(got, "a (1).txt");
    assert_eq!(std::fs::read(h.0.join("jdv-files/a.txt")).unwrap(), b"old");
    assert_eq!(
        std::fs::read(h.0.join("jdv-files/a (1).txt")).unwrap(),
        b"new"
    );
    assert_eq!(partial_count(&h), 0);
}

#[test]
fn link_path_stores_and_refuses_existing() {
    let h = Home::new("c2");
    let s = Storage::open(&h.0, euid()).unwrap();
    let p = put(&s, b"new");
    s.link_into(&p, "b.txt").unwrap();
    assert_eq!(std::fs::read(h.0.join("jdv-files/b.txt")).unwrap(), b"new");
    assert_eq!(partial_count(&h), 0);
    std::fs::write(h.0.join("jdv-files/c.txt"), b"old").unwrap();
    let q = put(&s, b"x");
    assert_eq!(s.link_into(&q, "c.txt"), Err(Errno::EXIST));
    assert_eq!(std::fs::read(h.0.join("jdv-files/c.txt")).unwrap(), b"old");
    assert_eq!(partial_count(&h), 1);
}

#[test]
fn commit_stores_the_fd_not_what_the_name_holds() {
    let h = Home::new("swap");
    let s = Storage::open(&h.0, euid()).unwrap();
    let p = put(&s, b"mine");
    let at = h.0.join("jdv-files/.partial").join(&p.name);
    std::fs::rename(&at, h.0.join("aside")).unwrap();
    std::fs::write(&at, b"other").unwrap();
    let got = s.commit(p, "d.txt").unwrap();
    assert_eq!(
        std::fs::read(h.0.join("jdv-files").join(got)).unwrap(),
        b"mine"
    );
    assert_eq!(std::fs::read(&at).unwrap(), b"other");
    assert_eq!(partial_count(&h), 1);
}

#[test]
fn plain_commit_leaves_partial_empty() {
    let h = Home::new("plain");
    let s = Storage::open(&h.0, euid()).unwrap();
    let got = s.commit(put(&s, b"x"), "e.txt").unwrap();
    assert_eq!(got, "e.txt");
    assert_eq!(partial_count(&h), 0);
}

#[test]
fn ninety_nine_taken_suffixes_give_exists_and_no_partial_is_left() {
    let h = Home::new("c3");
    let s = Storage::open(&h.0, euid()).unwrap();
    let d = h.0.join("jdv-files");
    std::fs::write(d.join("a.txt"), b"0").unwrap();
    for n in 1..=99 {
        std::fs::write(d.join(format!("a ({n}).txt")), b"0").unwrap();
    }
    let r = s.commit(put(&s, b"new"), "a.txt");
    assert!(matches!(r, Err(CommitError::Exists)));
    assert!(!d.join("a (100).txt").exists());
    // A failed commit must not leave the partial behind.
    assert_eq!(partial_count(&h), 0);
}

#[test]
fn bad_name_is_refused_before_rename_and_discards_the_partial() {
    let h = Home::new("c4");
    let s = Storage::open(&h.0, euid()).unwrap();
    let r = s.commit(put(&s, b"new"), "../x");
    assert!(matches!(r, Err(CommitError::BadName(_))));
    let n = std::fs::read_dir(h.0.join("jdv-files")).unwrap().count();
    assert_eq!(n, 1); // only .partial
    assert_eq!(partial_count(&h), 0);
}

fn mkfile(h: &Home, name: &str, body: &[u8]) {
    std::fs::write(h.0.join("jdv-files").join(name), body).unwrap();
}

fn names(v: &[Listed]) -> Vec<&str> {
    v.iter().map(|l| l.name.as_str()).collect()
}

fn mkfifo(path: PathBuf) {
    rustix::fs::mknodat(
        rustix::fs::CWD,
        path,
        FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
}

#[test]
fn scan_cap_counts_non_utf8_names() {
    // A non-UTF-8 name must be counted, not skipped.
    use std::os::unix::ffi::OsStrExt;
    let h = Home::new("cap");
    let s = Storage::open(&h.0, euid()).unwrap();
    for i in 0..10u8 {
        let raw = [0xff, b'a' + i];
        let n = std::ffi::OsStr::from_bytes(&raw);
        std::fs::write(h.0.join("jdv-files").join(n), b"x").unwrap();
    }
    let (listed, seen) = s.scan(4).unwrap();
    assert!(listed.is_empty());
    assert_eq!(seen, 4);
}

#[test]
fn list_skips_links_fifos_dirs_bad_names_and_over_cap() {
    let h = Home::new("ls");
    let s = Storage::open(&h.0, euid()).unwrap();
    let d = h.0.join("jdv-files");
    mkfile(&h, "ok.txt", b"abc");
    symlinkat("ok.txt", rustix::fs::CWD, d.join("link")).unwrap();
    mkfifo(d.join("fifo"));
    std::fs::create_dir(d.join("sub")).unwrap();
    mkfile(&h, ".hidden", b"x");
    let big = std::fs::File::create(d.join("big")).unwrap();
    big.set_len(MAX_FILE_BYTES + 1).unwrap();
    let l = s.list().unwrap();
    assert_eq!(names(&l), vec!["ok.txt"]);
    assert_eq!(l[0].size, 3);
}

#[test]
fn list_keeps_newest_64_of_70_in_order() {
    let h = Home::new("l70");
    let s = Storage::open(&h.0, euid()).unwrap();
    let d = h.0.join("jdv-files");
    let base = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
    for i in 0..70u64 {
        let f = std::fs::File::create(d.join(format!("f{i:02}"))).unwrap();
        f.set_modified(base + std::time::Duration::from_secs(i))
            .unwrap();
    }
    let l = s.list().unwrap();
    let want: Vec<String> = (6..70).rev().map(|i| format!("f{i:02}")).collect();
    let want: Vec<&str> = want.iter().map(String::as_str).collect();
    assert_eq!(names(&l), want);
}

#[test]
fn open_read_reads_a_regular_file_and_refuses_the_rest() {
    let h = Home::new("rd");
    let s = Storage::open(&h.0, euid()).unwrap();
    let d = h.0.join("jdv-files");
    mkfile(&h, "a.txt", b"hello");
    let fd = s.open_read("a.txt", 5).unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(rustix::io::read(&fd, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"hello");
    assert!(matches!(s.open_read("a.txt", 4), Err(ReadError::Gone)));
    symlinkat("a.txt", rustix::fs::CWD, d.join("link")).unwrap();
    assert!(matches!(s.open_read("link", 5), Err(ReadError::Gone)));
    mkfifo(d.join("fifo"));
    assert!(matches!(s.open_read("fifo", 0), Err(ReadError::Gone)));
    std::fs::create_dir(d.join("sub")).unwrap();
    assert!(matches!(s.open_read("sub", 0), Err(ReadError::Gone)));
}

#[test]
fn root_is_refused() {
    let h = Home::new("root");
    assert!(Storage::open(&h.0, 0).is_err());
    assert!(!h.0.join("jdv-files").exists());
}
