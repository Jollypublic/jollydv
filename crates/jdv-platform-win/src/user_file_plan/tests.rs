use std::panic::AssertUnwindSafe;

use super::*;

const HEAD: &str = "token,impersonate,open_folder,is_reparse_point folder,open_partial,\
                    is_reparse_point partial,create_new";

fn calls(tail: &str) -> Vec<String> {
    let all = format!("{HEAD},{tail}");
    all.split(',').map(String::from).collect()
}

fn fake(fails: &[(&'static str, u32)], taken: &[&str]) -> FakeUserFs {
    let taken = taken.iter().map(|&n| n.to_string()).collect();
    FakeUserFs {
        fails: fails.to_vec(),
        taken,
        ..FakeUserFs::default()
    }
}

fn all_taken() -> FakeUserFs {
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
        let mut fs = FakeUserFs::default();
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
    let mut fs = FakeUserFs {
        free: 5 << 30,
        ..FakeUserFs::default()
    };
    let g = fs.impersonate(&()).expect("the fake's guard");
    assert_eq!(fs.free_bytes(&g, &"folder"), Ok(5 << 30));
    assert_eq!(fs.calls, ["impersonate", "free_bytes"]);
    let stray = FakeUserFs::default()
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
        entry("big", MAX_FILE_BYTES + 1, 9, 0x20),
        entry("full", MAX_FILE_BYTES, 1, 0x20),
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
fn read_open(fs: &mut FakeUserFs, name: &str, size: u64) -> (Result<H, ReadError>, Vec<String>) {
    fs.entries = vec![entry("a.txt", 3, 2, 0x20)];
    let g = fs.impersonate(&()).expect("the fake's guard");
    let opened = open_read(fs, &g, &"folder", name, size);
    (opened, std::mem::take(&mut fs.calls).split_off(1))
}

#[test]
fn a_missing_file_is_gone() {
    let (opened, calls) = read_open(&mut FakeUserFs::default(), "b.txt", 3);
    assert_eq!(
        (opened, calls),
        (Err(ReadError::Gone), vec!["open_read b.txt".into()])
    );
}

#[test]
fn a_bad_name_is_gone_and_makes_no_call() {
    for name in ["..\\a.txt", "a/b.txt", "a.txt:s", "", "CON"] {
        let (opened, calls) = read_open(&mut FakeUserFs::default(), name, 3);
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
    let (opened, calls) = read_open(&mut FakeUserFs::default(), "A.TXT", 4);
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
        read_open(&mut FakeUserFs::default(), "a.txt", 3).0,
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
    let mut read = |fs: &mut FakeUserFs, g| {
        fs.read(g, &mut "download", &mut buf)
            .map(|n| buf[..n].to_vec())
    };
    assert_eq!(read(&mut fs, &g), Ok(b"ab".to_vec()));
    assert_eq!(
        (read(&mut fs, &g), read(&mut fs, &g)),
        (Ok(b"c".to_vec()), Ok(vec![]))
    );
    let stray = FakeUserFs::default()
        .impersonate(&())
        .expect("another fake's guard");
    let call = std::panic::catch_unwind(AssertUnwindSafe(|| read(&mut fs, &stray)));
    assert!(call.is_err(), "read ran under a guard not its own");
}

#[test]
fn the_guard_is_dropped_at_the_end() {
    let mut fs = FakeUserFs::default();
    assert!(store(&mut fs, "a.txt", b"x").is_ok());
    assert!(!fs.impersonating());
    fs.fails = vec![("write", 112)];
    assert!(store(&mut fs, "b.txt", b"x").is_err());
    assert!(!fs.impersonating());
}

/// A session on `fs` with one upload begun.
fn begun(fs: &mut FakeUserFs) -> (Session<FakeUserFs>, Upload<FakeUserFs>) {
    let session = open(fs).expect("a session");
    let up = session.begin(fs).expect("an upload");
    (session, up)
}

#[test]
fn the_steps_make_the_calls_of_store_in_order() {
    let mut fs = FakeUserFs::default();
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
    let mut fs = FakeUserFs::default();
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
    let mut fs = FakeUserFs::default();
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
    let mut fs = FakeUserFs::default();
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
        (FakeUserFs::default(), "..\\a.txt", StoreError::BadName),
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
