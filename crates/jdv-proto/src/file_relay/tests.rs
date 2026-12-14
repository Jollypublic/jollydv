use super::*;
use crate::control::Bstr;
use crate::file_quota::{QUOTA_BYTES, QUOTA_TRANSFERS, QuotaLimits};
use crate::message_type::{FILE_ACCEPT, FILE_CANCEL, FILE_CHUNK, FILE_DONE, FILE_OFFER};
use std::time::Duration;

const ID: u64 = 3;
const C: u64 = CHUNK as u64;

/// The fake clock: a fixed origin and offsets from it; the code under test never reads the real clock.
fn at(t0: Instant, secs: u64) -> Instant {
    t0 + Duration::from_secs(secs)
}

fn transfer(size: u64, t0: Instant) -> Transfer {
    let offer = FileOffer {
        id: ID,
        name: "report.txt".into(),
        size,
    };
    Transfer::new(&offer, t0)
}

fn accept(offset: Option<u64>) -> FileAccept {
    FileAccept { id: ID, offset }
}

fn chunk(offset: u64, len: usize) -> FileChunk {
    FileChunk {
        id: ID,
        offset,
        data: Bstr(vec![0x5a; len]),
    }
}

/// An accepted transfer of `size` bytes, as the receiver's first `file_accept` leaves it.
fn accepted(size: u64, t0: Instant) -> Transfer {
    let mut t = transfer(size, t0);
    assert_eq!(t.from_receiver(Msg::Accept(&accept(None)), t0), FORWARD);
    t
}

/// Sends full chunks from `sent` while they stay inside the size and the window.
fn send_full(t: &mut Transfer, n: u64, now: Instant) {
    for _ in 0..n {
        let c = chunk(t.sent(), CHUNK);
        assert_eq!(t.from_sender(Msg::Chunk(&c), now), FORWARD);
    }
}

#[test]
fn upload_chunks_forwarded_after_accept() {
    // An upload: the client sends, the agent receives; the last chunk is short and ends at size.
    let t0 = Instant::now();
    let mut t = transfer(2 * C + 5, t0);
    let a = accept(None);
    assert_eq!(t.from_receiver(Msg::Accept(&a), at(t0, 1)), FORWARD);
    assert!(t.accepted());
    send_full(&mut t, 2, at(t0, 2));
    let last = chunk(2 * C, 5);
    assert_eq!(t.from_sender(Msg::Chunk(&last), at(t0, 3)), FORWARD);
    assert_eq!(t.sent(), 2 * C + 5);
    assert_eq!(t.last(), at(t0, 3));
}

#[test]
fn download_chunks_forwarded_after_accept() {
    // A download: an even server id, accepted by the client with offset 0, a single exact chunk.
    let t0 = Instant::now();
    let offer = FileOffer {
        id: 4,
        name: "notes.md".into(),
        size: C,
    };
    let mut t = Transfer::new(&offer, t0);
    let a = FileAccept {
        id: 4,
        offset: Some(0),
    };
    assert_eq!(t.from_receiver(Msg::Accept(&a), at(t0, 1)), FORWARD);
    let c = FileChunk {
        id: 4,
        offset: 0,
        data: Bstr(vec![1; CHUNK]),
    };
    assert_eq!(t.from_sender(Msg::Chunk(&c), at(t0, 2)), FORWARD);
    assert_eq!(
        (t.id(), t.name(), t.size(), t.sent()),
        (4, "notes.md", C, C)
    );
}

#[test]
fn first_accept_with_an_offset_is_sequence() {
    let t0 = Instant::now();
    let mut t = transfer(C, t0);
    let a = accept(Some(1));
    assert_eq!(
        t.from_receiver(Msg::Accept(&a), t0),
        Verdict::Cancel(SEQUENCE)
    );
    assert!(!t.accepted());
}

#[test]
fn chunk_before_accept_is_sequence() {
    let t0 = Instant::now();
    let mut t = transfer(C, t0);
    let c = chunk(0, CHUNK);
    assert_eq!(t.from_sender(Msg::Chunk(&c), t0), Verdict::Cancel(SEQUENCE));
}

#[test]
fn chunk_at_wrong_offset_is_sequence() {
    let t0 = Instant::now();
    // A repeat of the first chunk, a skipped chunk and a misaligned one.
    for bad in [0, 2 * C, C + 1] {
        let mut t = accepted(4 * C, t0);
        send_full(&mut t, 1, t0);
        let c = chunk(bad, CHUNK);
        assert_eq!(t.from_sender(Msg::Chunk(&c), t0), Verdict::Cancel(SEQUENCE));
    }
}

#[test]
fn short_chunk_that_is_not_the_last_is_sequence() {
    let t0 = Instant::now();
    let mut t = accepted(3 * C, t0);
    let c = chunk(0, CHUNK - 1);
    assert_eq!(t.from_sender(Msg::Chunk(&c), t0), Verdict::Cancel(SEQUENCE));
}

#[test]
fn empty_chunk_is_sequence() {
    let t0 = Instant::now();
    let mut t = accepted(C, t0);
    let c = chunk(0, 0);
    assert_eq!(t.from_sender(Msg::Chunk(&c), t0), Verdict::Cancel(SEQUENCE));
    // Not even for an empty file, which has no chunks at all.
    let mut t = accepted(0, t0);
    assert_eq!(t.from_sender(Msg::Chunk(&c), t0), Verdict::Cancel(SEQUENCE));
}

#[test]
fn oversized_chunk_is_sequence() {
    // The schema refuses it already; the relay doesn't rely on that.
    let t0 = Instant::now();
    let mut t = accepted(4 * C, t0);
    let c = chunk(0, CHUNK + 1);
    assert_eq!(t.from_sender(Msg::Chunk(&c), t0), Verdict::Cancel(SEQUENCE));
}

#[test]
fn chunk_past_size_is_sequence() {
    let t0 = Instant::now();
    // A full chunk where only 5 bytes are left.
    let mut t = accepted(C + 5, t0);
    send_full(&mut t, 1, t0);
    let c = chunk(C, CHUNK);
    assert_eq!(t.from_sender(Msg::Chunk(&c), t0), Verdict::Cancel(SEQUENCE));
    // A short chunk that ends past size.
    let c = chunk(C, 6);
    assert_eq!(t.from_sender(Msg::Chunk(&c), t0), Verdict::Cancel(SEQUENCE));
    // Any chunk after the last one.
    let c = chunk(C, 5);
    assert_eq!(t.from_sender(Msg::Chunk(&c), t0), FORWARD);
    let c = chunk(C + 5, 1);
    assert_eq!(t.from_sender(Msg::Chunk(&c), t0), Verdict::Cancel(SEQUENCE));
}

#[test]
fn chunk_beyond_window_is_sequence() {
    let t0 = Instant::now();
    let mut t = accepted(64 * C, t0);
    // With nothing acknowledged, exactly WINDOW bytes may be sent, and not one chunk more.
    send_full(&mut t, WINDOW / C, t0);
    assert_eq!(t.sent(), WINDOW);
    let c = chunk(WINDOW, CHUNK);
    assert_eq!(t.from_sender(Msg::Chunk(&c), t0), Verdict::Cancel(SEQUENCE));
}

#[test]
fn wrong_direction_is_sequence() {
    let t0 = Instant::now();
    let mut t = accepted(4 * C, t0);
    let c = chunk(0, CHUNK);
    assert_eq!(
        t.from_receiver(Msg::Chunk(&c), t0),
        Verdict::Cancel(SEQUENCE)
    );
    let a = accept(None);
    assert_eq!(
        t.from_sender(Msg::Accept(&a), t0),
        Verdict::Cancel(SEQUENCE)
    );
}

#[test]
fn other_id_is_ignored_and_not_counted_as_activity() {
    let t0 = Instant::now();
    let mut t = transfer(C, t0);
    let a = FileAccept {
        id: ID + 2,
        offset: None,
    };
    assert_eq!(t.from_receiver(Msg::Accept(&a), at(t0, 5)), Verdict::Ignore);
    assert!(!t.accepted());
    assert_eq!(t.last(), t0);
}

fn ack(t: &mut Transfer, offset: u64, now: Instant) -> Verdict {
    t.from_receiver(Msg::Accept(&accept(Some(offset))), now)
}

fn cancel(reason: &str) -> FileCancel {
    FileCancel {
        id: ID,
        reason: reason.into(),
    }
}

#[test]
fn non_advancing_ack_is_ignored() {
    let t0 = Instant::now();
    let mut t = accepted(4 * C, t0);
    send_full(&mut t, 2, t0);
    assert_eq!(ack(&mut t, 0, at(t0, 1)), Verdict::Ignore);
    let none = accept(None);
    assert_eq!(t.from_receiver(Msg::Accept(&none), t0), Verdict::Ignore);
    assert_eq!(ack(&mut t, C, t0), FORWARD);
    assert_eq!(ack(&mut t, C, t0), Verdict::Ignore);
    assert_eq!(t.ended(), None);
    // An ignored ack is still a message for the stall.
    assert_eq!(t.last(), t0);
    assert_eq!(ack(&mut t, C, at(t0, 2)), Verdict::Ignore);
    assert_eq!(t.last(), at(t0, 2));
}

#[test]
fn backwards_ack_is_sequence() {
    let t0 = Instant::now();
    let mut t = accepted(4 * C, t0);
    send_full(&mut t, 2, t0);
    assert_eq!(ack(&mut t, C, t0), FORWARD);
    assert_eq!(ack(&mut t, C - 1, t0), Verdict::Cancel(SEQUENCE));
    assert_eq!(ack(&mut t, 0, t0), Verdict::Cancel(SEQUENCE));
}

#[test]
fn ack_past_the_bytes_sent_is_sequence() {
    let t0 = Instant::now();
    let mut t = accepted(64 * C, t0);
    send_full(&mut t, 2, t0);
    assert_eq!(ack(&mut t, 2 * C + 1, t0), Verdict::Cancel(SEQUENCE));
    // The offset stayed where it was: the window didn't move.
    send_full(&mut t, WINDOW / C - 2, t0);
    let c = chunk(WINDOW, CHUNK);
    assert_eq!(t.from_sender(Msg::Chunk(&c), t0), Verdict::Cancel(SEQUENCE));
}

#[test]
fn small_and_large_advancing_acks_reported_apart() {
    let t0 = Instant::now();
    let mut t = accepted(64 * C, t0);
    send_full(&mut t, WINDOW / C, t0);
    let every = ACK_EVERY_BYTES / C;
    // Less than ACK_EVERY_BYTES and short of the bytes sent: counted by the rate cap.
    assert_eq!(ack(&mut t, C, t0), FORWARD);
    // Exactly ACK_EVERY_BYTES more.
    assert_eq!(
        ack(&mut t, C + every * C, t0),
        Verdict::Forward { full_ack: true }
    );
    assert_eq!(ack(&mut t, 2 * C + every * C, t0), FORWARD);
    assert_eq!(
        ack(&mut t, WINDOW - C, t0),
        Verdict::Forward { full_ack: true }
    );
    // A small step that reaches all the bytes sent.
    assert_eq!(ack(&mut t, WINDOW, t0), Verdict::Forward { full_ack: true });
    // The window moved with the acks.
    send_full(&mut t, WINDOW / C, t0);
    assert_eq!(t.sent(), 2 * WINDOW);
}

#[test]
fn cancel_from_the_receiver_ends_it() {
    // A refused offer: the receiver cancels before any accept.
    let t0 = Instant::now();
    let mut t = transfer(C, t0);
    let c = cancel(NO_SPACE);
    assert_eq!(
        t.from_receiver(Msg::Cancel(&c), at(t0, 1)),
        Verdict::Ended(NO_SPACE)
    );
    assert_eq!(t.ended(), Some(NO_SPACE));
    assert_eq!(
        t.from_receiver(Msg::Accept(&accept(None)), t0),
        Verdict::Ignore
    );
    assert!(!t.accepted());
}

#[test]
fn cancel_from_the_sender_ends_it() {
    let t0 = Instant::now();
    let mut t = accepted(4 * C, t0);
    send_full(&mut t, 1, t0);
    let c = cancel(GONE);
    assert_eq!(t.from_sender(Msg::Cancel(&c), t0), Verdict::Ended(GONE));
    assert_eq!(t.ended(), Some(GONE));
    let next = chunk(C, CHUNK);
    assert_eq!(t.from_sender(Msg::Chunk(&next), t0), Verdict::Ignore);
    assert_eq!(ack(&mut t, C, t0), Verdict::Ignore);
    // An ended transfer never stalls.
    assert!(!t.stalled(at(t0, STALL_S * 2)));
}

#[test]
fn unknown_reason_reads_as_cancelled() {
    let t0 = Instant::now();
    let mut t = accepted(4 * C, t0);
    let c = cancel("disk_on_fire");
    assert_eq!(
        t.from_receiver(Msg::Cancel(&c), t0),
        Verdict::Ended(CANCELLED)
    );
    for r in REASONS {
        assert_eq!(reason(r), r);
    }
    assert_eq!(reason("Busy"), CANCELLED);
    assert_eq!(reason("space_floor"), SPACE_FLOOR);
    assert_eq!(reason("Space_floor"), CANCELLED);
}

#[test]
fn stalls_after_sixty_seconds_without_a_message() {
    let t0 = Instant::now();
    let mut t = accepted(4 * C, t0);
    assert_eq!(STALL_S, 60);
    assert!(!t.stalled(at(t0, 59)));
    assert!(t.stalled(at(t0, 60)));
    // Any message for the transfer restarts the count; one for another id doesn't.
    send_full(&mut t, 1, at(t0, 30));
    let other = FileChunk {
        id: ID + 2,
        offset: C,
        data: Bstr(vec![0; CHUNK]),
    };
    assert_eq!(
        t.from_sender(Msg::Chunk(&other), at(t0, 50)),
        Verdict::Ignore
    );
    assert!(!t.stalled(at(t0, 89)));
    assert!(t.stalled(at(t0, 90)));
    // A clock that reads earlier than the last message is not a stall.
    assert!(!t.stalled(t0));
}

fn done(id: u64, hash: u8, name: Option<&str>) -> FileDone {
    FileDone {
        id,
        sha256: Bstr(vec![hash; 32]),
        name: name.map(Into::into),
    }
}

/// An accepted transfer with all its `size` bytes sent and the sender's `file_done` forwarded.
fn sent_all(size: u64, t0: Instant) -> Transfer {
    let mut t = accepted(size, t0);
    send_full(&mut t, size / C, t0);
    if !size.is_multiple_of(C) {
        let c = chunk(t.sent(), (size % C) as usize);
        assert_eq!(t.from_sender(Msg::Chunk(&c), t0), FORWARD);
    }
    assert_eq!(t.from_sender(Msg::Done(&done(ID, 7, None)), t0), FORWARD);
    t
}

#[test]
fn upload_to_done() {
    // The agent's receipt names the stored file.
    let t0 = Instant::now();
    let mut t = sent_all(2 * C + 5, t0);
    assert_eq!(t.sha256(), Some(&[7; 32][..]));
    let r = done(ID, 7, Some("report (1).txt"));
    assert_eq!(t.from_receiver(Msg::Done(&r), at(t0, 1)), Verdict::Done);
    assert_eq!(t.ended(), Some(DONE));
    assert!(!t.stalled(at(t0, STALL_S * 2)));
    // Nothing more for it: a second receipt, or a late cancel.
    assert_eq!(t.from_receiver(Msg::Done(&r), t0), Verdict::Ignore);
    let c = cancel(IO);
    assert_eq!(t.from_sender(Msg::Cancel(&c), t0), Verdict::Ignore);
    assert_eq!(t.ended(), Some(DONE));
}

#[test]
fn download_to_done() {
    // An even server id; the client's receipt carries no name.
    let t0 = Instant::now();
    let offer = FileOffer {
        id: 4,
        name: "notes.md".into(),
        size: C + 1,
    };
    let mut t = Transfer::new(&offer, t0);
    let a = FileAccept {
        id: 4,
        offset: None,
    };
    assert_eq!(t.from_receiver(Msg::Accept(&a), t0), FORWARD);
    for (offset, len) in [(0, CHUNK), (C, 1)] {
        let c = FileChunk {
            id: 4,
            offset,
            data: Bstr(vec![2; len]),
        };
        assert_eq!(t.from_sender(Msg::Chunk(&c), at(t0, 1)), FORWARD);
    }
    assert_eq!(
        t.from_sender(Msg::Done(&done(4, 9, None)), at(t0, 2)),
        FORWARD
    );
    assert_eq!(
        t.from_receiver(Msg::Done(&done(4, 9, None)), at(t0, 3)),
        Verdict::Done
    );
    assert_eq!(t.ended(), Some(DONE));
    assert_eq!(t.last(), at(t0, 3));
}

#[test]
fn empty_file_to_done() {
    // No chunks at all: the sender's file_done right after the accept.
    let t0 = Instant::now();
    let mut t = sent_all(0, t0);
    assert_eq!(
        t.from_receiver(Msg::Done(&done(ID, 7, Some("empty"))), t0),
        Verdict::Done
    );
}

#[test]
fn file_done_before_size_is_sequence() {
    let t0 = Instant::now();
    let d = done(ID, 7, None);
    // Before the accept, even for an empty file.
    let mut t = transfer(0, t0);
    assert_eq!(t.from_sender(Msg::Done(&d), t0), Verdict::Cancel(SEQUENCE));
    // With no bytes sent, and one byte short.
    let mut t = accepted(C + 1, t0);
    assert_eq!(t.from_sender(Msg::Done(&d), t0), Verdict::Cancel(SEQUENCE));
    send_full(&mut t, 1, t0);
    assert_eq!(t.from_sender(Msg::Done(&d), t0), Verdict::Cancel(SEQUENCE));
    assert_eq!(t.sha256(), None);
    // A second file_done from the sender.
    let mut t = sent_all(C, t0);
    assert_eq!(t.from_sender(Msg::Done(&d), t0), Verdict::Cancel(SEQUENCE));
}

#[test]
fn receipt_before_the_senders_file_done_is_sequence() {
    let t0 = Instant::now();
    let mut t = accepted(C, t0);
    send_full(&mut t, 1, t0);
    let r = done(ID, 7, None);
    assert_eq!(
        t.from_receiver(Msg::Done(&r), t0),
        Verdict::Cancel(SEQUENCE)
    );
    assert_eq!(t.ended(), None);
}

#[test]
fn wrong_receipt_hash_is_bad_hash() {
    let t0 = Instant::now();
    let mut t = sent_all(C, t0);
    let r = done(ID, 8, Some("report.txt"));
    assert_eq!(
        t.from_receiver(Msg::Done(&r), t0),
        Verdict::Cancel(BAD_HASH)
    );
    assert_eq!(t.ended(), None);
}

#[test]
fn refused_receipt_name_is_bad_name() {
    let t0 = Instant::now();
    for bad in [
        "../etc/passwd",
        ".partial",
        "con.txt",
        "a\u{202e}txt.exe",
        "",
    ] {
        let mut t = sent_all(C, t0);
        let r = done(ID, 7, Some(bad));
        assert_eq!(
            t.from_receiver(Msg::Done(&r), t0),
            Verdict::Cancel(BAD_NAME),
            "{bad:?}"
        );
        assert_eq!(t.ended(), None);
    }
}

#[test]
fn record_of_a_done_upload() {
    let t0 = Instant::now();
    let mut t = sent_all(2 * C + 5, t0);
    let r = done(ID, 7, Some("report (1).txt"));
    assert_eq!(t.from_receiver(Msg::Done(&r), at(t0, 1)), Verdict::Done);
    // The outcome it ended with stays, whatever the caller passes.
    let rec = t.finish(IO, "s1", "alice", at(t0, 2));
    assert_eq!(
        rec.to_string(),
        format!(
            "file session=s1 user=\"alice\" dir=upload name=\"report.txt\" \
             stored=\"report (1).txt\" size={n} bytes={n} sha256={} relay_sha256={} \
             outcome=done ms=2000",
            "07".repeat(32),
            hash_of(&[0x5a; 2 * CHUNK + 5]),
            n = 2 * C + 5,
        )
    );
    assert_eq!(t.ended(), Some(DONE));
}

#[test]
fn record_of_a_cancelled_transfer() {
    // An upload cancelled by jdvd: the caller ends it with the Cancel's reason; no hash yet.
    let t0 = Instant::now();
    let mut t = accepted(4 * C, t0);
    send_full(&mut t, 1, t0);
    let bad = chunk(0, CHUNK);
    let v = t.from_sender(Msg::Chunk(&bad), t0);
    assert_eq!(v, Verdict::Cancel(SEQUENCE));
    let rec = t.finish(SEQUENCE, "s1", "alice", t0 + Duration::from_millis(1500));
    assert_eq!(
        rec.to_string(),
        format!(
            "file session=s1 user=\"alice\" dir=upload name=\"report.txt\" stored=- size={} \
             bytes={C} sha256=- relay_sha256=- outcome=sequence ms=1500",
            4 * C
        )
    );
    assert_eq!(t.ended(), Some(SEQUENCE));
    // A download its receiver cancelled: dir=download, the cancel's own reason.
    let offer = FileOffer {
        id: 4,
        name: "notes.md".into(),
        size: 10,
    };
    let mut t = Transfer::new(&offer, t0);
    let c = FileCancel {
        id: 4,
        reason: GONE.into(),
    };
    assert_eq!(t.from_receiver(Msg::Cancel(&c), t0), Verdict::Ended(GONE));
    assert_eq!(
        t.finish(GONE, "s2", "bob", t0).to_string(),
        "file session=s2 user=\"bob\" dir=download name=\"notes.md\" stored=- size=10 bytes=0 \
         sha256=- relay_sha256=- outcome=gone ms=0"
    );
}

#[test]
fn stored_is_absent_unless_a_receipt_names_the_file() {
    // An upload whose receipt names nothing.
    let t0 = Instant::now();
    let mut t = sent_all(C, t0);
    assert_eq!(
        t.from_receiver(Msg::Done(&done(ID, 7, None)), t0),
        Verdict::Done
    );
    let rec = t.finish(DONE, "s1", "alice", t0);
    assert_eq!(rec.stored, None);
    assert!(
        rec.to_string()
            .contains(" name=\"report.txt\" stored=- size=")
    );
    // A download to done: the relay drops the names of both file_dones, the client's receipt too.
    let mut r = downloaded(t0);
    ag(&mut r, FILE_DONE, &done(DL, 9, Some("x.txt")), t0);
    let rec = only_record(&cl(&mut r, FILE_DONE, &done(DL, 9, Some("y.txt")), t0));
    assert_eq!((rec.outcome, rec.stored.as_deref()), (DONE, None));
    assert!(rec.to_string().contains(" stored=- size="), "{rec}");
    // A refused offer.
    let out = cl(&mut relay(), FILE_OFFER, &offer(ID, "../x", 0), t0);
    assert_eq!(only_record(&out).stored, None);
}

#[test]
fn name_cannot_forge_a_field() {
    let t0 = Instant::now();
    let offer = FileOffer {
        id: ID,
        name: "x outcome=done ms=1 \"y\n".into(),
        size: 1,
    };
    let line = Transfer::new(&offer, t0)
        .finish(CANCELLED, "s1", "alice", t0)
        .to_string();
    assert_eq!(
        line,
        "file session=s1 user=\"alice\" dir=upload name=\"x outcome=done ms=1 \\\"y\\n\" \
         stored=- size=1 bytes=0 sha256=- relay_sha256=- outcome=cancelled ms=0"
    );
    // Outside the quotes there is exactly one outcome field, the real one.
    let (head, rest) = line.split_once("name=\"").unwrap();
    let (_, tail) = rest.rsplit_once("\" ").unwrap();
    assert!(!head.contains("outcome="));
    assert_eq!(tail.matches("outcome=").count(), 1);
    assert!(tail.contains(" outcome=cancelled "));
}

#[test]
fn user_cannot_forge_a_field() {
    // The user is the name as typed at sign-in: quoted and escaped like the name.
    let t0 = Instant::now();
    let offer = FileOffer {
        id: ID,
        name: "report.txt".into(),
        size: 1,
    };
    let line = Transfer::new(&offer, t0)
        .finish(CANCELLED, "s1", "al ice dir=download \"x\ny", t0)
        .to_string();
    assert_eq!(
        line,
        "file session=s1 user=\"al ice dir=download \\\"x\\ny\" dir=upload \
         name=\"report.txt\" stored=- size=1 bytes=0 sha256=- relay_sha256=- outcome=cancelled \
         ms=0"
    );
    assert_eq!(line.lines().count(), 1);
    // Outside the quotes there is exactly one dir field, the real one.
    let (head, rest) = line.split_once("user=\"").unwrap();
    let (user, tail) = rest.split_once("\" dir=").unwrap();
    assert_eq!(user, "al ice dir=download \\\"x\\ny");
    assert!(!head.contains("dir="));
    assert!(!tail.contains("dir="));
    assert!(tail.starts_with("upload "));
}

fn relay() -> FileRelay {
    FileRelay::new("s1", "alice", true)
}

fn offer(id: u64, name: &str, size: u64) -> FileOffer {
    let name = name.into();
    FileOffer { id, name, size }
}

/// `m`'s body with an unknown key added, which re-encoding drops.
fn with_extra<T: Control>(m: &T) -> Vec<u8> {
    let ciborium::Value::Map(mut v) = ciborium::from_reader(&m.encode()[..]).unwrap() else {
        unreachable!()
    };
    v.push(("future".into(), ciborium::Value::Null));
    let mut b = Vec::new();
    ciborium::into_writer(&ciborium::Value::Map(v), &mut b).unwrap();
    b
}

/// The client's message, and the agent's in an open epoch.
fn cl(r: &mut FileRelay, ty: u16, m: &impl Control, now: Instant) -> Vec<Action> {
    r.from_client(ty, &m.encode(), now)
}

fn ag(r: &mut FileRelay, ty: u16, m: &impl Control, now: Instant) -> Vec<Action> {
    r.from_agent(ty, &m.encode(), now, true)
}

const IGN: &[Action] = &[Action::Ignored];

/// A `file_cancel` to the client, or to the agent.
fn client_gets(id: u64, r: &str) -> Action {
    Action::ToClient(FILE_CANCEL, cancel_body(id, r))
}

fn agent_gets(id: u64, r: &str) -> Action {
    Action::ToAgent(FILE_CANCEL, cancel_body(id, r))
}

/// jdvd's `quota` cancel to the client, with its retry time.
fn client_quota(id: u64, retry_after_s: u64) -> Action {
    Action::ToClient(FILE_CANCEL, quota_cancel(id, retry_after_s))
}

fn record(a: &Action) -> &Record {
    match a {
        Action::Record(r) => r,
        other => panic!("not a Record: {other:?}"),
    }
}

/// A client offer refused: `file_cancel` to the client and a Record with `reason`, nothing more.
fn refused(r: &mut FileRelay, o: &FileOffer, reason: &str) {
    let out = cl(r, FILE_OFFER, o, Instant::now());
    assert_eq!(out[0], client_gets(o.id, reason));
    assert_eq!(record(&out[1]).outcome, reason);
    assert_eq!(out.len(), 2);
}

/// A relay with the client's upload of `size` bytes offered and accepted by the agent.
fn uploading(size: u64, t0: Instant) -> FileRelay {
    let mut r = relay();
    cl(&mut r, FILE_OFFER, &offer(ID, "report.txt", size), t0);
    ag(&mut r, FILE_ACCEPT, &accept(None), t0);
    r
}

#[test]
fn relay_upload_end_to_end_re_encodes_every_body() {
    let t0 = Instant::now();
    let mut r = relay();
    let o = offer(ID, "report.txt", C + 1);
    let out = r.from_client(FILE_OFFER, &with_extra(&o), t0);
    assert_eq!(out, [Action::ToAgent(FILE_OFFER, o.encode())]);
    let a = accept(None);
    let out = r.from_agent(FILE_ACCEPT, &with_extra(&a), t0, true);
    assert_eq!(out, [Action::ToClient(FILE_ACCEPT, a.encode())]);
    for c in [chunk(0, CHUNK), chunk(C, 1)] {
        let out = r.from_client(FILE_CHUNK, &with_extra(&c), t0);
        assert_eq!(out, [Action::ToAgent(FILE_CHUNK, c.encode())]);
    }
    // The client's file_done loses its name; the agent's receipt keeps it.
    let out = cl(&mut r, FILE_DONE, &done(ID, 7, Some("x.txt")), t0);
    let plain = done(ID, 7, None).encode();
    assert_eq!(out, [Action::ToAgent(FILE_DONE, plain)]);
    let receipt = done(ID, 7, Some("report (1).txt"));
    let out = r.from_agent(FILE_DONE, &with_extra(&receipt), at(t0, 2), true);
    assert_eq!(out[0], Action::ToClient(FILE_DONE, receipt.encode()));
    let rec = record(&out[1]);
    assert_eq!((rec.outcome, rec.bytes, rec.ms), (DONE, C + 1, 2000));
    assert_eq!(out.len(), 2);
    // The upload is over: a new one may start.
    let next = offer(ID + 2, "b.txt", 1);
    let out = cl(&mut r, FILE_OFFER, &next, t0);
    assert_eq!(out, [Action::ToAgent(FILE_OFFER, next.encode())]);
}

#[test]
fn relay_even_offer_id_or_undecodable_body_is_bad_message() {
    let t0 = Instant::now();
    let mut r = relay();
    let even = cl(&mut r, FILE_OFFER, &offer(4, "a.txt", 1), t0);
    assert_eq!(even, [Action::BadMessage]);
    // A chunk body as an offer or a cancel, and a type off the file channel; fatal from the agent.
    let c = chunk(0, 1).encode();
    for ty in [FILE_OFFER, FILE_CANCEL, 0x0400] {
        assert_eq!(r.from_client(ty, &c, t0), [Action::BadMessage]);
        assert_eq!(r.from_agent(ty, &c, t0, true), [Action::AgentFatal]);
    }
}

#[test]
fn relay_refused_name_is_bad_name_and_never_forwarded() {
    let t0 = Instant::now();
    let mut r = relay();
    for bad in ["../x", ".partial", "con.txt", "a\u{202e}txt.exe"] {
        refused(&mut r, &offer(ID, bad, 1), BAD_NAME);
    }
    // Nothing was taken as the upload.
    let ok = offer(ID, "a.txt", 1);
    let out = cl(&mut r, FILE_OFFER, &ok, t0);
    assert_eq!(out, [Action::ToAgent(FILE_OFFER, ok.encode())]);
}

#[test]
fn relay_offer_over_max_file_is_too_large() {
    let mut r = relay();
    refused(&mut r, &offer(ID, "a.txt", MAX_FILE_BYTES + 1), TOO_LARGE);
    let at_cap = offer(ID, "a.txt", MAX_FILE_BYTES);
    let out = cl(&mut r, FILE_OFFER, &at_cap, Instant::now());
    assert_eq!(out, [Action::ToAgent(FILE_OFFER, at_cap.encode())]);
}

#[test]
fn relay_second_offer_while_pending_or_in_flight_is_busy() {
    let t0 = Instant::now();
    let mut r = relay();
    cl(&mut r, FILE_OFFER, &offer(ID, "a.txt", C), t0);
    // Pending: the agent hasn't accepted yet.
    refused(&mut r, &offer(ID + 2, "b.txt", 1), BUSY);
    // In flight, and the first upload goes on untouched.
    ag(&mut r, FILE_ACCEPT, &accept(None), t0);
    refused(&mut r, &offer(ID + 2, "b.txt", 1), BUSY);
    let c = chunk(0, CHUNK);
    let fwd = [Action::ToAgent(FILE_CHUNK, c.encode())];
    assert_eq!(cl(&mut r, FILE_CHUNK, &c, t0), fwd);
}

#[test]
fn relay_transfers_off_is_denied() {
    let mut r = FileRelay::new("s1", "alice", false);
    refused(&mut r, &offer(ID, "a.txt", 1), DENIED);
    // The agent's file messages are dropped.
    let a = accept(None);
    assert_eq!(ag(&mut r, FILE_ACCEPT, &a, Instant::now()), IGN);
}

#[test]
fn relay_transfer_cancel_goes_to_both_sides_with_a_record() {
    let t0 = Instant::now();
    let mut r = uploading(4 * C, t0);
    // A repeat of offset 0 after the first chunk is `sequence`.
    cl(&mut r, FILE_CHUNK, &chunk(0, CHUNK), t0);
    let out = cl(&mut r, FILE_CHUNK, &chunk(0, CHUNK), at(t0, 1));
    let both = [client_gets(ID, SEQUENCE), agent_gets(ID, SEQUENCE)];
    assert_eq!(out[..2], both);
    let rec = record(&out[2]);
    assert_eq!((rec.outcome, rec.bytes, rec.ms), (SEQUENCE, C, 1000));
    assert_eq!(out.len(), 3);
    // The transfer is gone.
    assert_eq!(cl(&mut r, FILE_CHUNK, &chunk(C, CHUNK), t0), IGN);
    // The same from the agent's side: a chunk from the receiver.
    let mut r = uploading(4 * C, t0);
    let out = ag(&mut r, FILE_CHUNK, &chunk(0, CHUNK), t0);
    assert_eq!(out[..2], both);
    assert_eq!(record(&out[2]).outcome, SEQUENCE);
}

#[test]
fn relay_cancel_from_either_side_goes_to_the_other_with_a_record() {
    let t0 = Instant::now();
    // The agent refuses the offer; an unknown reason reads as `cancelled`.
    let mut r = relay();
    cl(&mut r, FILE_OFFER, &offer(ID, "a.txt", 1), t0);
    let out = ag(&mut r, FILE_CANCEL, &cancel(NO_SPACE), t0);
    assert_eq!(out[0], client_gets(ID, NO_SPACE));
    assert_eq!(record(&out[1]).outcome, NO_SPACE);
    // The agent's floor cancel of a pending upload reaches the client as itself.
    let mut r = uploading(C, t0);
    let out = ag(&mut r, FILE_CANCEL, &cancel(SPACE_FLOOR), t0);
    assert_eq!(out[0], client_gets(ID, SPACE_FLOOR));
    assert_eq!(record(&out[1]).outcome, SPACE_FLOOR);
    let mut r = uploading(C, t0);
    let out = ag(&mut r, FILE_CANCEL, &cancel("disk_on_fire"), t0);
    assert_eq!(out[0], client_gets(ID, CANCELLED));
    // The client cancels its upload.
    let mut r = uploading(C, t0);
    let out = r.from_client(FILE_CANCEL, &with_extra(&cancel(CANCELLED)), t0);
    assert_eq!(out[0], agent_gets(ID, CANCELLED));
    assert_eq!(record(&out[1]).outcome, CANCELLED);
    assert_eq!(out.len(), 2);
    assert_eq!(ag(&mut r, FILE_ACCEPT, &accept(Some(0)), t0), IGN);
}

#[test]
fn relay_messages_naming_no_live_transfer_are_ignored() {
    let t0 = Instant::now();
    // No upload at all, from either side.
    let mut r = relay();
    let c = chunk(0, CHUNK);
    assert_eq!(cl(&mut r, FILE_CHUNK, &c, t0), IGN);
    assert_eq!(ag(&mut r, FILE_ACCEPT, &accept(None), t0), IGN);
    // Another id than the upload's, and a non-advancing ack for it.
    let mut r = uploading(4 * C, t0);
    let mut other = chunk(0, CHUNK);
    other.id += 2;
    assert_eq!(cl(&mut r, FILE_CHUNK, &other, t0), IGN);
    assert_eq!(ag(&mut r, FILE_ACCEPT, &accept(Some(0)), t0), IGN);
    // The agent's messages outside an open epoch; the upload goes on.
    let out = r.from_agent(FILE_CANCEL, &cancel(IO).encode(), t0, false);
    assert_eq!(out, IGN);
    let fwd = [Action::ToAgent(FILE_CHUNK, c.encode())];
    assert_eq!(cl(&mut r, FILE_CHUNK, &c, t0), fwd);
}

const DL: u64 = 4;

fn dl_accept(id: u64, offset: Option<u64>) -> FileAccept {
    FileAccept { id, offset }
}

fn dl_cancel(id: u64, reason: &str) -> FileCancel {
    let reason = reason.into();
    FileCancel { id, reason }
}

/// The agent's offer `id` forwarded to the client.
fn offered(r: &mut FileRelay, id: u64, t0: Instant) {
    let o = offer(id, "notes.md", 4 * C);
    assert_eq!(
        ag(r, FILE_OFFER, &o, t0),
        [Action::ToClient(FILE_OFFER, o.encode())]
    );
}

/// A relay with the agent's offer `DL` accepted by the client.
fn downloading(t0: Instant) -> FileRelay {
    let mut r = relay();
    offered(&mut r, DL, t0);
    let a = dl_accept(DL, Some(0));
    assert_eq!(
        cl(&mut r, FILE_ACCEPT, &a, t0),
        [Action::ToAgent(FILE_ACCEPT, a.encode())]
    );
    r
}

#[test]
fn relay_agent_offer_with_odd_id_is_fatal() {
    let t0 = Instant::now();
    let mut r = relay();
    let odd = offer(5, "a.txt", 1);
    assert_eq!(ag(&mut r, FILE_OFFER, &odd, t0), [Action::AgentFatal]);
    // Before the epoch is open too.
    let out = r.from_agent(FILE_OFFER, &odd.encode(), t0, false);
    assert_eq!(out, [Action::AgentFatal]);
}

#[test]
fn relay_bad_agent_offers_are_dropped_with_one_summary_a_minute() {
    let t0 = Instant::now();
    let mut r = relay();
    offered(&mut r, 2, t0);
    let line = |n: u64| Action::Summary(format!("agent[s1]: {n} file messages dropped"));
    // Before the epoch: dropped, and the first drop is summarised at once.
    let early = offer(DL, "notes.md", 1).encode();
    let out = r.from_agent(FILE_OFFER, &early, t0, false);
    assert_eq!(out, [Action::Ignored, line(1)]);
    // A refused name, over MAX_FILE_BYTES, a live id again: dropped, counted, no line within the minute.
    for o in [
        offer(DL, "../x", 1),
        offer(DL, "a.txt", MAX_FILE_BYTES + 1),
        offer(2, "b.txt", 1),
    ] {
        assert_eq!(ag(&mut r, FILE_OFFER, &o, at(t0, 30)), IGN);
    }
    // The minute is up: one line for the three since.
    assert_eq!(
        ag(&mut r, FILE_OFFER, &offer(2, "c.txt", 1), at(t0, 60)),
        [Action::Ignored, line(4)]
    );
    // Nothing dropped was taken as an offer: a good one with the same id is forwarded.
    offered(&mut r, DL, t0);
}

#[test]
fn relay_agent_offer_beyond_max_offers_is_dropped() {
    let t0 = Instant::now();
    let mut r = relay();
    for i in 1..=MAX_OFFERS as u64 {
        offered(&mut r, 2 * i, t0);
    }
    let extra = offer(2 * MAX_OFFERS as u64 + 2, "x.txt", 1);
    assert_eq!(ag(&mut r, FILE_OFFER, &extra, t0)[0], Action::Ignored);
    // A withdrawal makes room.
    let w = dl_cancel(2, GONE);
    assert_eq!(ag(&mut r, FILE_CANCEL, &w, t0), [client_gets(2, GONE)]);
    offered(&mut r, 2 * MAX_OFFERS as u64 + 2, t0);
}

#[test]
fn relay_download_end_to_end_keeps_its_offer() {
    let t0 = Instant::now();
    let mut r = relay();
    let o = offer(DL, "notes.md", C + 1);
    assert_eq!(
        ag(&mut r, FILE_OFFER, &o, t0),
        [Action::ToClient(FILE_OFFER, o.encode())]
    );
    let a = dl_accept(DL, None);
    assert_eq!(
        cl(&mut r, FILE_ACCEPT, &a, t0),
        [Action::ToAgent(FILE_ACCEPT, a.encode())]
    );
    for (offset, len) in [(0, CHUNK), (C, 1)] {
        let data = Bstr(vec![1; len]);
        let c = FileChunk {
            id: DL,
            offset,
            data,
        };
        assert_eq!(
            ag(&mut r, FILE_CHUNK, &c, t0),
            [Action::ToClient(FILE_CHUNK, c.encode())]
        );
    }
    // The agent's file_done loses any name; the client's receipt ends it with a Record.
    let out = ag(&mut r, FILE_DONE, &done(DL, 9, Some("x.txt")), t0);
    assert_eq!(
        out,
        [Action::ToClient(FILE_DONE, done(DL, 9, None).encode())]
    );
    let out = cl(&mut r, FILE_DONE, &done(DL, 9, None), at(t0, 2));
    assert_eq!(
        out[0],
        Action::ToAgent(FILE_DONE, done(DL, 9, None).encode())
    );
    let rec = record(&out[1]);
    assert_eq!(
        (rec.direction, rec.outcome, rec.bytes),
        (Direction::Download, DONE, C + 1)
    );
    assert_eq!(out.len(), 2);
    // The offer stays live and may be accepted again.
    assert_eq!(
        cl(&mut r, FILE_ACCEPT, &a, t0),
        [Action::ToAgent(FILE_ACCEPT, a.encode())]
    );
}

#[test]
fn relay_second_download_accept_is_busy_and_withdraws_that_offer() {
    let t0 = Instant::now();
    let mut r = downloading(t0);
    offered(&mut r, 6, t0);
    let out = cl(&mut r, FILE_ACCEPT, &dl_accept(6, None), t0);
    assert_eq!(out[..2], [client_gets(6, BUSY), agent_gets(6, BUSY)]);
    assert_eq!(record(&out[2]).outcome, BUSY);
    assert_eq!(out.len(), 3);
    assert_eq!(cl(&mut r, FILE_ACCEPT, &dl_accept(6, None), t0), IGN);
    // The first download goes on.
    let c = FileChunk {
        id: DL,
        offset: 0,
        data: Bstr(vec![1; CHUNK]),
    };
    assert_eq!(
        ag(&mut r, FILE_CHUNK, &c, t0),
        [Action::ToClient(FILE_CHUNK, c.encode())]
    );
}

#[test]
fn relay_any_cancel_of_a_download_ends_it_and_withdraws_its_offer() {
    let t0 = Instant::now();
    let both = [client_gets(DL, SEQUENCE), agent_gets(DL, SEQUENCE)];
    // The agent's, the client's, and jdvd's own (a chunk from the receiver).
    let cases: [(bool, u16, Vec<u8>, &[Action]); 3] = [
        (
            false,
            FILE_CANCEL,
            dl_cancel(DL, GONE).encode(),
            &[client_gets(DL, GONE)],
        ),
        (
            true,
            FILE_CANCEL,
            dl_cancel(DL, CANCELLED).encode(),
            &[agent_gets(DL, CANCELLED)],
        ),
        (
            true,
            FILE_CHUNK,
            FileChunk {
                id: DL,
                offset: 0,
                data: Bstr(vec![0; 1]),
            }
            .encode(),
            &both,
        ),
    ];
    for (from_client, ty, body, sent) in cases {
        let mut r = downloading(t0);
        let out = if from_client {
            r.from_client(ty, &body, t0)
        } else {
            r.from_agent(ty, &body, t0, true)
        };
        assert_eq!(out[..sent.len()], *sent);
        assert_eq!(record(&out[sent.len()]).direction, Direction::Download);
        assert_eq!(out.len(), sent.len() + 1);
        // The offer is gone: an accept is ignored and the agent may offer the id again.
        assert_eq!(cl(&mut r, FILE_ACCEPT, &dl_accept(DL, None), t0), IGN);
        offered(&mut r, DL, t0);
    }
}

#[test]
fn relay_client_cancel_of_an_unaccepted_offer_is_ignored() {
    let t0 = Instant::now();
    let mut r = relay();
    offered(&mut r, DL, t0);
    assert_eq!(cl(&mut r, FILE_CANCEL, &dl_cancel(DL, CANCELLED), t0), IGN);
    // Still live.
    let a = dl_accept(DL, None);
    assert_eq!(
        cl(&mut r, FILE_ACCEPT, &a, t0),
        [Action::ToAgent(FILE_ACCEPT, a.encode())]
    );
}

#[test]
fn relay_accept_of_no_live_offer_is_ignored() {
    let t0 = Instant::now();
    let mut r = relay();
    assert_eq!(cl(&mut r, FILE_ACCEPT, &dl_accept(DL, None), t0), IGN);
    // A first accept with an offset is the download's own `sequence`, and withdraws the offer.
    offered(&mut r, DL, t0);
    let out = cl(&mut r, FILE_ACCEPT, &dl_accept(DL, Some(1)), t0);
    assert_eq!(
        out[..2],
        [client_gets(DL, SEQUENCE), agent_gets(DL, SEQUENCE)]
    );
    assert_eq!(cl(&mut r, FILE_ACCEPT, &dl_accept(DL, None), t0), IGN);
}

#[test]
fn relay_forget_drops_an_offer_as_if_never_made() {
    let t0 = Instant::now();
    let mut r = relay();
    offered(&mut r, DL, t0);
    r.forget(DL);
    assert_eq!(cl(&mut r, FILE_ACCEPT, &dl_accept(DL, None), t0), IGN);
    // The agent's withdrawal of it is ignored too, and the id is free again.
    assert_eq!(ag(&mut r, FILE_CANCEL, &dl_cancel(DL, GONE), t0), IGN);
    offered(&mut r, DL, t0);
}

/// A download's chunk of `len` bytes at `offset`.
fn dl_chunk(offset: u64, len: usize) -> FileChunk {
    let data = Bstr(vec![1; len]);
    FileChunk {
        id: DL,
        offset,
        data,
    }
}

/// `out` is `file_cancel` `reason` for `id` to both sides and a Record, returned.
fn cancelled_both(out: &[Action], id: u64, reason: &str) -> Record {
    assert_eq!(out[..2], [client_gets(id, reason), agent_gets(id, reason)]);
    assert_eq!(out.len(), 3);
    let rec = record(&out[2]).clone();
    assert_eq!(rec.outcome, reason);
    rec
}

#[test]
fn relay_tick_cancels_a_stalled_upload_with_timeout() {
    let t0 = Instant::now();
    let mut r = uploading(4 * C, t0);
    cl(&mut r, FILE_CHUNK, &chunk(0, CHUNK), at(t0, 10));
    // 60 s from the last message, not from the offer.
    assert_eq!(r.tick(at(t0, 69)), []);
    let rec = cancelled_both(&r.tick(at(t0, 70)), ID, TIMEOUT);
    assert_eq!(
        (rec.direction, rec.bytes, rec.ms),
        (Direction::Upload, C, 70_000)
    );
    // It is over: later ticks and messages find nothing.
    assert_eq!(r.tick(at(t0, 200)), []);
    assert_eq!(cl(&mut r, FILE_CHUNK, &chunk(C, CHUNK), at(t0, 71)), IGN);
}

#[test]
fn relay_tick_cancels_a_stalled_download_with_timeout_and_withdraws_its_offer() {
    let t0 = Instant::now();
    let mut r = downloading(t0);
    ag(&mut r, FILE_CHUNK, &dl_chunk(0, CHUNK), at(t0, 5));
    assert_eq!(r.tick(at(t0, 64)), []);
    let rec = cancelled_both(&r.tick(at(t0, 65)), DL, TIMEOUT);
    assert_eq!((rec.direction, rec.bytes), (Direction::Download, C));
    assert_eq!(cl(&mut r, FILE_ACCEPT, &dl_accept(DL, None), t0), IGN);
}

#[test]
fn relay_cancel_ends_a_transfer_with_its_reason_to_both_sides() {
    let t0 = Instant::now();
    let mut r = uploading(4 * C, t0);
    // Nothing to cancel the other way.
    assert_eq!(r.cancel(Direction::Download, IO, t0, None), []);
    let rec = cancelled_both(&r.cancel(Direction::Upload, IO, at(t0, 3), None), ID, IO);
    assert_eq!((rec.direction, rec.ms), (Direction::Upload, 3000));
    assert_eq!(r.cancel(Direction::Upload, IO, t0, None), []);
    assert_eq!(cl(&mut r, FILE_CHUNK, &chunk(0, CHUNK), t0), IGN);
    // A download: its offer is withdrawn too.
    let mut r = downloading(t0);
    let rec = cancelled_both(&r.cancel(Direction::Download, IO, t0, None), DL, IO);
    assert_eq!(rec.direction, Direction::Download);
    assert_eq!(cl(&mut r, FILE_ACCEPT, &dl_accept(DL, None), t0), IGN);
}

#[test]
fn relay_detach_ends_every_transfer_as_detached() {
    let t0 = Instant::now();
    let mut r = uploading(4 * C, t0);
    cl(&mut r, FILE_CHUNK, &chunk(0, CHUNK), t0);
    offered(&mut r, DL, t0);
    offered(&mut r, DL + 2, t0);
    cl(&mut r, FILE_ACCEPT, &dl_accept(DL, None), t0);
    ag(&mut r, FILE_CHUNK, &dl_chunk(0, CHUNK), t0);
    let out = r.detach(at(t0, 4));
    // One Record each, and nothing sent to either side.
    assert_eq!(out.len(), 2);
    let (up, down) = (record(&out[0]), record(&out[1]));
    assert_eq!((up.direction, up.outcome), (Direction::Upload, DETACHED));
    assert_eq!(
        (down.direction, down.outcome),
        (Direction::Download, DETACHED)
    );
    assert_eq!((up.bytes, down.bytes, down.ms), (C, C, 4000));
    assert!(up.to_string().contains(" outcome=detached "));
    // Nothing is left: no transfer, no offer, nothing to stall.
    assert_eq!(cl(&mut r, FILE_CHUNK, &chunk(C, CHUNK), t0), IGN);
    assert_eq!(ag(&mut r, FILE_CHUNK, &dl_chunk(C, CHUNK), t0), IGN);
    assert_eq!(cl(&mut r, FILE_ACCEPT, &dl_accept(DL + 2, None), t0), IGN);
    assert_eq!(r.tick(at(t0, 120)), []);
    assert_eq!(r.detach(t0), []);
}

// A console host's agent ended under the attached client, whom the relay tells.
#[test]
fn relay_agent_ended_tells_the_client_io_and_gone_and_the_agent_nothing() {
    let t0 = Instant::now();
    let mut r = uploading(4 * C, t0);
    cl(&mut r, FILE_CHUNK, &chunk(0, CHUNK), t0);
    offered(&mut r, DL, t0);
    offered(&mut r, DL + 2, t0);
    cl(&mut r, FILE_ACCEPT, &dl_accept(DL, None), t0);
    ag(&mut r, FILE_CHUNK, &dl_chunk(0, CHUNK), t0);
    let out = r.agent_ended(at(t0, 4));
    let cancel = |id, reason: &str| Action::ToClient(FILE_CANCEL, cancel_body(id, reason));
    assert_eq!(out.len(), 5, "{out:?}");
    assert_eq!(
        (&out[0], &out[2], &out[4]),
        (&cancel(ID, IO), &cancel(DL, IO), &cancel(DL + 2, GONE))
    );
    let (up, down) = (record(&out[1]), record(&out[3]));
    assert_eq!((up.direction, up.outcome), (Direction::Upload, IO));
    assert_eq!(
        (down.direction, down.outcome, down.bytes),
        (Direction::Download, IO, C)
    );
    assert!(!out.iter().any(|a| matches!(a, Action::ToAgent(..))));
    // Nothing is left: no transfer, no offer, nothing to stall, and a second call has nothing to say.
    assert_eq!(ag(&mut r, FILE_CHUNK, &dl_chunk(C, CHUNK), t0), IGN);
    assert_eq!(cl(&mut r, FILE_ACCEPT, &dl_accept(DL + 2, None), t0), IGN);
    assert_eq!(r.tick(at(t0, 120)), []);
    assert_eq!(r.agent_ended(t0), []);
}

/// A client offer refused `bad_name`: counted by the client's rate cap, never ignored.
fn refused_offer(r: &mut FileRelay, now: Instant) -> usize {
    cl(r, FILE_OFFER, &offer(5, "../x", 1), now).len()
}

#[test]
fn relay_client_cap_is_100_counted_messages_a_second() {
    let t0 = Instant::now();
    let mut r = relay();
    // The first 10 refusals: the cancel and a Record; the rest the cancel alone, folded.
    for k in 0..CLIENT_PER_SECOND {
        let n = if k < RECORDED_REFUSALS { 2 } else { 1 };
        assert_eq!(refused_offer(&mut r, t0), n);
    }
    let late = t0 + Duration::from_millis(999);
    let out = cl(&mut r, FILE_OFFER, &offer(5, "../x", 1), late);
    assert_eq!(out, [Action::BadMessage]);
    // A new second, in the same minute: folded too; the bad_message one was never an offer.
    assert_eq!(refused_offer(&mut r, at(t0, 1)), 1);
    let folded = u64::from(CLIENT_PER_SECOND - RECORDED_REFUSALS) + 1;
    assert_eq!(r.tick(at(t0, 1)), [fold(folded)]);
}

#[test]
fn relay_client_cap_skips_chunks_and_full_acks() {
    let t0 = Instant::now();
    // The client's accept and its offer are counted, then 98 refused offers.
    let mut r = downloading(t0);
    cl(&mut r, FILE_OFFER, &offer(ID, "report.txt", 4 * C), t0);
    ag(&mut r, FILE_ACCEPT, &accept(None), t0);
    for k in 2..CLIENT_PER_SECOND {
        let n = if k < 2 + RECORDED_REFUSALS { 2 } else { 1 };
        assert_eq!(refused_offer(&mut r, t0), n);
    }
    // At the cap, chunks and acks advancing to the bytes sent still pass.
    let c = chunk(0, CHUNK);
    let out = cl(&mut r, FILE_CHUNK, &c, t0);
    assert_eq!(out, [Action::ToAgent(FILE_CHUNK, c.encode())]);
    for k in 1..=3 {
        ag(&mut r, FILE_CHUNK, &dl_chunk((k - 1) * C, CHUNK), t0);
    }
    let full = dl_accept(DL, Some(3 * C));
    let out = cl(&mut r, FILE_ACCEPT, &full, t0);
    assert_eq!(out, [Action::ToAgent(FILE_ACCEPT, full.encode())]);
    // A small advancing ack is counted: one over.
    ag(&mut r, FILE_CHUNK, &dl_chunk(3 * C, CHUNK), t0);
    let small = dl_accept(DL, Some(3 * C + 1));
    assert_eq!(cl(&mut r, FILE_ACCEPT, &small, t0), [Action::BadMessage]);
}

#[test]
fn relay_client_ignored_cap_is_100_a_second() {
    let t0 = Instant::now();
    let mut r = relay();
    // Chunks naming no transfer: ignored, and not counted by the other cap.
    let c = chunk(0, CHUNK);
    for _ in 0..IGNORED_PER_SECOND {
        assert_eq!(cl(&mut r, FILE_CHUNK, &c, t0), IGN);
    }
    assert_eq!(cl(&mut r, FILE_CHUNK, &c, t0), [Action::BadMessage]);
    assert_eq!(cl(&mut r, FILE_CHUNK, &c, at(t0, 1)), IGN);
}

#[test]
fn relay_agent_cap_drops_other_messages_over_200_a_second() {
    let t0 = Instant::now();
    // The agent's offer, then 99 offers withdrawn at once and one more: 200.
    let mut r = downloading(t0);
    for _ in 0..(AGENT_PER_SECOND - 2) / 2 {
        offered(&mut r, 6, t0);
        let w = dl_cancel(6, GONE);
        assert_eq!(ag(&mut r, FILE_CANCEL, &w, t0), [client_gets(6, GONE)]);
    }
    offered(&mut r, 8, t0);
    // Over the cap, chunks still pass; anything else is dropped, counted and summarised.
    let c = dl_chunk(0, CHUNK);
    let out = ag(&mut r, FILE_CHUNK, &c, t0);
    assert_eq!(out, [Action::ToClient(FILE_CHUNK, c.encode())]);
    let line = Action::Summary("agent[s1]: 1 file messages dropped".into());
    let out = ag(&mut r, FILE_OFFER, &offer(10, "a.txt", 1), t0);
    assert_eq!(out, [Action::Ignored, line]);
    // The dropped offer was never taken: in the next second it is forwarded.
    offered(&mut r, 10, at(t0, 1));
}

#[test]
fn relay_agent_cap_skips_full_acks() {
    let t0 = Instant::now();
    // 300 full acks of an upload in one second all reach the client.
    let mut r = uploading(300 * ACK_EVERY_BYTES, t0);
    for k in 1..=300 {
        for i in 0..ACK_EVERY_BYTES / C {
            cl(
                &mut r,
                FILE_CHUNK,
                &chunk((k - 1) * ACK_EVERY_BYTES + i * C, CHUNK),
                t0,
            );
        }
        let a = accept(Some(k * ACK_EVERY_BYTES));
        let out = ag(&mut r, FILE_ACCEPT, &a, t0);
        assert_eq!(out, [Action::ToClient(FILE_ACCEPT, a.encode())]);
    }
    // The agent's accept, 99 offers withdrawn and one more: 200, all forwarded.
    for _ in 0..(AGENT_PER_SECOND - 2) / 2 {
        offered(&mut r, 6, t0);
        let w = dl_cancel(6, GONE);
        assert_eq!(ag(&mut r, FILE_CANCEL, &w, t0), [client_gets(6, GONE)]);
    }
    offered(&mut r, 8, t0);
    let line = Action::Summary("agent[s1]: 1 file messages dropped".into());
    let out = ag(&mut r, FILE_OFFER, &offer(10, "a.txt", 1), t0);
    assert_eq!(out, [Action::Ignored, line]);
}

#[test]
fn relay_tick_writes_the_dropped_summary_once_a_minute() {
    let t0 = Instant::now();
    let mut r = relay();
    let line = |n: u64| Action::Summary(format!("agent[s1]: {n} file messages dropped"));
    let stray = dl_cancel(2, GONE);
    for _ in 0..AGENT_PER_SECOND {
        assert_eq!(ag(&mut r, FILE_CANCEL, &stray, t0), IGN);
    }
    let out = ag(&mut r, FILE_CANCEL, &stray, t0);
    assert_eq!(out, [Action::Ignored, line(1)]);
    for _ in 0..2 {
        assert_eq!(ag(&mut r, FILE_CANCEL, &stray, t0), IGN);
    }
    // The two since are written by the first tick a minute after the last line, once.
    assert_eq!(r.tick(at(t0, 59)), []);
    assert_eq!(r.tick(at(t0, 60)), [line(2)]);
    assert_eq!(r.tick(at(t0, 180)), []);
}

/// The fold line for `n` refused client offers.
fn fold(n: u64) -> Action {
    Action::Summary(format!("client[s1]: {n} refused file offers folded"))
}

/// A client offer `o` refused `reason`: the cancel (a `quota` one with its retry time) and a Record
/// when `recorded`, else the cancel alone, past a last "reached" line, which is skipped.
fn refused_at(r: &mut FileRelay, o: &FileOffer, reason: &str, now: Instant, recorded: bool) {
    let retry_after_s = r.quota.retry_after_s(now, o.size);
    let mut out = cl(r, FILE_OFFER, o, now);
    if out
        .last()
        .is_some_and(|a| matches!(a, Action::Summary(s) if s.starts_with("file quota ")))
    {
        out.pop();
    }
    if reason == QUOTA {
        assert_eq!(out[0], client_quota(o.id, retry_after_s));
    } else {
        assert_eq!(out[0], client_gets(o.id, reason));
    }
    if recorded {
        assert_eq!(record(&out[1]).outcome, reason);
    }
    assert_eq!(out.len(), if recorded { 2 } else { 1 });
}

#[test]
fn relay_refused_offers_past_10_a_minute_are_folded() {
    let t0 = Instant::now();
    let mut r = relay();
    let bad = offer(5, "../x", 1);
    // 10 in a minute: 10 records.
    for s in 0..RECORDED_REFUSALS as u64 {
        refused_at(&mut r, &bad, BAD_NAME, at(t0, s), true);
    }
    assert_eq!(r.tick(at(t0, 10)), []);
    // The 11th to 30th: none, and one fold line of 20 at the next tick.
    for _ in 11..=30 {
        refused_at(&mut r, &bad, BAD_NAME, at(t0, 20), false);
    }
    assert_eq!(r.tick(at(t0, 20)), [fold(20)]);
    assert_eq!(r.tick(at(t0, 21)), []);
    // The last of the window's minute is folded; the next minute's first 10 are recorded again.
    refused_at(&mut r, &bad, BAD_NAME, at(t0, 59), false);
    for _ in 0..RECORDED_REFUSALS {
        refused_at(&mut r, &bad, BAD_NAME, at(t0, 60), true);
    }
    refused_at(&mut r, &bad, BAD_NAME, at(t0, 60), false);
    // A minute after the last fold line, its own count.
    assert_eq!(r.tick(at(t0, 79)), []);
    assert_eq!(r.tick(at(t0, 80)), [fold(2)]);
    assert_eq!(r.tick(at(t0, 200)), []);
}

#[test]
fn relay_mixed_refusals_count_together() {
    let t0 = Instant::now();
    let mut r = relay();
    cl(&mut r, FILE_OFFER, &offer(ID, "a.txt", 1), t0);
    let mixed = [
        (offer(5, "../x", 1), BAD_NAME),
        (offer(5, "a.txt", MAX_FILE_BYTES + 1), TOO_LARGE),
        (offer(5, "b.txt", 1), BUSY),
    ];
    for k in 0..12 {
        let (o, why) = &mixed[k % 3];
        refused_at(&mut r, o, why, t0, k < 10);
    }
    assert_eq!(r.tick(t0), [fold(2)]);
    // Transfers off: `denied` is folded the same way.
    let mut off = FileRelay::new("s1", "alice", false);
    for k in 0..11 {
        refused_at(&mut off, &offer(5, "a.txt", 1), DENIED, t0, k < 10);
    }
    assert_eq!(off.tick(t0), [fold(1)]);
}

#[test]
fn relay_detach_writes_a_pending_fold_at_once() {
    let t0 = Instant::now();
    let mut r = relay();
    cl(&mut r, FILE_OFFER, &offer(ID, "a.txt", 1), t0);
    let busy = offer(5, "b.txt", 1);
    for k in 0..11 {
        refused_at(&mut r, &busy, BUSY, t0, k < 10);
    }
    assert_eq!(r.tick(t0), [fold(1)]);
    // Three more, not yet due; the detach writes them after the upload's Record, once.
    for _ in 0..3 {
        refused_at(&mut r, &busy, BUSY, at(t0, 1), false);
    }
    assert_eq!(r.tick(at(t0, 2)), []);
    let out = r.detach(at(t0, 3));
    assert_eq!(record(&out[0]).outcome, DETACHED);
    assert_eq!(out[1..], [fold(3)]);
    assert_eq!(r.detach(at(t0, 4)), []);
    assert_eq!(r.tick(at(t0, 120)), []);
}

#[test]
fn relay_detach_writes_the_agents_pending_dropped_count_first() {
    let t0 = Instant::now();
    let mut r = relay();
    let line = |n: u64| Action::Summary(format!("agent[s1]: {n} file messages dropped"));
    // Nothing dropped: no agent line.
    assert_eq!(r.detach(t0), []);
    let early = offer(DL, "notes.md", 1).encode();
    // The first is summarised at once; four more wait for their minute.
    assert_eq!(
        r.from_agent(FILE_OFFER, &early, at(t0, 1), false),
        [Action::Ignored, line(1)]
    );
    for k in 2..6 {
        assert_eq!(
            r.from_agent(FILE_OFFER, &early, at(t0, k), false),
            [Action::Ignored]
        );
    }
    assert_eq!(r.tick(at(t0, 10)), []);
    assert_eq!(r.detach(at(t0, 11)), [line(4)]);
    assert_eq!(r.detach(at(t0, 12)), []);
    assert_eq!(r.tick(at(t0, 120)), []);
}

#[test]
fn relay_refusal_fold_leaves_the_agent_dropped_line_alone() {
    let t0 = Instant::now();
    let mut r = relay();
    let line = |n: u64| Action::Summary(format!("agent[s1]: {n} file messages dropped"));
    let bad = offer(5, "../x", 1);
    for k in 0..11 {
        refused_at(&mut r, &bad, BAD_NAME, t0, k < 10);
    }
    let early = offer(DL, "notes.md", 1).encode();
    let out = r.from_agent(FILE_OFFER, &early, t0, false);
    assert_eq!(out, [Action::Ignored, line(1)]);
    assert_eq!(r.tick(t0), [fold(1)]);
    // Two of each since: one line each a minute later, each with its own count.
    for _ in 0..2 {
        refused_at(&mut r, &bad, BAD_NAME, at(t0, 1), false);
        assert_eq!(r.from_agent(FILE_OFFER, &early, at(t0, 1), false), IGN);
    }
    assert_eq!(r.tick(at(t0, 59)), []);
    assert_eq!(r.tick(at(t0, 60)), [line(2), fold(2)]);
}

#[test]
fn relay_accepted_upload_past_10_refusals_still_gets_its_record() {
    let t0 = Instant::now();
    let mut r = relay();
    for k in 0..15 {
        refused_at(&mut r, &offer(5, "../x", 1), BAD_NAME, t0, k < 10);
    }
    let o = offer(ID, "report.txt", 1);
    assert_eq!(
        cl(&mut r, FILE_OFFER, &o, t0),
        [Action::ToAgent(FILE_OFFER, o.encode())]
    );
    ag(&mut r, FILE_ACCEPT, &accept(None), t0);
    cl(&mut r, FILE_CHUNK, &chunk(0, 1), t0);
    cl(&mut r, FILE_DONE, &done(ID, 7, None), t0);
    let out = ag(
        &mut r,
        FILE_DONE,
        &done(ID, 7, Some("report.txt")),
        at(t0, 1),
    );
    assert_eq!(record(&out[1]).outcome, DONE);
    assert_eq!(out.len(), 2);
    assert_eq!(r.tick(at(t0, 1)), [fold(5)]);
}

/// A relay whose session quota holds `n` transfers of `bytes` each, taken at `now`.
fn quota_relay(n: usize, bytes: u64, now: Instant) -> FileRelay {
    let mut q = Quota::default();
    for _ in 0..n {
        assert!(q.admits(now, bytes));
    }
    relay().with_quota(q)
}

#[test]
fn relay_full_quota_refuses_a_valid_offer_with_nothing_to_the_agent() {
    let t0 = Instant::now();
    let mut r = quota_relay(QUOTA_TRANSFERS, 0, t0);
    let out = cl(&mut r, FILE_OFFER, &offer(ID, "a.txt", 1), t0);
    assert_eq!(out[0], client_quota(ID, 3600));
    let rec = record(&out[1]);
    assert_eq!((rec.outcome, rec.bytes), (QUOTA, 0));
    let line = rec.to_string();
    assert!(line.contains(" bytes=0 sha256=- relay_sha256=- outcome=quota "));
    assert!(matches!(&out[2], Action::Summary(s) if s.starts_with("file quota ")));
    assert_eq!(out.len(), 3);
    assert_eq!(r.quota.held(), QUOTA_TRANSFERS);
}

/// The "reached" line of session `s1`, user `alice`, full by count at the default limits.
fn reached(held_bytes: u64, retry_after_s: u64) -> Action {
    Action::Summary(format!(
        "file quota session=s1 user=\"alice\" reached held=1000 held_bytes={held_bytes} \
         limit=1000 limit_bytes=17179869184 retry_after_s={retry_after_s}"
    ))
}

#[test]
fn relay_offer_ten_minutes_into_a_full_quota_gets_retry_after_s_and_one_reached_line() {
    // Full at t0, so the first entry leaves at t0 + 3600 s.
    let t0 = Instant::now();
    let mut r = quota_relay(QUOTA_TRANSFERS, 0, t0);
    let out = cl(&mut r, FILE_OFFER, &offer(ID, "a.txt", 1), at(t0, 600));
    assert_eq!(out[0], client_quota(ID, 3000));
    assert_eq!(record(&out[1]).outcome, QUOTA);
    assert_eq!(out[2..], [reached(0, 3000)]);
    // The next refusal has no line of its own.
    let out = cl(&mut r, FILE_OFFER, &offer(ID, "a.txt", 1), at(t0, 601));
    assert_eq!(out[0], client_quota(ID, 2999));
    assert_eq!(out.len(), 2);
}

#[test]
fn relay_reached_line_escapes_the_user_as_the_record_does() {
    let t0 = Instant::now();
    let mut q = Quota::default();
    assert!((0..QUOTA_TRANSFERS).all(|_| q.admits(t0, 1)));
    let mut r = FileRelay::new("s1", "al\"ice\n held=0", true).with_quota(q);
    let out = cl(&mut r, FILE_OFFER, &offer(ID, "a.txt", 1), t0);
    let user = "user=\"al\\\"ice\\n held=0\"";
    assert!(record(&out[1]).to_string().contains(user));
    let line = format!(
        "file quota session=s1 {user} reached held=1000 held_bytes=1000 limit=1000 \
         limit_bytes=17179869184 retry_after_s=3600"
    );
    assert_eq!(out[2..], [Action::Summary(line)]);
}

#[test]
fn relay_30_quota_refusals_in_a_minute_give_one_reached_line_beside_the_fold() {
    let t0 = Instant::now();
    let mut r = quota_relay(QUOTA_TRANSFERS, 0, t0);
    let (mut records, mut lines) = (0, 0);
    for k in 0..30u64 {
        let out = cl(&mut r, FILE_OFFER, &offer(5, "a.txt", 1), at(t0, k * 2));
        assert_eq!(out[0], client_quota(5, 3600 - k * 2));
        records += out
            .iter()
            .filter(|a| matches!(a, Action::Record(_)))
            .count();
        lines += out
            .iter()
            .filter(|a| matches!(a, Action::Summary(s) if s.starts_with("file quota ")))
            .count();
    }
    assert_eq!((records, lines), (10, 1));
    assert_eq!(r.tick(at(t0, 60)), [fold(20)]);
}

#[test]
fn relay_refused_accept_carries_retry_after_s_to_the_client_only() {
    let t0 = Instant::now();
    let mut r = quota_relay(QUOTA_TRANSFERS, 0, t0);
    offered(&mut r, DL, at(t0, 600));
    let out = cl(&mut r, FILE_ACCEPT, &dl_accept(DL, None), at(t0, 600));
    assert_eq!(out[..2], [client_quota(DL, 3000), agent_gets(DL, QUOTA)]);
    assert_eq!(record(&out[2]).outcome, QUOTA);
    assert_eq!(out[3..], [reached(0, 3000)]);
}

#[test]
fn relay_quota_of_3_transfers_refuses_the_4th_valid_offer() {
    // Each offer on an attach of its own, the quota handed on.
    let t0 = Instant::now();
    let mut q = Quota::new(QuotaLimits::new(3, 2).unwrap());
    for id in [1, 3, 5] {
        let mut r = relay().with_quota(q);
        let o = offer(id, "a.txt", 1);
        let out = cl(&mut r, FILE_OFFER, &o, at(t0, id));
        assert_eq!(out, [Action::ToAgent(FILE_OFFER, o.encode())]);
        q = r.take_quota();
    }
    let mut r = relay().with_quota(q);
    let out = cl(&mut r, FILE_OFFER, &offer(7, "a.txt", 1), at(t0, 10));
    assert_eq!(out[0], client_quota(7, 3591));
    assert!(!out.iter().any(|a| matches!(a, Action::ToAgent(..))));
    let line = "file quota session=s1 user=\"alice\" reached held=3 held_bytes=3 limit=3 \
                limit_bytes=2147483648 retry_after_s=3591";
    assert_eq!(out[2..], [Action::Summary(line.into())]);
}

#[test]
fn relay_agents_cancel_with_retry_after_s_reaches_the_client_without_it() {
    // No peer's `retry_after_s` is forwarded; re-encoding drops it.
    let t0 = Instant::now();
    let mut r = relay();
    cl(&mut r, FILE_OFFER, &offer(ID, "a.txt", 1), t0);
    let out = r.from_agent(FILE_CANCEL, &quota_cancel(ID, 754), t0, true);
    assert_eq!(out[0], client_gets(ID, QUOTA));
    offered(&mut r, DL, t0);
    let out = r.from_agent(FILE_CANCEL, &quota_cancel(DL, 754), t0, true);
    assert_eq!(out, [client_gets(DL, QUOTA)]);
}

#[test]
fn relay_refused_offers_count_until_the_quota_is_full() {
    let t0 = Instant::now();
    let mut r = quota_relay(QUOTA_TRANSFERS - 1, 0, t0);
    let bad = offer(5, "../x", 1);
    for why in [BAD_NAME, QUOTA, QUOTA] {
        refused_at(&mut r, &bad, why, t0, true);
    }
    assert_eq!(r.quota.held(), QUOTA_TRANSFERS);
}

#[test]
fn relay_denied_offers_count_nothing() {
    let t0 = Instant::now();
    let mut r = FileRelay::new("s1", "alice", false);
    for k in 0..50 {
        refused_at(&mut r, &offer(5, "a.txt", 1), DENIED, t0, k < 10);
    }
    assert_eq!(r.quota.held(), 0);
}

#[test]
fn relay_quota_moved_to_the_next_relay_keeps_its_count() {
    let t0 = Instant::now();
    let mut r = relay();
    let o = offer(ID, "a.txt", 7);
    assert_eq!(
        cl(&mut r, FILE_OFFER, &o, t0),
        [Action::ToAgent(FILE_OFFER, o.encode())]
    );
    let next = relay().with_quota(r.take_quota());
    assert_eq!((next.quota.held(), next.quota.bytes()), (1, 7));
    assert_eq!(r.quota.held(), 0);
}

#[test]
fn relay_offer_past_the_held_bytes_is_quota() {
    let t0 = Instant::now();
    let mut r = quota_relay(16, MAX_FILE_BYTES, t0);
    refused_at(&mut r, &offer(ID, "a.txt", 1), QUOTA, t0, true);
    assert_eq!((r.quota.held(), r.quota.bytes()), (16, QUOTA_BYTES));
    let empty = offer(ID, "a.txt", 0);
    let out = cl(&mut r, FILE_OFFER, &empty, t0);
    assert_eq!(out, [Action::ToAgent(FILE_OFFER, empty.encode())]);
    assert_eq!(r.quota.held(), 17);
}

#[test]
fn relay_accept_over_the_quota_is_cancelled_both_ways_and_withdrawn() {
    let t0 = Instant::now();
    // Full by count, and full by bytes.
    for mut r in [
        quota_relay(QUOTA_TRANSFERS, 0, t0),
        quota_relay(16, MAX_FILE_BYTES, t0),
    ] {
        let held = r.quota.held();
        offered(&mut r, DL, t0);
        let out = cl(&mut r, FILE_ACCEPT, &dl_accept(DL, Some(0)), t0);
        assert_eq!(out[..2], [client_quota(DL, 3600), agent_gets(DL, QUOTA)]);
        let rec = record(&out[2]);
        assert_eq!((rec.outcome, rec.bytes), (QUOTA, 0));
        assert!(rec.to_string().contains(" dir=download "));
        assert!(matches!(&out[3], Action::Summary(s) if s.starts_with("file quota ")));
        assert_eq!(out.len(), 4);
        assert_eq!(r.quota.held(), held);
        // The offer is withdrawn.
        assert_eq!(cl(&mut r, FILE_ACCEPT, &dl_accept(DL, Some(0)), t0), IGN);
    }
}

#[test]
fn relay_download_start_counts_and_a_busy_accept_counts_nothing() {
    let t0 = Instant::now();
    let mut r = downloading(t0);
    assert_eq!((r.quota.held(), r.quota.bytes()), (1, 4 * C));
    offered(&mut r, 6, t0);
    let out = cl(&mut r, FILE_ACCEPT, &dl_accept(6, None), t0);
    assert_eq!(out[..2], [client_gets(6, BUSY), agent_gets(6, BUSY)]);
    assert_eq!((r.quota.held(), r.quota.bytes()), (1, 4 * C));
}

#[test]
fn relay_quota_refusals_of_offers_and_accepts_are_folded() {
    let t0 = Instant::now();
    let mut r = quota_relay(QUOTA_TRANSFERS, 0, t0);
    let mut records = 0;
    for k in 0..15u64 {
        let out = cl(&mut r, FILE_OFFER, &offer(5, "a.txt", 1), at(t0, k));
        assert_eq!(out[0], client_quota(5, 3600 - k));
        records += out
            .iter()
            .filter(|a| matches!(a, Action::Record(_)))
            .count();
        let id = DL + 2 * k;
        offered(&mut r, id, at(t0, k));
        let out = cl(&mut r, FILE_ACCEPT, &dl_accept(id, None), at(t0, k));
        assert_eq!(
            out[..2],
            [client_quota(id, 3600 - k), agent_gets(id, QUOTA)]
        );
        records += out
            .iter()
            .filter(|a| matches!(a, Action::Record(_)))
            .count();
    }
    assert_eq!(records, 10);
    assert_eq!(r.tick(at(t0, 15)), [fold(20)]);
}

const GIB: u64 = 1 << 30;

/// A relay with a 2 GiB quota (`QuotaLimits::new(1000, 2)`).
fn two_gib_relay() -> FileRelay {
    let limits = QuotaLimits::new(1000, 2).unwrap();
    relay().with_quota(Quota::new(limits))
}

/// The client's 1 GiB upload `id`, forwarded to the agent.
fn gib_upload(r: &mut FileRelay, id: u64, t0: Instant) {
    let o = offer(id, "big.bin", GIB);
    assert_eq!(
        cl(r, FILE_OFFER, &o, t0),
        [Action::ToAgent(FILE_OFFER, o.encode())]
    );
}

/// Nothing was refunded: 1 GiB is still held, a second 1 GiB offer passes (and is cancelled,
/// so it does not make the third `busy`), and a third is refused `quota`.
fn second_passes_third_refused(r: &mut FileRelay, t0: Instant) {
    assert_eq!((r.quota.held(), r.quota.bytes()), (1, GIB));
    gib_upload(r, 5, t0);
    cl(r, FILE_CANCEL, &dl_cancel(5, "cancelled"), t0);
    assert_eq!((r.quota.held(), r.quota.bytes()), (2, 2 * GIB));
    let third = offer(7, "big.bin", GIB);
    let out = cl(r, FILE_OFFER, &third, t0);
    assert!(matches!(&out[0], Action::ToClient(FILE_CANCEL, _)));
    assert_eq!(record(&out[1]).outcome, QUOTA);
    assert_eq!(r.quota.bytes(), 2 * GIB);
}

#[test]
fn relay_ended_upload_keeps_its_gib_whoever_ends_it() {
    let t0 = Instant::now();
    for how in [
        "client", "no_space", "exists", "bad_hash", "stall", "detach",
    ] {
        let mut r = two_gib_relay();
        gib_upload(&mut r, ID, t0);
        ag(&mut r, FILE_ACCEPT, &accept(None), t0);
        match how {
            "client" => {
                cl(&mut r, FILE_CANCEL, &dl_cancel(ID, "cancelled"), t0);
            }
            "stall" => {
                let out = r.tick(at(t0, 61));
                assert!(out.iter().any(|a| matches!(a, Action::Record(_))), "{how}");
            }
            "detach" => {
                let out = r.detach(at(t0, 5));
                assert_eq!(record(&out[0]).outcome, DETACHED);
                let q = r.take_quota();
                r = relay().with_quota(q);
            }
            reason => {
                ag(&mut r, FILE_CANCEL, &dl_cancel(ID, reason), t0);
            }
        }
        // The upload is over: the slot is free again.
        let now = if how == "stall" { at(t0, 61) } else { t0 };
        second_passes_third_refused(&mut r, now);
    }
}

#[test]
fn relay_same_file_offered_again_after_its_cancel_is_counted_again() {
    let t0 = Instant::now();
    let mut r = two_gib_relay();
    gib_upload(&mut r, ID, t0);
    cl(&mut r, FILE_CANCEL, &dl_cancel(ID, "cancelled"), t0);
    assert_eq!((r.quota.held(), r.quota.bytes()), (1, GIB));
    gib_upload(&mut r, ID + 2, t0);
    assert_eq!((r.quota.held(), r.quota.bytes()), (2, 2 * GIB));
}

#[test]
fn relay_cancelled_download_keeps_its_gib_whoever_cancels() {
    let t0 = Instant::now();
    for by_client in [true, false] {
        let mut r = two_gib_relay();
        let o = offer(DL, "big.bin", GIB);
        ag(&mut r, FILE_OFFER, &o, t0);
        cl(&mut r, FILE_ACCEPT, &dl_accept(DL, Some(0)), t0);
        if by_client {
            cl(&mut r, FILE_CANCEL, &dl_cancel(DL, "cancelled"), t0);
        } else {
            ag(&mut r, FILE_CANCEL, &dl_cancel(DL, "cancelled"), t0);
        }
        second_passes_third_refused(&mut r, t0);
    }
}

/// Arbitrary message sequences from both sides.
mod bounds {
    use super::*;
    use proptest::prelude::*;

    #[derive(Debug, Clone)]
    enum Op {
        Client(u16, Vec<u8>),
        Agent(u16, Vec<u8>, bool),
        Tick,
        Detach,
    }

    fn msg() -> impl Strategy<Value = (u16, Vec<u8>)> {
        let id = || 0u64..8;
        let off = || (0u64..5).prop_map(|k| k * C);
        let name = prop::sample::select(vec!["a.txt", "b.md", "../x", "con.txt"]);
        let size = prop::sample::select(vec![0, 1, C + 1, 4 * C, MAX_FILE_BYTES + 1]);
        let len = prop::sample::select(vec![1usize, 7, CHUNK]);
        let why = prop::sample::select(vec![CANCELLED, BUSY, GONE, "other"]);
        prop_oneof![
            (id(), name, size).prop_map(|(i, n, s)| (FILE_OFFER, offer(i, n, s).encode())),
            (id(), prop::option::of(off()))
                .prop_map(|(i, o)| (FILE_ACCEPT, dl_accept(i, o).encode())),
            (id(), off(), len).prop_map(|(id, offset, n)| {
                let data = Bstr(vec![0; n]);
                (FILE_CHUNK, FileChunk { id, offset, data }.encode())
            }),
            (id(), 0u8..2, prop::option::of(Just("a.txt")))
                .prop_map(|(i, h, n)| (FILE_DONE, done(i, h, n).encode())),
            (id(), why).prop_map(|(i, w)| (FILE_CANCEL, dl_cancel(i, w).encode())),
            (
                0x0500u16..=0x0505,
                prop::collection::vec(any::<u8>(), 0..12)
            ),
        ]
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            8 => msg().prop_map(|(t, b)| Op::Client(t, b)),
            8 => (msg(), prop::bool::weighted(0.9)).prop_map(|((t, b), e)| Op::Agent(t, b, e)),
            1 => Just(Op::Tick),
            1 => Just(Op::Detach),
        ]
    }

    fn dt() -> impl Strategy<Value = u64> {
        prop_oneof![4 => Just(0u64), 2 => 0u64..2000, 1 => Just(61_000u64)]
    }

    proptest! {
        #[test]
        fn relay_never_panics_and_keeps_its_bounds(
            ops in prop::collection::vec((op(), dt()), 0..300),
        ) {
            let mut now = Instant::now();
            let mut r = relay();
            for (op, dt) in ops {
                now += Duration::from_millis(dt);
                match op {
                    Op::Client(t, b) => drop(r.from_client(t, &b, now)),
                    Op::Agent(t, b, e) => drop(r.from_agent(t, &b, now, e)),
                    Op::Tick => drop(r.tick(now)),
                    Op::Detach => drop(r.detach(now)),
                }
                prop_assert!(r.offers.len() <= MAX_OFFERS);
                let live = |t: &Option<Transfer>, d| {
                    t.as_ref().is_none_or(|t| t.direction() == d && t.ended().is_none())
                };
                prop_assert!(live(&r.upload, Direction::Upload));
                prop_assert!(live(&r.download, Direction::Download));
            }
        }
    }
}

/// The SHA-256 of `data` in lowercase hex.
fn hash_of(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn only_record(out: &[Action]) -> Record {
    record(out.last().unwrap()).clone()
}

#[test]
fn relay_hash_is_of_the_bytes_forwarded_not_the_claim() {
    // The sender's claim is `sha256=`, jdvd's own hash of the bytes `relay_sha256=`.
    let t0 = Instant::now();
    let mut r = uploading(3, t0);
    let c = FileChunk {
        id: ID,
        offset: 0,
        data: Bstr(b"abc".to_vec()),
    };
    cl(&mut r, FILE_CHUNK, &c, t0);
    cl(&mut r, FILE_DONE, &done(ID, 7, None), t0);
    let rec = only_record(&ag(&mut r, FILE_DONE, &done(ID, 7, None), t0));
    let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(rec.outcome, DONE);
    assert_eq!(rec.sha256, Some("07".repeat(32)));
    assert_eq!(rec.relay_sha256.as_deref(), Some(abc));
    let want = format!(
        "sha256={} relay_sha256={abc} outcome=done ",
        "07".repeat(32)
    );
    assert!(rec.to_string().contains(&want), "{rec}");
}

#[test]
fn relay_hash_survives_a_last_chunk_done_and_cancel_race() {
    // The client's last chunk, its file_done and its file_cancel back to back.
    let t0 = Instant::now();
    let mut r = uploading(C + 1, t0);
    cl(&mut r, FILE_CHUNK, &chunk(0, CHUNK), t0);
    cl(&mut r, FILE_CHUNK, &chunk(C, 1), t0);
    cl(&mut r, FILE_DONE, &done(ID, 7, None), t0);
    let rec = only_record(&cl(&mut r, FILE_CANCEL, &cancel(CANCELLED), t0));
    assert_eq!((rec.outcome, rec.bytes), (CANCELLED, C + 1));
    assert_eq!(rec.relay_sha256, Some(hash_of(&[0x5a; CHUNK + 1])));
}

/// `downloading`, with all its 4 chunks forwarded to the client.
fn downloaded(t0: Instant) -> FileRelay {
    let mut r = downloading(t0);
    for k in 0..4 {
        ag(&mut r, FILE_CHUNK, &dl_chunk(k * C, CHUNK), t0);
    }
    r
}

#[test]
fn relay_hash_of_a_download_taken_in_full_then_cancelled() {
    let t0 = Instant::now();
    let all = hash_of(&[1; 4 * CHUNK]);
    // By the client, with no file_done from the agent yet, and with reason `io`.
    for why in [CANCELLED, IO] {
        let mut r = downloaded(t0);
        let out = cl(&mut r, FILE_CANCEL, &dl_cancel(DL, why), t0);
        let rec = only_record(&out);
        assert_eq!((rec.outcome, rec.bytes), (why, 4 * C));
        let hashes = (rec.sha256.as_deref(), rec.relay_sha256.as_deref());
        assert_eq!(hashes, (None, Some(&all[..])));
        assert!(
            rec.to_string()
                .contains(&format!(" sha256=- relay_sha256={all} "))
        );
    }
    // The client's queue refused the agent's file_done after every chunk.
    let mut r = downloaded(t0);
    ag(&mut r, FILE_DONE, &done(DL, 9, None), t0);
    let rec = only_record(&r.cancel(Direction::Download, IO, t0, Some(FILE_DONE)));
    assert_eq!(rec.relay_sha256, Some(all));
}

#[test]
fn relay_hash_is_absent_unless_every_byte_went_through() {
    let t0 = Instant::now();
    // Cancelled part-way.
    let mut r = downloading(t0);
    ag(&mut r, FILE_CHUNK, &dl_chunk(0, CHUNK), t0);
    let rec = only_record(&cl(&mut r, FILE_CANCEL, &dl_cancel(DL, CANCELLED), t0));
    assert_eq!(rec.relay_sha256, None);
    // The client's queue refused the last chunk: jdvd counted it, the client never had it.
    let mut r = downloaded(t0);
    let rec = only_record(&r.cancel(Direction::Download, IO, t0, Some(FILE_CHUNK)));
    assert_eq!((rec.bytes, rec.relay_sha256.as_deref()), (4 * C, None));
    assert!(
        rec.to_string()
            .contains(" sha256=- relay_sha256=- outcome=io ")
    );
    // A refused offer.
    let out = cl(&mut relay(), FILE_OFFER, &offer(ID, "../x", 0), t0);
    assert_eq!(only_record(&out).relay_sha256, None);
}

/// The first thing in `code` that could touch a file, if any: an identifier `fs` however
/// it is reached (`std::fs`, `tokio::fs`, `rustix::fs`, `std::os::unix::fs`, `use std::{io,
/// fs}`), `File::` or `OpenOptions`.
fn filesystem_code(code: &str) -> Option<&'static str> {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let mut rest = code;
    while let Some(start) = rest.find(ident) {
        let tail = &rest[start..];
        let (word, after) = tail.split_at(tail.find(|c| !ident(c)).unwrap_or(tail.len()));
        match word {
            "fs" => return Some("fs"),
            "OpenOptions" => return Some("OpenOptions"),
            "File" if after.trim_start().starts_with("::") => return Some("File::"),
            _ => {}
        }
        rest = after;
    }
    None
}

#[test]
fn filesystem_check_refuses_every_spelling() {
    for (src, found) in [
        ("use rustix::fs::openat;", "fs"),
        ("std::os::unix::fs::symlink(a, b)", "fs"),
        ("use std::{io, fs};", "fs"),
        ("std::fs::read(p)", "fs"),
        ("tokio::fs::write(p, b)", "fs"),
        ("File::open(p)", "File::"),
        ("OpenOptions::new()", "OpenOptions"),
    ] {
        assert_eq!(filesystem_code(src), Some(found), "{src}");
    }
    assert_eq!(filesystem_code("let fsync = Filed::x(offs);"), None);
}

#[test]
fn module_has_no_filesystem_code() {
    // jdvd never touches the user's files. Only the code above the tests is checked.
    let src = include_str!("../file_relay.rs");
    let code = src.split("#[cfg(test)]").next().unwrap();
    assert!(code.len() < src.len());
    assert_eq!(filesystem_code(code), None, "file_relay.rs names it");
}
