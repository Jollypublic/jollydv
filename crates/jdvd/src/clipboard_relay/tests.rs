use super::*;
use jdv_proto::control::Bstr;
use jdv_proto::message_type::{CLIPBOARD_DATA, CLIPBOARD_OFFER, CLIPBOARD_REQUEST};

const C: Who = Who::Client;
const A: Who = Who::Agent;

pub(crate) fn offer(id: u64, size: u64) -> Vec<u8> {
    let mime = vec![MIME.to_string()];
    ClipboardOffer { id, mime, size }.encode()
}
pub(crate) fn req(id: u64) -> Vec<u8> {
    let mime = "text/plain".into();
    ClipboardRequest { id, mime }.encode()
}
pub(crate) fn data(id: u64, offset: u64, last: bool, n: usize) -> Vec<u8> {
    let data = Bstr(vec![b'x'; n]);
    ClipboardData {
        id,
        offset,
        last,
        data,
        paste: None,
    }
    .encode()
}
fn go(cb: &mut Clipboard, who: Who, ty: u16, body: &[u8]) -> ClipboardVerdict {
    cb.handle(who, Instant::now(), true, ty, body)
}
fn ok(cb: &mut Clipboard, who: Who, ty: u16, body: &[u8]) {
    assert!(matches!(
        go(cb, who, ty, body),
        ClipboardVerdict::Forward(_)
    ));
}
fn no(cb: &mut Clipboard, who: Who, ty: u16, body: &[u8]) {
    assert_eq!(go(cb, who, ty, body), ClipboardVerdict::Drop);
}

#[test]
fn both_orders_both_ways_and_stale_messages_are_dropped() {
    for (who, other, id) in [(C, A, 1), (A, C, 2)] {
        let cb = &mut Clipboard::default();
        ok(cb, who, CLIPBOARD_OFFER, &offer(id, 6));
        no(cb, who, CLIPBOARD_REQUEST, &req(id)); // a request names the other side's offer
        no(cb, other, CLIPBOARD_REQUEST, &req(id + 2)); // not live
        no(cb, other, CLIPBOARD_DATA, &data(id, 0, false, 1)); // data names its sender's own
        ok(cb, other, CLIPBOARD_REQUEST, &req(id));
        no(cb, other, CLIPBOARD_REQUEST, &req(id)); // once: a second would restart it
        ok(cb, who, CLIPBOARD_DATA, &data(id, 0, false, 4));
        ok(cb, who, CLIPBOARD_DATA, &data(id, 4, true, 2));
        no(cb, who, CLIPBOARD_DATA, &data(id, 6, true, 0)); // finished
    }
    // Unsolicited data, then a request for that finished transfer.
    let cb = &mut Clipboard::default();
    ok(cb, C, CLIPBOARD_OFFER, &offer(1, 3));
    ok(cb, C, CLIPBOARD_DATA, &data(1, 0, true, 3));
    no(cb, A, CLIPBOARD_REQUEST, &req(1));
}

fn pasted(id: u64, offset: u64, last: bool, n: usize) -> Vec<u8> {
    let data = Bstr(vec![b'x'; n]);
    let paste = Some(true);
    let d = ClipboardData {
        id,
        offset,
        last,
        data,
        paste,
    };
    d.encode()
}
fn forwarded(out: ClipboardVerdict) -> Option<bool> {
    let ClipboardVerdict::Forward(b) = out else {
        panic!("not forwarded: {out:?}");
    };
    ClipboardData::decode(&b).unwrap().paste
}

#[test]
fn paste_survives_only_on_a_clients_last_chunk() {
    let cb = &mut Clipboard::default();
    ok(cb, C, CLIPBOARD_OFFER, &offer(1, 3));
    assert_eq!(
        forwarded(go(cb, C, CLIPBOARD_DATA, &pasted(1, 0, true, 3))),
        Some(true)
    );
    ok(cb, C, CLIPBOARD_OFFER, &offer(3, 4));
    assert_eq!(
        forwarded(go(cb, C, CLIPBOARD_DATA, &pasted(3, 0, false, 2))),
        None
    );
    assert_eq!(
        forwarded(go(cb, C, CLIPBOARD_DATA, &pasted(3, 2, true, 2))),
        Some(true)
    );
    ok(cb, A, CLIPBOARD_OFFER, &offer(2, 2));
    assert_eq!(
        forwarded(go(cb, A, CLIPBOARD_DATA, &pasted(2, 0, true, 2))),
        None
    );
}

#[test]
fn a_non_boolean_paste_from_the_client_is_bad() {
    let cb = &mut Clipboard::default();
    ok(cb, C, CLIPBOARD_OFFER, &offer(1, 1));
    let mut body = pasted(1, 0, true, 1);
    assert_eq!(body.pop(), Some(0xf5)); // `paste` is the last key; true -> integer 1
    body.push(0x01);
    assert_eq!(
        go(cb, C, CLIPBOARD_DATA, &body),
        ClipboardVerdict::BadMessage
    );
}

#[test]
fn a_new_offer_replaces_the_previous_transfer() {
    let cb = &mut Clipboard::default();
    ok(cb, C, CLIPBOARD_OFFER, &offer(1, 10));
    ok(cb, C, CLIPBOARD_DATA, &data(1, 0, false, 4));
    ok(cb, C, CLIPBOARD_OFFER, &offer(3, 10));
    no(cb, C, CLIPBOARD_DATA, &data(1, 4, false, 1));
    no(cb, A, CLIPBOARD_REQUEST, &req(1));
    ok(cb, A, CLIPBOARD_REQUEST, &req(3));
    ok(cb, C, CLIPBOARD_DATA, &data(3, 0, false, 1));
    // An offer with no text replaces it too, and is not relayed.
    let png = ClipboardOffer {
        id: 5,
        mime: vec!["image/png".into()],
        size: 1,
    };
    no(cb, C, CLIPBOARD_OFFER, &png.encode());
    no(cb, C, CLIPBOARD_DATA, &data(3, 1, false, 1));
}

#[test]
fn parity_is_checked_first_odd_from_the_client_even_from_the_agent() {
    let (cb, now) = (&mut Clipboard::default(), Instant::now());
    assert_eq!(
        go(cb, C, CLIPBOARD_OFFER, &offer(2, 1)),
        ClipboardVerdict::BadMessage
    );
    assert_eq!(
        go(cb, A, CLIPBOARD_OFFER, &offer(1, 1)),
        ClipboardVerdict::Fatal(ChannelError::Clipboard)
    );
    ok(cb, C, CLIPBOARD_OFFER, &offer(1, 1));
    ok(cb, A, CLIPBOARD_OFFER, &offer(2, 1));
    // Over the rate, an agent's odd offer is still fatal.
    for _ in 0..MAX_PER_SECOND {
        cb.handle(A, now, true, CLIPBOARD_REQUEST, &req(9));
    }
    assert_eq!(
        cb.handle(A, now, true, CLIPBOARD_OFFER, &offer(3, 1)),
        ClipboardVerdict::Fatal(ChannelError::Clipboard)
    );
}

#[test]
fn a_fault_is_an_error_that_drops_the_transfer_not_a_violation() {
    // Each fault, from either sender, is an `error`; the transfer is dropped and a new offer is taken.
    for (who, id) in [(C, 1), (A, 2)] {
        for (offset, n, last, code) in [
            (1, 1, false, ErrorCode::BadMessage), // a gap
            (0, 11, false, ErrorCode::TooLarge),  // past the size the offer declared
            (0, 9, true, ErrorCode::BadMessage),  // ended short of it
        ] {
            let cb = &mut Clipboard::default();
            ok(cb, who, CLIPBOARD_OFFER, &offer(id, 10));
            let out = go(cb, who, CLIPBOARD_DATA, &data(id, offset, last, n));
            assert_eq!(out, ClipboardVerdict::Error(code));
            no(cb, who, CLIPBOARD_DATA, &data(id, 0, false, 1)); // the transfer is gone
            ok(cb, who, CLIPBOARD_OFFER, &offer(id + 2, 1));
        }
    }
}

#[test]
fn the_cap_is_16_mib_and_an_offer_over_it_is_an_error_that_replaces() {
    let cb = &mut Clipboard::default();
    ok(cb, C, CLIPBOARD_OFFER, &offer(1, MAX_TRANSFER));
    let big = offer(3, MAX_TRANSFER + 1);
    assert_eq!(
        go(cb, C, CLIPBOARD_OFFER, &big),
        ClipboardVerdict::Error(ErrorCode::TooLarge)
    );
    no(cb, C, CLIPBOARD_DATA, &data(1, 0, false, 1));
    // Exactly the cap goes through, 32 KiB at a time, a new second every 40 messages.
    let (t, step) = (Instant::now(), 32768u64);
    ok(cb, C, CLIPBOARD_OFFER, &offer(5, MAX_TRANSFER));
    for i in 0..MAX_TRANSFER / step {
        let now = t + Duration::from_secs(i / 40);
        let d = data(5, i * step, (i + 1) * step == MAX_TRANSFER, step as usize);
        assert!(matches!(
            cb.handle(C, now, true, CLIPBOARD_DATA, &d),
            ClipboardVerdict::Forward(_)
        ));
    }
}

#[test]
fn only_text_plain_is_relayed_and_bodies_are_re_encoded() {
    let cb = &mut Clipboard::default();
    let mime = vec!["image/png".into(), "Text/Plain; charset=UTF-8".into()];
    let o = ClipboardOffer {
        id: 1,
        mime,
        size: 1,
    }
    .encode();
    let ClipboardVerdict::Forward(b) = go(cb, C, CLIPBOARD_OFFER, &o) else {
        panic!("a text offer is relayed");
    };
    assert_eq!(ClipboardOffer::decode(&b).unwrap().mime, [MIME]);
    let ClipboardVerdict::Forward(b) = go(cb, A, CLIPBOARD_REQUEST, &req(1)) else {
        panic!("the request is relayed");
    };
    assert_eq!(ClipboardRequest::decode(&b).unwrap().mime, MIME);
    for (ty, body) in [
        (CLIPBOARD_OFFER, &[0xff][..]),
        (CLIPBOARD_DATA, &[0xa0]),
        (0x0403, &[0xa0]),
    ] {
        assert_eq!(go(cb, C, ty, body), ClipboardVerdict::BadMessage);
    }
}

#[test]
fn a_quoted_charset_in_any_case_is_text() {
    let cb = &mut Clipboard::default();
    let mime = vec!["text/plain; charset=\"UTF-8\"".into()];
    ok(
        cb,
        C,
        CLIPBOARD_OFFER,
        &ClipboardOffer {
            id: 1,
            mime,
            size: 1,
        }
        .encode(),
    );
    let mime = "Text/Plain;Charset=\"utf-8\"".into();
    ok(
        cb,
        A,
        CLIPBOARD_REQUEST,
        &ClipboardRequest { id: 1, mime }.encode(),
    );
}

#[test]
fn a_request_not_sent_on_is_forgotten_and_its_retry_forwarded() {
    let cb = &mut Clipboard::default();
    ok(cb, C, CLIPBOARD_OFFER, &offer(1, 3));
    ok(cb, A, CLIPBOARD_REQUEST, &req(1));
    cb.unrequest(3); // another offer's: nothing changes
    no(cb, A, CLIPBOARD_REQUEST, &req(1));
    cb.unrequest(1);
    ok(cb, A, CLIPBOARD_REQUEST, &req(1));
    no(cb, A, CLIPBOARD_REQUEST, &req(1));
}

#[test]
fn the_overflow_line_is_printed_at_most_once_a_second_with_the_count() {
    let (cb, now) = (&mut Clipboard::default(), Instant::now());
    let mut lines = Vec::new();
    for i in 0..25 {
        cb.handle(A, now, true, CLIPBOARD_OFFER, &offer(2 * i + 2, 1));
        lines.extend(cb.dropped(now));
    }
    assert_eq!(lines.len(), 1);
    assert!(!lines[0].contains("more"), "{}", lines[0]);
    cb.reset(); // an attach does not reopen the log
    let next = now + WINDOW;
    cb.handle(A, next, true, CLIPBOARD_OFFER, &offer(60, 1));
    let line = cb.dropped(next).unwrap();
    assert!(line.ends_with("; 24 more since the last line"), "{line}");
    cb.handle(A, next, true, CLIPBOARD_OFFER, &offer(62, 1));
    assert_eq!(cb.dropped(next), None);
}

#[test]
fn the_agents_messages_outside_an_open_epoch_are_dropped_untouched() {
    // They belonged to a client that has gone.
    let (cb, now) = (&mut Clipboard::default(), Instant::now());
    ok(cb, A, CLIPBOARD_OFFER, &offer(2, 10));
    ok(cb, C, CLIPBOARD_OFFER, &offer(1, 10));
    for (ty, body) in [
        (CLIPBOARD_OFFER, offer(4, 10)),
        (CLIPBOARD_DATA, data(2, 0, false, 4)),
        (CLIPBOARD_REQUEST, req(1)),
    ] {
        assert_eq!(cb.handle(A, now, false, ty, &body), ClipboardVerdict::Drop);
    }
    // Nothing changed: offer 2 is live at offset 0, and offer 1 not yet requested.
    ok(cb, A, CLIPBOARD_DATA, &data(2, 0, false, 4));
    ok(cb, A, CLIPBOARD_REQUEST, &req(1));
    // The fatal checks still apply.
    assert_eq!(
        cb.handle(A, now, false, CLIPBOARD_OFFER, &offer(3, 1)),
        ClipboardVerdict::Fatal(ChannelError::Clipboard)
    );
    assert_eq!(
        cb.handle(A, now, false, CLIPBOARD_DATA, &[0xff]),
        ClipboardVerdict::Fatal(ChannelError::ClipboardBody)
    );
}

#[test]
fn the_rate_cap_per_direction_on_the_deadline() {
    let (cb, now) = (&mut Clipboard::default(), Instant::now());
    cb.handle(C, now, true, CLIPBOARD_OFFER, &offer(1, 1000));
    for _ in 1..MAX_PER_SECOND {
        assert_eq!(
            cb.handle(C, now, true, CLIPBOARD_REQUEST, &req(2)),
            ClipboardVerdict::Drop
        );
    }
    // The agent's own window, opened a little later.
    let later = now + Duration::from_millis(1);
    let out = cb.handle(A, later, true, CLIPBOARD_OFFER, &offer(2, 1));
    assert!(matches!(out, ClipboardVerdict::Forward(_)));
    assert_eq!(
        cb.handle(C, now, true, CLIPBOARD_REQUEST, &req(2)),
        ClipboardVerdict::BadMessage
    );
    assert_eq!(cb.next_deadline(), Some(now + WINDOW));
    cb.on_deadline(now + WINDOW);
    assert_eq!(cb.next_deadline(), Some(later + WINDOW));
    ok(cb, C, CLIPBOARD_DATA, &data(1, 0, false, 1));
    // The agent over the cap: its transfer is dropped as in Overflow, clipboard.
    let cb = &mut Clipboard::default();
    cb.handle(A, now, true, CLIPBOARD_OFFER, &offer(2, 1000));
    for _ in 1..MAX_PER_SECOND {
        cb.handle(A, now, true, CLIPBOARD_REQUEST, &req(9));
    }
    let d = data(2, 0, false, 1);
    assert_eq!(
        cb.handle(A, now, true, CLIPBOARD_DATA, &d),
        ClipboardVerdict::Drop
    );
    assert_eq!(
        cb.handle(A, now + WINDOW, true, CLIPBOARD_DATA, &d),
        ClipboardVerdict::Drop
    );
}

#[test]
fn reset_and_overflow() {
    let cb = &mut Clipboard::default();
    ok(cb, C, CLIPBOARD_OFFER, &offer(1, 10));
    ok(cb, A, CLIPBOARD_OFFER, &offer(2, 10));
    ok(cb, A, CLIPBOARD_DATA, &data(2, 0, false, 4));
    // Overflow stops the agent's transfer until its next offer; the client's is untouched.
    cb.overflow(Instant::now());
    no(cb, A, CLIPBOARD_DATA, &data(2, 4, false, 4));
    ok(cb, C, CLIPBOARD_DATA, &data(1, 0, false, 4));
    ok(cb, A, CLIPBOARD_OFFER, &offer(4, 10));
    cb.reset();
    assert_eq!(cb.next_deadline(), None);
    no(cb, C, CLIPBOARD_DATA, &data(1, 4, false, 1));
    no(cb, A, CLIPBOARD_DATA, &data(4, 0, false, 1));
    no(cb, C, CLIPBOARD_REQUEST, &req(4));
}
