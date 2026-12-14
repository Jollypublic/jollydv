use super::*;
use proptest::prelude::*;
use std::fs;
use std::path::Path;

fn decode_hex(s: &str) -> Vec<u8> {
    s.lines()
        .map(|l| l.split('#').next().unwrap())
        .flat_map(str::split_whitespace)
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

#[test]
fn properties_hold_on_every_golden_vector() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    let mut n = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let bytes = match path.extension().and_then(|e| e.to_str()) {
            Some("hex") => decode_hex(&fs::read_to_string(&path).unwrap()),
            Some("cbor") => fs::read(&path).unwrap(),
            _ => continue,
        };
        for (_, prop) in TARGETS {
            prop(&bytes);
        }
        n += 1;
    }
    assert!(n > 0, "no vectors found");
}

proptest! {
    #[test]
    fn properties_hold_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..=4096)) {
        for (_, prop) in TARGETS {
            prop(&data);
        }
    }
}

#[test]
fn agent_to_jdvd_reaches_its_accepted_path() {
    // `started` (epoch 1), from local.rs's golden vectors.
    let msg = decode_hex("00 08 7f 01 08 00 00 00 a1 65 65 70 6f 63 68 01");
    assert!(validate_message(LocalDirection::AgentToJdvd, &msg).is_ok());
    agent_to_jdvd(&msg);
}

#[test]
fn client_header_reaches_its_accepted_path() {
    // pointer_button: channel 3, type 0x0302, no flags, 4-byte body.
    let msg = decode_hex("03 02 03 00 04 00 00 00 01 02 03 04");
    let h = Header::decode(&msg).unwrap();
    assert!(
        h.validate(FrameDir::ClientToServer, None)
            .unwrap()
            .is_some()
    );
    assert!(h.check_ws_payload(msg.len()).is_ok());
    client_header(&msg);
}

#[test]
fn cbor_profile_reaches_its_accepted_path() {
    // {"a": 1, "b": [true, null]}
    let b = decode_hex("a2 61 61 01 61 62 82 f5 f6");
    assert!(cbor::validate(&b).is_ok());
    cbor_profile(&b);
}

#[test]
fn cbor_profile_signed_zeros_are_distinct_keys() {
    // {0.0: 1, -0.0: 2}
    let b = decode_hex("a2 f9 00 00 01 f9 80 00 02");
    assert!(cbor::validate(&b).is_ok());
    cbor_profile(&b);
}

fn vector(name: &str) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/vectors/{name}.cbor")))
        .unwrap()
}

fn reaches<T: Control>(name: &str) {
    let b = vector(name);
    assert!(T::decode(&b).is_ok(), "{name} must decode");
    control_bodies(&b);
}

#[test]
fn control_bodies_reach_every_fixed_point_path() {
    reaches::<AuthOk>("control_auth_ok");
    reaches::<Hello>("control_hello");
    reaches::<Welcome>("control_welcome");
    reaches::<SessionSelect>("control_session_select");
    reaches::<ErrorMessage>("control_error");
    reaches::<Bye>("control_bye");
    reaches::<ClockSync>("control_clock_sync");
    reaches::<Layout>("control_layout");
    reaches::<Resize>("control_resize");
    reaches::<Stats>("control_stats");
    reaches::<Cursor>("control_cursor");
    reaches::<KeyframeRequest>("control_keyframe_request");
    reaches::<TileAck>("control_tile_ack");
    reaches::<ClipboardOffer>("control_clipboard_offer");
    reaches::<ClipboardRequest>("control_clipboard_request");
    reaches::<ClipboardData>("control_clipboard_data");
    reaches::<FileOffer>("control_file_offer");
    reaches::<FileAccept>("control_file_accept");
    reaches::<FileChunk>("control_file_chunk");
    reaches::<FileDone>("control_file_done");
    reaches::<FileCancel>("control_file_cancel");
    reaches::<FileCancel>("control_file_cancel_quota");
    // All printable, so a `.hex` file (audio.rs's `request_vector_round_trips`); smoke.sh seeds it.
    let b = decode_hex(include_str!(
        "../../tests/vectors/control_audio_request.hex"
    ));
    assert!(AudioRequest::decode(&b).is_ok());
    control_bodies(&b);
}

#[test]
fn file_name_reaches_its_accepted_path() {
    assert!(crate::file_name::suffixed("a.txt", 2).is_some());
    file_name(b"\x01a.txt");
}

/// One `relay_ops` op of kind `kind` with no time step.
fn op(kind: u8, ty: u16, body: &[u8]) -> Vec<u8> {
    let mut v = vec![kind, (ty - 0x0500) as u8];
    v.extend(u16::try_from(body.len()).unwrap().to_le_bytes());
    v.extend(body);
    v.push(0);
    v
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// smoke.sh's seed `name` in `case` (e.g. `file_relay)`): the hex lines after the previous
/// seed's `>"$corpus/…"` line, up to its own, joined.
fn smoke_seed(case: &str, name: &str) -> String {
    let mut hex = String::new();
    let lines = include_str!("../../fuzz/smoke.sh")
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != case)
        .take_while(|l| *l != ";;");
    for l in lines {
        if l.contains(">\"$corpus/") {
            if l.ends_with(&format!(">\"$corpus/{name}\"")) {
                return hex;
            }
            hex.clear();
        } else if !l.is_empty() && l.bytes().all(|b| b.is_ascii_hexdigit()) {
            hex.push_str(l);
        }
    }
    panic!("smoke.sh has no {case} seed {name}");
}

#[test]
fn file_relay_reaches_the_window_and_a_full_ack() {
    use crate::file::{CHUNK, WINDOW};
    use crate::message_type::{FILE_ACCEPT, FILE_CANCEL, FILE_CHUNK, FILE_OFFER};
    let id = 1;
    let offer = FileOffer {
        id,
        name: "a.txt".into(),
        size: 4 * WINDOW,
    };
    let start = [
        vec![1],
        op(0, FILE_OFFER, &offer.encode()),
        op(1, FILE_ACCEPT, &FileAccept { id, offset: None }.encode()),
    ]
    .concat();
    // Op 5 with an even type byte: the upload's next chunk, from the client; op 6: the agent's ack.
    let next = op(5, FILE_OFFER, &[]);
    let ack = op(6, FILE_OFFER, &[]);
    let full = usize::try_from(WINDOW).unwrap() / CHUNK;
    assert_eq!(full, 24);
    let chunks = |a: &[Action]| {
        a.iter()
            .filter(|a| matches!(a, Action::ToAgent(FILE_CHUNK, _)))
            .count()
    };
    let cancel = |to_client: bool| {
        let b = FileCancel {
            id,
            reason: crate::file::SEQUENCE.into(),
        }
        .encode();
        if to_client {
            Action::ToClient(FILE_CANCEL, b)
        } else {
            Action::ToAgent(FILE_CANCEL, b)
        }
    };
    // 24 chunks fill the window; the 25th is past it.
    let window = [start.clone(), next.repeat(full + 1)].concat();
    let seed = smoke_seed("file_relay)", "window");
    assert_eq!(seed, hex(&window), "smoke.sh's window seed");
    let a = relay_ops(&window);
    assert_eq!(chunks(&a), full, "{a:?}");
    assert!(
        a.contains(&cancel(true)) && a.contains(&cancel(false)),
        "{a:?}"
    );
    // An ack of all 24 chunks reaches the client and opens the window for 24 more.
    let acked = [start, next.repeat(full), ack, next.repeat(full)].concat();
    let a = relay_ops(&acked);
    let offset = Some(WINDOW);
    let to_client = FileAccept { id, offset }.encode();
    assert!(
        a.contains(&Action::ToClient(FILE_ACCEPT, to_client)),
        "{a:?}"
    );
    assert_eq!(chunks(&a), 2 * full, "{a:?}");
    assert!(
        !a.iter()
            .any(|a| matches!(a, Action::ToClient(FILE_CANCEL, _)))
    );
}

#[test]
fn file_relay_runs_an_upload_to_done() {
    use crate::control::Bstr;
    use crate::file_relay::DONE;
    use crate::message_type::{FILE_ACCEPT, FILE_CHUNK, FILE_DONE, FILE_OFFER};
    let sha256 = Bstr(vec![7; 32]);
    let (id, name) = (1, "a.txt".to_string());
    let offer = FileOffer {
        id,
        name: name.clone(),
        size: 1,
    };
    let chunk = FileChunk {
        id,
        offset: 0,
        data: Bstr(b"x".to_vec()),
    };
    let done = |name| FileDone {
        id,
        sha256: sha256.clone(),
        name,
    };
    // Offer, accept, a 1-byte chunk and done from the client; the receipt from the agent.
    let ops = [
        op(0, FILE_OFFER, &offer.encode()),
        op(1, FILE_ACCEPT, &FileAccept { id, offset: None }.encode()),
        op(0, FILE_CHUNK, &chunk.encode()),
        op(0, FILE_DONE, &done(None).encode()),
        op(1, FILE_DONE, &done(Some(name)).encode()),
    ];
    let ops = ops.concat();
    let on = [&[1][..], &ops].concat();
    let seed = smoke_seed("file_relay)", "upload");
    assert_eq!(seed, hex(&on), "smoke.sh's upload seed");
    let actions = relay_ops(&on);
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, Action::Record(r) if r.outcome == DONE)),
        "{actions:?}"
    );
    // Transfers off: the same ops send nothing to the agent.
    let actions = relay_ops(&[&[0][..], &ops].concat());
    assert!(
        !actions.iter().any(|a| matches!(a, Action::ToAgent(..))),
        "{actions:?}"
    );
}

/// One `audio_ops` op of kind `kind`, with a time step of `step` × 10 ms.
fn audio_op(kind: u8, body: &[u8], step: u8) -> Vec<u8> {
    let mut v = vec![kind];
    v.extend(u16::try_from(body.len()).unwrap().to_le_bytes());
    v.extend(body);
    v.push(step);
    v
}

/// An `audio` body at `seq` with the flags byte `flags` and a 3-byte payload.
fn audio_body(seq: u64, flags: u8) -> Vec<u8> {
    let mut b = crate::audio::Audio {
        audio_seq: seq,
        capture_us: 1_000,
        codec: crate::audio::CODEC_OPUS,
        first: false,
        payload: &[1, 2, 3],
    }
    .encode();
    b[crate::audio::AUDIO_HEADER - 1] = flags;
    b
}

/// Switch on, an agent that can, an open epoch and the wish on, then `ops`.
fn audio_run(ops: &[Vec<u8>]) -> Vec<u8> {
    [
        vec![3],
        audio_op(0, &[], 0),
        audio_op(3, &[], 0),
        ops.concat(),
    ]
    .concat()
}

#[test]
fn audio_relay_runs_over_an_empty_input() {
    assert!(audio_ops(&[]).is_empty());
    audio_relay(&[]);
}

#[test]
fn audio_relay_forwards_a_valid_run_within_the_rate() {
    use crate::audio::FLAG_FIRST;
    let next = audio_op(6, &[], 0);
    // A packet with every flag bit set, `audio_state` shed, 100 next packets in the same
    // second, `audio_state` capturing and a second's step, one more, a pause, one more.
    let run = audio_run(&[
        audio_op(4, &audio_body(1, 0xFF), 0),
        audio_op(5, &[2], 0),
        next.repeat(100),
        audio_op(5, &[1], 100),
        next.clone(),
        audio_op(1, &[], 0),
        next,
    ]);
    assert_eq!(
        smoke_seed("audio_relay)", "run"),
        hex(&run),
        "smoke.sh's run seed"
    );
    let out = audio_ops(&run);
    assert_eq!(out.len(), 103);
    assert_eq!(out[0], AudioVerdict::Forward(audio_body(1, FLAG_FIRST)));
    assert!(
        out[1..100]
            .iter()
            .all(|o| matches!(o, AudioVerdict::Forward(_)))
    );
    // The 101st in the second; the next second; paused.
    assert_eq!(out[100], AudioVerdict::Drop);
    assert!(
        matches!(out[101], AudioVerdict::Forward(_)),
        "{:?}",
        out[101]
    );
    assert_eq!(out[102], AudioVerdict::Drop);
    // The switch off, the agent still able: nothing forwards.
    let off = [&[2][..], &run[1..]].concat();
    let out = audio_ops(&off);
    assert_eq!(out.len(), 103);
    assert!(!out.iter().any(|o| matches!(o, AudioVerdict::Forward(_))));
}

#[test]
fn audio_relay_ends_on_a_non_increasing_seq() {
    let seq = audio_run(&[
        audio_op(4, &audio_body(5, 0), 0),
        audio_op(4, &audio_body(5, 0), 0),
    ]);
    assert_eq!(
        smoke_seed("audio_relay)", "seq"),
        hex(&seq),
        "smoke.sh's seq seed"
    );
    let out = audio_ops(&seq);
    let want = [
        AudioVerdict::Forward(audio_body(5, 0)),
        AudioVerdict::Fatal("audio_seq"),
    ];
    assert_eq!(out, want);
}

fn offer_body(id: u64, name: &str, size: u64) -> Vec<u8> {
    let name = name.into();
    FileOffer { id, name, size }.encode()
}

fn done_body(id: u64, name: Option<&str>) -> Vec<u8> {
    let sha256 = crate::control::Bstr(vec![7; 32]);
    let name = name.map(Into::into);
    FileDone { id, sha256, name }.encode()
}

#[test]
fn relay_policy_allows_a_forwarded_upload() {
    use crate::message_type::{FILE_DONE, FILE_OFFER};
    let sent = [
        Action::ToAgent(FILE_OFFER, offer_body(1, "a.txt", 1)),
        Action::ToAgent(FILE_DONE, done_body(1, None)),
        Action::ToClient(FILE_DONE, done_body(1, Some("a.txt"))),
        Action::ToClient(FILE_OFFER, offer_body(2, "b.txt", 1)),
    ];
    assert_eq!(relay_policy(true, &sent), Ok(()));
}

#[test]
fn relay_policy_refuses_a_body_that_doesnt_decode() {
    use crate::file::CHUNK;
    use crate::message_type::FILE_CHUNK;
    let data = crate::control::Bstr(vec![0; CHUNK + 1]);
    let big = FileChunk {
        id: 1,
        offset: 0,
        data,
    };
    let sent = [Action::ToAgent(FILE_CHUNK, big.encode())];
    assert_eq!(relay_policy(true, &sent), Err(UNDECODED));
    let sent = [Action::ToClient(0x0505, Vec::new())];
    assert_eq!(relay_policy(true, &sent), Err(UNDECODED));
}

#[test]
fn relay_policy_refuses_an_offer_with_a_name_check_refuses() {
    use crate::message_type::FILE_OFFER;
    let sent = [Action::ToAgent(FILE_OFFER, offer_body(1, "../a", 1))];
    assert_eq!(relay_policy(true, &sent), Err(OFFER_NAME));
}

#[test]
fn relay_policy_refuses_an_offer_over_max_file() {
    use crate::file::MAX_FILE_BYTES;
    use crate::message_type::FILE_OFFER;
    let sent = [Action::ToClient(
        FILE_OFFER,
        offer_body(2, "a", MAX_FILE_BYTES + 1),
    )];
    assert_eq!(relay_policy(true, &sent), Err(OFFER_SIZE));
}

#[test]
fn relay_policy_refuses_an_even_offer_to_the_agent() {
    use crate::message_type::FILE_OFFER;
    let sent = [Action::ToAgent(FILE_OFFER, offer_body(2, "a", 1))];
    assert_eq!(relay_policy(true, &sent), Err(AGENT_OFFER_EVEN));
}

#[test]
fn relay_policy_refuses_an_odd_offer_to_the_client() {
    use crate::message_type::FILE_OFFER;
    let sent = [Action::ToClient(FILE_OFFER, offer_body(1, "a", 1))];
    assert_eq!(relay_policy(true, &sent), Err(CLIENT_OFFER_ODD));
}

#[test]
fn relay_policy_refuses_a_named_done_to_the_agent() {
    use crate::message_type::FILE_DONE;
    let sent = [Action::ToAgent(FILE_DONE, done_body(1, Some("a")))];
    assert_eq!(relay_policy(true, &sent), Err(AGENT_DONE_NAME));
}

#[test]
fn relay_policy_refuses_a_named_even_done_to_the_client() {
    use crate::message_type::FILE_DONE;
    let sent = [Action::ToClient(FILE_DONE, done_body(2, Some("a")))];
    assert_eq!(relay_policy(true, &sent), Err(CLIENT_DONE_EVEN));
}

#[test]
fn relay_policy_refuses_a_done_to_the_client_with_a_name_check_refuses() {
    use crate::message_type::FILE_DONE;
    let sent = [Action::ToClient(FILE_DONE, done_body(1, Some("a/b")))];
    assert_eq!(relay_policy(true, &sent), Err(CLIENT_DONE_NAME));
}

#[test]
fn relay_policy_refuses_all_but_cancel_to_the_client_with_transfers_off() {
    use crate::message_type::{FILE_ACCEPT, FILE_CANCEL};
    let cancel = FileCancel {
        id: 1,
        reason: "denied".into(),
    }
    .encode();
    let accept = FileAccept {
        id: 2,
        offset: None,
    }
    .encode();
    let ok = [Action::ToClient(FILE_CANCEL, cancel.clone())];
    assert_eq!(relay_policy(false, &ok), Ok(()));
    let sent = [Action::ToAgent(FILE_CANCEL, cancel)];
    assert_eq!(relay_policy(false, &sent), Err(OFF));
    let sent = [Action::ToClient(FILE_ACCEPT, accept)];
    assert_eq!(relay_policy(false, &sent), Err(OFF));
}

fn cancel_to(to_client: bool, id: u64, reason: &str) -> Action {
    use crate::message_type::FILE_CANCEL;
    let reason = reason.into();
    let b = FileCancel { id, reason }.encode();
    if to_client {
        Action::ToClient(FILE_CANCEL, b)
    } else {
        Action::ToAgent(FILE_CANCEL, b)
    }
}

#[test]
fn sequence_refuses_another_cancel_shape() {
    use crate::message_type::{FILE_CANCEL, FILE_OFFER};
    let mut s = Sequence::default();
    let offer = [Action::ToAgent(FILE_OFFER, offer_body(1, "a", 1))];
    assert_eq!(s.op(Origin::Client(FILE_OFFER), &offer), Ok(()));
    // Back to the client in a client op other than an offer.
    let back = [cancel_to(true, 1, "sequence")];
    assert_eq!(s.op(Origin::Client(FILE_CHUNK), &back), Err(CANCEL_SHAPE));
    // To one side only in a tick, and two to one side.
    let one = [cancel_to(false, 1, "timeout")];
    assert_eq!(s.op(Origin::Tick, &one), Err(CANCEL_SHAPE));
    let two = [cancel_to(false, 1, "io"), cancel_to(false, 1, "io")];
    assert_eq!(s.op(Origin::Client(FILE_CANCEL), &two), Err(CANCEL_SHAPE));
    // The agent's cancel goes on to the client, not back to the agent.
    let to_agent = [cancel_to(false, 1, "exists")];
    assert_eq!(
        s.op(Origin::Agent(FILE_CANCEL), &to_agent),
        Err(CANCEL_SHAPE)
    );
}

#[test]
fn sequence_refuses_a_cancel_naming_nothing() {
    use crate::message_type::{FILE_CANCEL, FILE_DONE, FILE_OFFER};
    let mut s = Sequence::default();
    let both = [cancel_to(true, 2, "busy"), cancel_to(false, 2, "busy")];
    assert_eq!(s.op(Origin::Tick, &both), Err(CANCEL_NOTHING));
    // A live offer the client hasn't accepted: its cancel isn't forwarded.
    let offer = [Action::ToClient(FILE_OFFER, offer_body(2, "a", 0))];
    assert_eq!(s.op(Origin::Agent(FILE_OFFER), &offer), Ok(()));
    let to_agent = [cancel_to(false, 2, "cancelled")];
    assert_eq!(
        s.op(Origin::Client(FILE_CANCEL), &to_agent),
        Err(CANCEL_NOTHING)
    );
    // A download's receipt leaves its offer live, for the agent to withdraw once.
    let accept = FileAccept {
        id: 2,
        offset: None,
    }
    .encode();
    let down = [
        Action::ToAgent(FILE_ACCEPT, accept),
        Action::ToClient(FILE_DONE, done_body(2, None)),
        Action::ToAgent(FILE_DONE, done_body(2, None)),
    ];
    assert_eq!(s.op(Origin::Client(FILE_ACCEPT), &down), Ok(()));
    let withdraw = [cancel_to(true, 2, "gone")];
    assert_eq!(s.op(Origin::Agent(FILE_CANCEL), &withdraw), Ok(()));
    assert_eq!(
        s.op(Origin::Agent(FILE_CANCEL), &withdraw),
        Err(CANCEL_NOTHING)
    );
    // An upload's receipt ends it, as a detach ends a pending one.
    let up = [Action::ToAgent(FILE_OFFER, offer_body(1, "a", 0))];
    assert_eq!(s.op(Origin::Client(FILE_OFFER), &up), Ok(()));
    assert_eq!(fwd(&mut s, false, FILE_ACCEPT, accept_body(1)), Ok(()));
    assert_eq!(fwd(&mut s, true, FILE_DONE, done_body(1, None)), Ok(()));
    let receipt = [Action::ToClient(FILE_DONE, done_body(1, Some("a")))];
    assert_eq!(s.op(Origin::Agent(FILE_DONE), &receipt), Ok(()));
    let refused = [cancel_to(true, 1, "exists")];
    assert_eq!(
        s.op(Origin::Agent(FILE_CANCEL), &refused),
        Err(CANCEL_NOTHING)
    );
    assert_eq!(s.op(Origin::Client(FILE_OFFER), &up), Ok(()));
    assert_eq!(s.op(Origin::Detach, &[]), Ok(()));
    assert_eq!(
        s.op(Origin::Agent(FILE_CANCEL), &refused),
        Err(CANCEL_NOTHING)
    );
}

/// One op forwarding `ty` with `body` one way, as its other side's message.
fn fwd(s: &mut Sequence, to_agent: bool, ty: u16, body: Vec<u8>) -> Result<(), &'static str> {
    if to_agent {
        s.op(Origin::Client(ty), &[Action::ToAgent(ty, body)])
    } else {
        s.op(Origin::Agent(ty), &[Action::ToClient(ty, body)])
    }
}

fn accept_body(id: u64) -> Vec<u8> {
    FileAccept { id, offset: None }.encode()
}

fn chunk_body(id: u64) -> Vec<u8> {
    let data = Bstr(vec![0; 1]);
    FileChunk {
        id,
        offset: 0,
        data,
    }
    .encode()
}

/// The upload 1, accepted, and the download of the live offer 2, in flight.
fn both_in_flight() -> Sequence {
    use crate::message_type::FILE_OFFER;
    let mut s = Sequence::default();
    let ops = [
        (true, FILE_OFFER, offer_body(1, "a", 1)),
        (false, FILE_ACCEPT, accept_body(1)),
        (false, FILE_OFFER, offer_body(2, "b", 1)),
        (true, FILE_ACCEPT, accept_body(2)),
    ];
    for (to_agent, ty, b) in ops {
        assert_eq!(fwd(&mut s, to_agent, ty, b), Ok(()));
    }
    s
}

#[test]
fn sequence_refuses_an_offer_to_the_agent_while_an_upload_is_live() {
    use crate::message_type::FILE_OFFER;
    let mut s = Sequence::default();
    assert_eq!(fwd(&mut s, true, FILE_OFFER, offer_body(1, "a", 1)), Ok(()));
    // Pending, then in flight.
    let second = || offer_body(3, "b", 1);
    assert_eq!(fwd(&mut s, true, FILE_OFFER, second()), Err(OFFER_BUSY));
    assert_eq!(fwd(&mut s, false, FILE_ACCEPT, accept_body(1)), Ok(()));
    assert_eq!(fwd(&mut s, true, FILE_OFFER, second()), Err(OFFER_BUSY));
}

#[test]
fn sequence_refuses_an_offer_to_the_client_for_a_live_id() {
    use crate::message_type::FILE_OFFER;
    let mut s = Sequence::default();
    let offer = || offer_body(2, "a", 1);
    assert_eq!(fwd(&mut s, false, FILE_OFFER, offer()), Ok(()));
    assert_eq!(fwd(&mut s, false, FILE_OFFER, offer()), Err(OFFER_LIVE));
    // Downloading it, it is still live.
    assert_eq!(fwd(&mut s, true, FILE_ACCEPT, accept_body(2)), Ok(()));
    assert_eq!(fwd(&mut s, false, FILE_OFFER, offer()), Err(OFFER_LIVE));
}

#[test]
fn sequence_refuses_a_message_for_no_transfer() {
    use crate::message_type::{FILE_DONE, FILE_OFFER};
    let mut s = Sequence::default();
    let none = [
        (false, FILE_ACCEPT, accept_body(1)),
        (true, FILE_CHUNK, chunk_body(1)),
        (true, FILE_DONE, done_body(1, None)),
        (false, FILE_CHUNK, chunk_body(2)),
        (false, FILE_DONE, done_body(2, None)),
        // An accept to the agent names no live offer.
        (true, FILE_ACCEPT, accept_body(2)),
    ];
    for (to_agent, ty, b) in none.clone() {
        assert_eq!(fwd(&mut s, to_agent, ty, b), Err(NO_TRANSFER), "{ty:#x}");
    }
    // A live offer, not accepted, has nothing in flight.
    assert_eq!(
        fwd(&mut s, false, FILE_OFFER, offer_body(2, "a", 1)),
        Ok(())
    );
    let chunk = || chunk_body(2);
    assert_eq!(fwd(&mut s, false, FILE_CHUNK, chunk()), Err(NO_TRANSFER));
    // A second live offer can't start while the first downloads.
    assert_eq!(
        fwd(&mut s, false, FILE_OFFER, offer_body(4, "b", 1)),
        Ok(())
    );
    assert_eq!(fwd(&mut s, true, FILE_ACCEPT, accept_body(2)), Ok(()));
    let busy = fwd(&mut s, true, FILE_ACCEPT, accept_body(4));
    assert_eq!(busy, Err(NO_TRANSFER));
    // After a cancel, nothing names either id until a new offer or accept starts it.
    let mut s = both_in_flight();
    let cancels = [1, 2].map(|id| {
        [
            cancel_to(true, id, "timeout"),
            cancel_to(false, id, "timeout"),
        ]
    });
    assert_eq!(s.op(Origin::Tick, &cancels.concat()), Ok(()));
    for (to_agent, ty, b) in none.into_iter().take(5) {
        assert_eq!(fwd(&mut s, to_agent, ty, b), Err(NO_TRANSFER), "{ty:#x}");
    }
}

#[test]
fn sequence_refuses_a_chunk_or_accept_the_wrong_way() {
    let mut s = both_in_flight();
    // The upload's chunks go to the agent and its accepts to the client; the download's the
    // other way.
    let wrong = [
        (false, FILE_CHUNK, chunk_body(1)),
        (true, FILE_ACCEPT, accept_body(1)),
        (true, FILE_CHUNK, chunk_body(2)),
        (false, FILE_ACCEPT, accept_body(2)),
    ];
    for (to_agent, ty, b) in wrong {
        assert_eq!(fwd(&mut s, to_agent, ty, b), Err(WRONG_WAY), "{ty:#x}");
    }
}

#[test]
fn sequence_refuses_a_chunk_or_done_before_the_accept() {
    use crate::message_type::{FILE_DONE, FILE_OFFER};
    let mut s = Sequence::default();
    assert_eq!(fwd(&mut s, true, FILE_OFFER, offer_body(1, "a", 1)), Ok(()));
    let chunk = fwd(&mut s, true, FILE_CHUNK, chunk_body(1));
    assert_eq!(chunk, Err(BEFORE_ACCEPT));
    let done = fwd(&mut s, true, FILE_DONE, done_body(1, None));
    assert_eq!(done, Err(BEFORE_ACCEPT));
}

#[test]
fn sequence_passes_a_second_upload_and_a_live_offer_downloaded_twice() {
    use crate::message_type::{FILE_DONE, FILE_OFFER};
    let mut s = Sequence::default();
    let upload = [
        (true, FILE_OFFER, offer_body(1, "a", 1)),
        (false, FILE_ACCEPT, accept_body(1)),
        (true, FILE_CHUNK, chunk_body(1)),
        (true, FILE_DONE, done_body(1, None)),
        (false, FILE_DONE, done_body(1, Some("a"))),
    ];
    let download = [
        (true, FILE_ACCEPT, accept_body(2)),
        (false, FILE_CHUNK, chunk_body(2)),
        (false, FILE_DONE, done_body(2, None)),
        (true, FILE_DONE, done_body(2, None)),
    ];
    assert_eq!(
        fwd(&mut s, false, FILE_OFFER, offer_body(2, "b", 1)),
        Ok(())
    );
    for (to_agent, ty, b) in [upload.clone(), upload].concat() {
        assert_eq!(fwd(&mut s, to_agent, ty, b), Ok(()), "{ty:#x}");
    }
    for (to_agent, ty, b) in [download.clone(), download].concat() {
        assert_eq!(fwd(&mut s, to_agent, ty, b), Ok(()), "{ty:#x}");
    }
}

fn ack_body(id: u64, offset: u64) -> Vec<u8> {
    let offset = Some(offset);
    FileAccept { id, offset }.encode()
}

fn chunk_at(id: u64, offset: u64, len: usize) -> Vec<u8> {
    let data = Bstr(vec![0; len]);
    FileChunk { id, offset, data }.encode()
}

/// The upload 1 of `size` bytes, offered and accepted.
fn accepted_upload(size: u64) -> Sequence {
    use crate::message_type::FILE_OFFER;
    let mut s = Sequence::default();
    let offer = offer_body(1, "a", size);
    assert_eq!(fwd(&mut s, true, FILE_OFFER, offer), Ok(()));
    assert_eq!(fwd(&mut s, false, FILE_ACCEPT, accept_body(1)), Ok(()));
    s
}

#[test]
fn sequence_refuses_a_first_accept_with_an_offset() {
    use crate::message_type::FILE_OFFER;
    let mut s = Sequence::default();
    assert_eq!(fwd(&mut s, true, FILE_OFFER, offer_body(1, "a", 9)), Ok(()));
    let accept = fwd(&mut s, false, FILE_ACCEPT, ack_body(1, 1));
    assert_eq!(accept, Err(FIRST_ACCEPT));
    // A download's first accept, and an offset 0 passes.
    let mut s = Sequence::default();
    assert_eq!(
        fwd(&mut s, false, FILE_OFFER, offer_body(2, "a", 9)),
        Ok(())
    );
    let accept = fwd(&mut s, true, FILE_ACCEPT, ack_body(2, 1));
    assert_eq!(accept, Err(FIRST_ACCEPT));
    let mut s = Sequence::default();
    assert_eq!(
        fwd(&mut s, false, FILE_OFFER, offer_body(2, "a", 9)),
        Ok(())
    );
    assert_eq!(fwd(&mut s, true, FILE_ACCEPT, ack_body(2, 0)), Ok(()));
}

#[test]
fn sequence_refuses_a_chunk_at_another_offset() {
    let mut s = accepted_upload(2 * CHUNK as u64);
    let chunk = fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 1, CHUNK));
    assert_eq!(chunk, Err(CHUNK_OFFSET));
    assert_eq!(fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, CHUNK)), Ok(()));
    let again = fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, CHUNK));
    assert_eq!(again, Err(CHUNK_OFFSET));
}

#[test]
fn sequence_refuses_a_short_chunk_not_ending_at_size() {
    let mut s = accepted_upload(2);
    let chunk = fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, 1));
    assert_eq!(chunk, Err(CHUNK_SHORT));
    assert_eq!(fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, 2)), Ok(()));
}

#[test]
fn sequence_refuses_a_chunk_past_size() {
    let mut s = accepted_upload(1);
    let chunk = fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, CHUNK));
    assert_eq!(chunk, Err(CHUNK_PAST));
}

#[test]
fn sequence_refuses_a_chunk_past_the_window() {
    use crate::file::WINDOW;
    let mut s = accepted_upload(2 * WINDOW);
    let chunk = |s: &mut Sequence, offset| fwd(s, true, FILE_CHUNK, chunk_at(1, offset, CHUNK));
    let full = WINDOW / CHUNK as u64;
    for n in 0..full {
        assert_eq!(chunk(&mut s, n * CHUNK as u64), Ok(()), "{n}");
    }
    assert_eq!(chunk(&mut s, WINDOW), Err(CHUNK_WINDOW));
    // The agent's ack, forwarded to the client, opens the window.
    let ack = ack_body(1, CHUNK as u64);
    assert_eq!(fwd(&mut s, false, FILE_ACCEPT, ack), Ok(()));
    assert_eq!(chunk(&mut s, WINDOW), Ok(()));
}

#[test]
fn sequence_refuses_an_ack_that_doesnt_advance_or_passes_the_bytes_sent() {
    use crate::message_type::FILE_OFFER;
    // A download: the client's acks go to the agent.
    let mut s = Sequence::default();
    let size = 2 * CHUNK as u64;
    assert_eq!(
        fwd(&mut s, false, FILE_OFFER, offer_body(2, "a", size)),
        Ok(())
    );
    assert_eq!(fwd(&mut s, true, FILE_ACCEPT, accept_body(2)), Ok(()));
    assert_eq!(
        fwd(&mut s, false, FILE_CHUNK, chunk_at(2, 0, CHUNK)),
        Ok(())
    );
    let ack = |s: &mut Sequence, offset| fwd(s, true, FILE_ACCEPT, ack_body(2, offset));
    assert_eq!(ack(&mut s, 0), Err(ACK_STILL));
    assert_eq!(ack(&mut s, CHUNK as u64 + 1), Err(ACK_PAST));
    assert_eq!(ack(&mut s, CHUNK as u64), Ok(()));
    assert_eq!(ack(&mut s, CHUNK as u64), Err(ACK_STILL));
}

#[test]
fn sequence_refuses_a_file_done_before_size_or_twice() {
    use crate::message_type::FILE_DONE;
    let mut s = accepted_upload(1);
    let done = |s: &mut Sequence| fwd(s, true, FILE_DONE, done_body(1, None));
    assert_eq!(done(&mut s), Err(DONE_EARLY));
    assert_eq!(fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, 1)), Ok(()));
    assert_eq!(done(&mut s), Ok(()));
    assert_eq!(done(&mut s), Err(DONE_TWICE));
}

#[test]
fn sequence_refuses_a_receipt_before_the_senders_file_done() {
    use crate::message_type::FILE_DONE;
    let mut s = accepted_upload(1);
    assert_eq!(fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, 1)), Ok(()));
    let receipt = fwd(&mut s, false, FILE_DONE, done_body(1, Some("a")));
    assert_eq!(receipt, Err(RECEIPT_EARLY));
}

#[test]
fn sequence_passes_a_0_byte_upload() {
    use crate::message_type::FILE_DONE;
    let mut s = accepted_upload(0);
    assert_eq!(fwd(&mut s, true, FILE_DONE, done_body(1, None)), Ok(()));
    let receipt = fwd(&mut s, false, FILE_DONE, done_body(1, Some("a")));
    assert_eq!(receipt, Ok(()));
}

#[test]
fn relay_ops_holds_the_sequence_over_every_cancel_shape() {
    use crate::file::{BAD_NAME, BUSY, CANCELLED, DENIED, EXISTS, MAX_FILE_BYTES};
    use crate::file::{SEQUENCE, TIMEOUT, TOO_LARGE};
    use crate::message_type::{FILE_CANCEL, FILE_OFFER};
    let run = |on: u8, ops: &[&[Vec<u8>]]| relay_ops(&[vec![on], ops.concat().concat()].concat());
    let accept = |id| FileAccept { id, offset: None }.encode();
    let cancel = |id, r: &str| {
        let reason = r.into();
        FileCancel { id, reason }.encode()
    };
    let size = 2 * CHUNK as u64;
    let up = [
        op(0, FILE_OFFER, &offer_body(1, "a.txt", size)),
        op(1, FILE_ACCEPT, &accept(1)),
    ];
    let offers = [
        op(1, FILE_OFFER, &offer_body(2, "b.txt", 1)),
        op(1, FILE_OFFER, &offer_body(4, "c.txt", 1)),
    ];
    let both = |a: &[Action], id, r| {
        let ok = a.contains(&cancel_to(true, id, r)) && a.contains(&cancel_to(false, id, r));
        assert!(ok, "{id} {r}: {a:?}");
    };
    let only = |a: &[Action], to_client, id, r| {
        let ok =
            a.contains(&cancel_to(to_client, id, r)) && !a.contains(&cancel_to(!to_client, id, r));
        assert!(ok, "{id} {r}: {a:?}");
    };
    // A chunk short of CHUNK that doesn't end at `size`: `sequence` to both sides.
    let data = Bstr(vec![0; 1]);
    let short = FileChunk {
        id: 1,
        offset: 0,
        data,
    }
    .encode();
    both(&run(1, &[&up, &[op(0, FILE_CHUNK, &short)]]), 1, SEQUENCE);
    // A duplicate client offer is refused `busy` back to the client; the upload goes on.
    let dup = op(0, FILE_OFFER, &offer_body(1, "a.txt", size));
    let a = run(1, &[&up, &[dup, op(5, FILE_OFFER, &[])]]);
    only(&a, true, 1, BUSY);
    let chunk = a
        .iter()
        .position(|a| matches!(a, Action::ToAgent(FILE_CHUNK, _)));
    assert!(
        chunk > a.iter().position(|a| *a == cancel_to(true, 1, BUSY)),
        "{a:?}"
    );
    // Offers refused back to the client.
    let bad = op(0, FILE_OFFER, &offer_body(3, "../a", 1));
    let big = op(0, FILE_OFFER, &offer_body(5, "a.txt", MAX_FILE_BYTES + 1));
    let a = run(1, &[&[bad, big]]);
    only(&a, true, 3, BAD_NAME);
    only(&a, true, 5, TOO_LARGE);
    only(&run(0, &[&up]), true, 1, DENIED);
    // A client accept of a second live offer while the first downloads: `busy` to both sides.
    let accepts = [
        op(0, FILE_ACCEPT, &accept(2)),
        op(0, FILE_ACCEPT, &accept(4)),
    ];
    both(&run(1, &[&offers, &accepts]), 4, BUSY);
    // The agent withdraws one offer, then cancels the other's download.
    let a = run(
        1,
        &[
            &offers,
            &[op(1, FILE_CANCEL, &cancel(4, CANCELLED))],
            &[op(0, FILE_ACCEPT, &accept(2))],
            &[op(1, FILE_CANCEL, &cancel(2, CANCELLED))],
        ],
    );
    only(&a, true, 4, CANCELLED);
    only(&a, true, 2, CANCELLED);
    // An upload and a download stall: one tick, then 60 s, then a tick that cancels both.
    let mut wait = op(3, FILE_OFFER, &[]);
    *wait.last_mut().unwrap() = 240;
    let tick = op(3, FILE_OFFER, &[]);
    let a = run(1, &[&up, &offers[..1], &accepts[..1], &[wait, tick]]);
    both(&a, 1, TIMEOUT);
    both(&a, 2, TIMEOUT);
    // After a detach the ids are free again: the offers are forwarded, the upload refused.
    let detach = op(4, FILE_OFFER, &[]);
    let refuse = op(1, FILE_CANCEL, &cancel(1, EXISTS));
    let a = run(
        1,
        &[
            &up[..1],
            &offers[..1],
            &[detach],
            &up[..1],
            &offers[..1],
            &[refuse],
        ],
    );
    let n = |to_agent: bool| {
        let o = |a: &&Action| match a {
            Action::ToAgent(FILE_OFFER, _) => to_agent,
            Action::ToClient(FILE_OFFER, _) => !to_agent,
            _ => false,
        };
        a.iter().filter(o).count()
    };
    assert_eq!((n(true), n(false)), (2, 2), "{a:?}");
    only(&a, true, 1, EXISTS);
}

#[test]
fn control_bodies_call_every_control_type() {
    let me = include_str!("../fuzzing.rs");
    let missing: Vec<&str> = [
        include_str!("../control.rs"),
        include_str!("../file.rs"),
        include_str!("../audio.rs"),
    ]
    .iter()
    .flat_map(|src| src.lines())
    .filter_map(|l| l.strip_prefix("impl Control for "))
    .map(|l| l.split([' ', '{']).next().unwrap())
    .filter(|t| !me.contains(&format!("control_fixed_point::<{t}>(data)")))
    .collect();
    assert!(
        missing.is_empty(),
        "control_bodies doesn't call {missing:?}"
    );
}

#[test]
fn control_bodies_reach_ctl_fixed_points() {
    // ctl.rs's golden vectors: status request, and the error response.
    let req = decode_hex("a1 62 6f 70 66 73 74 61 74 75 73");
    assert!(Request::decode(&req).is_ok());
    control_bodies(&req);
    let resp = decode_hex(
        "a2 62 6f 70 65 65 72 72 6f 72 67 6d 65 73 73 61 67 65 6f \
         6e 6f 20 73 75 63 68 20 73 65 73 73 69 6f 6e",
    );
    assert!(Response::decode(&resp).is_ok());
    control_bodies(&resp);
}

fn body_vector(name: &str) -> Vec<u8> {
    decode_hex(
        &fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/vectors/{name}.hex")),
        )
        .unwrap(),
    )
}

#[test]
fn binary_bodies_reach_every_fixed_point_path() {
    use crate::{input, media, tiles};
    let v = body_vector("body_key");
    assert!(input::Key::decode(&v).is_ok());
    binary_bodies(&v);
    let v = body_vector("body_pointer_move");
    assert!(input::PointerMove::decode(&v).is_ok());
    binary_bodies(&v);
    let v = body_vector("body_pointer_button");
    assert!(input::PointerButton::decode(&v).is_ok());
    binary_bodies(&v);
    let v = body_vector("body_wheel");
    assert!(input::Wheel::decode(&v).is_ok());
    binary_bodies(&v);
    let v = body_vector("body_touch");
    assert!(input::Touch::decode(&v).is_ok());
    binary_bodies(&v);
    let v = body_vector("body_video_frame");
    assert!(media::VideoFrame::decode(&v).is_ok());
    binary_bodies(&v);
    let v = body_vector("body_frame_ack");
    assert!(media::FrameAck::decode(&v).is_ok());
    binary_bodies(&v);
    let v = body_vector("body_keyframe_request");
    assert!(crate::local_channel::LocalKeyframeRequest::decode(&v).is_ok());
    binary_bodies(&v);
    let v = body_vector("body_backpressure");
    assert!(crate::local_channel::Backpressure::decode(&v).is_ok());
    binary_bodies(&v);
    let v = body_vector("body_tile");
    assert!(tiles::Tile::decode(&v).is_ok());
    binary_bodies(&v);
    let v = body_vector("body_audio");
    assert!(crate::audio::Audio::decode(&v).is_ok());
    binary_bodies(&v);
}

#[test]
fn local_bodies_reach_every_fixed_point_path() {
    use crate::local_channel::{
        Ack, CaptureReason, CaptureState, ClientAlive, LayoutReport, Ready, ReportedMonitor, Start,
        Started,
    };
    use crate::media::Codec;
    for base in [None, Some(4096)] {
        let start = Start {
            epoch: 1,
            codec: Codec::H264,
            max_bitrate_bps: 8_000_000,
            max_fps: 60,
            frame_seq_base: base,
            tile_seq_base: base,
            files: None,
        }
        .encode();
        assert!(Start::decode(&start).is_ok());
        local_bodies(&start);
    }
    for s in [
        CaptureState::Ok,
        CaptureState::Waiting(CaptureReason::Limit),
    ] {
        assert!(CaptureState::decode(&s.encode()).is_ok());
        local_bodies(&s.encode());
    }
    assert!(ClientAlive::decode(&[]).is_ok());
    local_bodies(&[]);
    let ready = Ready {
        protocol_version: 1,
        codecs: vec![Codec::H264],
        audio: vec![],
    }
    .encode();
    assert!(Ready::decode(&ready).is_ok());
    local_bodies(&ready);
    let started = Started { epoch: 1 }.encode();
    assert!(Started::decode(&started).is_ok());
    local_bodies(&started);
    let monitors = vec![ReportedMonitor {
        id: 0,
        w: 1920,
        h: 1080,
        scale: 1.0,
        x: -5,
        y: 0,
    }];
    let layout = LayoutReport { monitors }.encode();
    assert!(LayoutReport::decode(&layout).is_ok());
    local_bodies(&layout);
    let ack = Ack {
        frame_seq: 1,
        client_decoded_us: 2,
        jdvd_recv_us: 3,
    }
    .encode();
    assert!(Ack::decode(&ack).is_ok());
    local_bodies(&ack);
}

/// smoke.sh's `stream_framer)` seeds, one a case of `stream_framing.json`: the flags byte,
/// the first chunk's length less one (mod 64), then the chunks; each gives the case's result.
#[test]
fn stream_framer_seeds_give_the_shared_vectors() {
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    let v = include_str!("../../tests/vectors/stream_framing.json");
    let v: serde_json::Value = serde_json::from_str(v).unwrap();
    let b64 = |s: &serde_json::Value| B64.decode(s.as_str().unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 12);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let chunks: Vec<Vec<u8>> = c["chunks"].as_array().unwrap().iter().map(b64).collect();
        let flags = u8::from(c["dir"] == "server_to_client")
            | u8::from(c["mode"] == "bulk") << 1
            | u8::from(c["pre_auth"] == true) << 2;
        let seed = [
            vec![flags, ((chunks[0].len() + 63) % 64) as u8],
            chunks.concat(),
        ]
        .concat();
        stream_framer(&seed);
        let recv = if flags & 1 == 0 {
            FrameDir::ClientToServer
        } else {
            FrameDir::ServerToClient
        };
        let mode = if flags & 2 == 0 {
            StreamMode::Live
        } else {
            StreamMode::Bulk
        };
        let pre_auth = flags & 4 != 0;
        let mut f = StreamFramer::new(recv, mode, pre_auth);
        let chunk = usize::from(seed[1] % 64) + 1;
        let (out, err) = feed_framer(&mut f, recv, pre_auth, &seed[2..], chunk);
        let want: Vec<(Vec<u8>, bool)> = c["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| (b64(&m["bytes"]), m["known"].as_bool().unwrap()))
            .collect();
        assert_eq!(out, want, "{name}");
        let err = err.map(|e| format!("{e:?}"));
        assert_eq!(err.as_deref(), c["error"].as_str(), "{name}");
    }
}

#[test]
fn targets_match_fuzz_crate_bins() {
    let toml =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/Cargo.toml")).unwrap();
    let mut bins = Vec::new();
    let mut in_bin = false;
    for line in toml.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
        } else if in_bin && line.starts_with("name") {
            bins.push(line.split('"').nth(1).unwrap().to_string());
        }
    }
    let names: Vec<String> = TARGETS.iter().map(|(n, _)| n.to_string()).collect();
    assert_eq!(names, bins);
}
