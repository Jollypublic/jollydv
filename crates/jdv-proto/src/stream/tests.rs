use super::*;
use Direction::{ClientToServer as C2S, ServerToClient as S2C};
use StreamMode::{Bulk, Live};
use base64::{Engine, engine::general_purpose::STANDARD as B64};

fn hdr(channel: u8, message_type: u16, flags: u8, length: u32) -> Vec<u8> {
    [
        &[channel][..],
        &message_type.to_le_bytes(),
        &[flags],
        &length.to_le_bytes(),
    ]
    .concat()
}

fn msg(channel: u8, message_type: u16, flags: u8, body: &[u8]) -> Vec<u8> {
    [
        hdr(channel, message_type, flags, body.len() as u32),
        body.to_vec(),
    ]
    .concat()
}

type Fed = (Vec<(Vec<u8>, bool)>, Option<HeaderError>, usize);

/// Feeds `chunks` in order; returns the whole messages (with their known flag), the
/// error if one came, and the bytes taken in all.
fn feed(f: &mut StreamFramer, chunks: &[&[u8]]) -> Fed {
    let (mut out, mut taken) = (vec![], 0);
    for c in chunks {
        let mut c = *c;
        loop {
            let n = match f.push(c) {
                Ok(n) => n,
                Err(e) => return (out, Some(e), taken),
            };
            (c, taken) = (&c[n..], taken + n);
            // No message: the chunk is used up, or the pre-auth cap holds the rest.
            let Some((h, known, body)) = f.take() else {
                break;
            };
            out.push(([&h.encode()[..], &body].concat(), known));
        }
    }
    (out, None, taken)
}

fn hello() -> Vec<u8> {
    msg(0, 0x0003, 1, &[0xA1, 0x61, b'v', 0])
}

fn key() -> Vec<u8> {
    msg(3, 0x0300, 0, &[7; 12])
}

#[test]
fn whole_and_split() {
    let (a, b) = (hello(), key());
    let all = [a.clone(), b.clone()].concat();
    let want = vec![(a, true), (b, true)];
    for i in 0..=all.len() {
        let mut f = StreamFramer::new(C2S, Live, false);
        let (out, err, taken) = feed(&mut f, &[&all[..i], &all[i..]]);
        assert_eq!((out, err), (want.clone(), None), "split at {i}");
        assert_eq!((taken, f.held()), (all.len(), 0));
    }
}

#[test]
fn live_mixes_channels_0_to_3() {
    let skip1 = msg(1, 0x01F0, 0, &[]);
    let skip2 = msg(2, 0x02F0, 0, &[]);
    let all = [key(), hello(), skip1.clone(), skip2.clone(), key()].concat();
    let (out, err, _) = feed(&mut StreamFramer::new(C2S, Live, false), &[&all]);
    assert_eq!(err, None);
    let want = vec![
        (key(), true),
        (hello(), true),
        (skip1, false),
        (skip2, false),
        (key(), true),
    ];
    assert_eq!(out, want); // server to client: the vector live_server_to_client
}

#[test]
fn live_refuses_4_5_and_16() {
    // Channel 7 sits between 6 and 8; both stay refused.
    for ch in [4, 5, 6, 8, 16, 255] {
        for d in [C2S, S2C] {
            let mut f = StreamFramer::new(d, Live, false);
            let m = msg(ch, u16::from(ch) << 8, 1, &[0xA0]);
            assert_eq!(f.push(&m), Err(HeaderError::BadChannel), "channel {ch}");
            assert_eq!(f.push(&key()), Err(HeaderError::BadChannel), "final");
        }
    }
}

#[test]
fn bulk_binds_to_4_or_5() {
    for (ch, ty) in [(4u8, 0x0400u16), (5, 0x0500)] {
        let mut f = StreamFramer::new(C2S, Bulk, false);
        assert_eq!(f.channel(), None);
        let m = msg(ch, ty, 1, &[0xA0]);
        let (out, err, _) = feed(&mut f, &[&[m.clone(), m.clone()].concat()]);
        assert_eq!((out, err), (vec![(m.clone(), true), (m, true)], None));
        assert_eq!(f.channel(), Some(ch));
    }
    for first in [hello(), key(), msg(16, 0x8000, 0, &[])] {
        let mut f = StreamFramer::new(C2S, Bulk, false);
        assert_eq!(f.push(&first), Err(HeaderError::BadChannel));
        assert_eq!(f.channel(), None);
    }
}

#[test]
fn bulk_refuses_a_second_channel() {
    let clip = msg(4, 0x0400, 1, &[0xA0]);
    for second in [msg(5, 0x0500, 1, &[0xA0]), hello()] {
        let mut f = StreamFramer::new(C2S, Bulk, false);
        let (out, err, _) = feed(&mut f, &[&clip, &second]);
        assert_eq!(out, vec![(clip.clone(), true)]);
        assert_eq!(err, Some(HeaderError::BadChannel));
        assert_eq!(f.channel(), Some(4));
    }
}

#[test]
fn oversize_refused_at_header() {
    for (d, h) in [
        (C2S, hdr(0, 0x0003, 1, 4097)),
        (C2S, hdr(3, 0x0300, 0, 65)),
        (S2C, hdr(1, 0x0100, 0, (8 << 20) + 1)),
        (S2C, hdr(7, 0x0600, 0, 1294)),
    ] {
        let mut f = StreamFramer::new(d, Live, false);
        assert_eq!(f.push(&h[..7]), Ok(7));
        assert_eq!(f.push(&[h[7], 0, 0]), Err(HeaderError::TooLarge));
        assert_eq!(f.held(), 0, "no body byte is buffered");
    }
    let mut f = StreamFramer::new(C2S, Live, false);
    assert_eq!(f.push(&hdr(0, 0x0003, 1, 4096)), Ok(8));
    let mut f = StreamFramer::new(S2C, Live, false);
    assert_eq!(f.push(&hdr(7, 0x0600, 0, 1293)), Ok(8));
}

/// An `audio` body whose payload is one byte.
fn audio() -> Vec<u8> {
    let body = crate::audio::Audio {
        audio_seq: 1,
        capture_us: 2,
        codec: crate::audio::CODEC_OPUS,
        first: true,
        payload: &[0xF8],
    };
    msg(7, 0x0600, 0, &body.encode())
}

#[test]
fn live_carries_channel_7_from_the_server() {
    let all = [audio(), layout(), audio()].concat();
    for i in 0..=all.len() {
        let mut f = StreamFramer::new(S2C, Live, false);
        let (out, err, _) = feed(&mut f, &[&all[..i], &all[i..]]);
        let want = vec![(audio(), true), (layout(), true), (audio(), true)];
        assert_eq!((out, err), (want, None), "split at {i}");
    }
    // On a bulk stream it is refused, first or after a bound channel.
    assert_eq!(
        StreamFramer::new(S2C, Bulk, false).push(&audio()),
        Err(HeaderError::BadChannel)
    );
    let clip = msg(4, 0x0400, 1, &[0xA0]);
    let (out, err, _) = feed(&mut StreamFramer::new(S2C, Bulk, false), &[&clip, &audio()]);
    assert_eq!(
        (out, err),
        (vec![(clip, true)], Some(HeaderError::BadChannel))
    );
}

fn layout() -> Vec<u8> {
    msg(0, 0x0006, 1, &[0xA0])
}

#[test]
fn client_channel_7_judged_as_the_registry_says() {
    // Channel 7 takes no client body; 0x0600 is the server's.
    for (h, e) in [
        (hdr(7, 0x0600, 0, 0), HeaderError::WrongChannelOrDir),
        (hdr(7, 0x0600, 0, 21), HeaderError::WrongChannelOrDir),
        (hdr(7, 0x06F0, 0, 1), HeaderError::TooLarge),
        (hdr(7, 0x0601, 1, 0), HeaderError::WrongChannelOrDir),
    ] {
        let mut f = StreamFramer::new(C2S, Live, false);
        assert_eq!(f.push(&h[..7]), Ok(7));
        assert_eq!(f.push(&[h[7], 0, 0]), Err(e), "{h:?}");
        assert_eq!(f.held(), 0, "no body byte is buffered");
    }
    // An unknown type of length 0 is skipped, as on any known channel.
    let skip = msg(7, 0x06F0, 0, &[]);
    let (out, err, _) = feed(&mut StreamFramer::new(C2S, Live, false), &[&skip]);
    assert_eq!((out, err), (vec![(skip, false)], None));
}

#[test]
fn pre_auth_refuses_client_channel_7_inside_64() {
    let auth = msg(0, 0x0001, 0, &[9; 32]);
    let tail = vec![0; 100];
    for h in [
        hdr(7, 0x0600, 0, 0),
        hdr(7, 0x0600, 0, 1293),
        hdr(7, 0x06F0, 0, 1),
    ] {
        // As the stream's first header, and after `auth`.
        let mut f = StreamFramer::new(C2S, Live, true);
        assert!(f.push(&[&h[..], &tail].concat()).is_err(), "{h:?} first");
        assert_eq!((f.taken, f.held()), (HEADER_LEN, 0));
        let all = [&auth[..], &h, &tail].concat();
        let mut f = StreamFramer::new(C2S, Live, true);
        assert_eq!(f.push(&all), Ok(40));
        assert!(f.take().is_some());
        assert!(f.push(&all[40..]).is_err(), "{h:?} after auth");
        assert_eq!((f.taken, f.held()), (48, 0));
        assert!(f.taken <= PRE_AUTH_BYTES);
    }
}

#[test]
fn audio_vector_cases() {
    let v = include_str!("../../tests/vectors/stream_framing.json");
    let v: serde_json::Value = serde_json::from_str(v).unwrap();
    let want = [
        ("live_audio_from_server", "server_to_client", "live", None),
        (
            "bulk_refuses_audio",
            "server_to_client",
            "bulk",
            Some("BadChannel"),
        ),
        (
            "live_refuses_client_audio",
            "client_to_server",
            "live",
            Some("WrongChannelOrDir"),
        ),
    ];
    for (name, dir, mode, error) in want {
        let c = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("no case {name}"));
        assert_eq!(
            (c["dir"].as_str(), c["mode"].as_str()),
            (Some(dir), Some(mode))
        );
        assert_eq!(c["error"].as_str(), error, "{name}");
        let chunk = B64.decode(c["chunks"][0].as_str().unwrap()).unwrap();
        assert_eq!(chunk, audio(), "{name} holds the audio message");
        let n = usize::from(error.is_none());
        assert_eq!(c["messages"].as_array().unwrap().len(), n, "{name}");
    }
}

#[test]
fn pre_auth_64() {
    let auth = msg(0, 0x0001, 0, &[9; 32]);
    assert_eq!(auth.len(), 40);
    let next = [hdr(0, 0x0003, 1, 100), vec![0; 100]].concat();
    let mut f = StreamFramer::new(C2S, Live, true);
    let all = [auth.clone(), next.clone()].concat();
    assert_eq!(f.push(&all), Ok(40));
    assert_eq!(
        f.take(),
        Some((Header::decode(&auth).unwrap(), true, vec![9; 32]))
    );
    assert_eq!(f.push(&all[40..]), Ok(24));
    assert_eq!(f.push(&all[64..]), Ok(0), "byte 65 is never taken");
    assert_eq!((f.held(), f.take()), (24, None));
    f.auth_done();
    assert_eq!(f.push(&all[64..]), Ok(all.len() - 64));
    assert_eq!(f.take().unwrap().2, vec![0; 100]);
    // A first header may declare 56, not 57.
    let mut f = StreamFramer::new(C2S, Live, true);
    assert_eq!(f.push(&hdr(0, 0x0003, 1, 56)), Ok(8));
    let mut f = StreamFramer::new(C2S, Live, true);
    assert_eq!(f.push(&hdr(0, 0x0003, 1, 57)), Err(HeaderError::TooLarge));
}

#[test]
fn unknown_type() {
    let skip = msg(0, 0x00F0, 0, b"abc");
    let all = [skip.clone(), key()].concat();
    let (out, err, _) = feed(&mut StreamFramer::new(C2S, Live, false), &[&all]);
    assert_eq!((out, err), (vec![(skip, false), (key(), true)], None));
    // Registry failures are refused at the header, as on WebSocket.
    for (m, e) in [
        (msg(0, 0x7F00, 0, &[]), HeaderError::LocalType),
        (msg(0, 0x0002, 1, &[]), HeaderError::WrongChannelOrDir),
        (msg(0, 0x0003, 0, &[]), HeaderError::FlagMismatch),
    ] {
        assert_eq!(StreamFramer::new(C2S, Live, false).push(&m), Err(e));
    }
}

#[test]
fn shared_vectors() {
    let v = include_str!("../../tests/vectors/stream_framing.json");
    let v: serde_json::Value = serde_json::from_str(v).unwrap();
    let b64 = |s: &serde_json::Value| B64.decode(s.as_str().unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 12);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let mode = if c["mode"] == "bulk" { Bulk } else { Live };
        let dir = if c["dir"] == "server_to_client" {
            S2C
        } else {
            C2S
        };
        assert!(c["mode"] == "live" || mode == Bulk, "{name}");
        assert!(c["dir"] == "client_to_server" || dir == S2C, "{name}");
        let chunks: Vec<Vec<u8>> = c["chunks"].as_array().unwrap().iter().map(b64).collect();
        let chunks: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        let mut f = StreamFramer::new(dir, mode, c["pre_auth"].as_bool().unwrap());
        let (out, err, taken) = feed(&mut f, &chunks);
        let want: Vec<(Vec<u8>, bool)> = c["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| (b64(&m["bytes"]), m["known"].as_bool().unwrap()))
            .collect();
        assert_eq!(out, want, "{name}");
        assert_eq!(
            err.map(|e| format!("{e:?}")).as_deref(),
            c["error"].as_str(),
            "{name}"
        );
        if let Some(t) = c["taken"].as_u64() {
            assert_eq!(taken as u64, t, "{name}");
        }
    }
}
