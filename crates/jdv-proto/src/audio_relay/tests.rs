use super::*;
use crate::audio::{AUDIO_HEADER, CODEC_OPUS};
use proptest::prelude::*;

fn body(seq: u64, flags: u8) -> Vec<u8> {
    let mut b = Vec::with_capacity(AUDIO_HEADER + 3);
    b.extend_from_slice(&seq.to_le_bytes());
    b.extend_from_slice(&1_000u64.to_le_bytes());
    b.push(CODEC_OPUS);
    b.push(flags);
    b.extend_from_slice(&[1, 2, 3]);
    b
}

/// Enabled, an agent that can, an open epoch and the wish on.
fn on() -> AudioRelay {
    let mut r = AudioRelay::new(true);
    r.set_agent(true);
    r.on_start();
    assert_eq!(r.client_request(true), Some(true));
    r
}

#[test]
fn off_at_every_start() {
    let mut r = on();
    r.on_start();
    assert_eq!(r.agent_audio(&body(1, 0), 0), AudioVerdict::Drop);
    assert_eq!(r.client_request(true), Some(true));
    r.on_pause();
    r.on_start();
    assert_eq!(r.agent_audio(&body(2, 0), 0), AudioVerdict::Drop);
    assert_eq!(r.client_request(false), None);
    assert_eq!(r.client_request(true), Some(true));
}

#[test]
fn a_request_forwards_once() {
    let mut r = AudioRelay::new(true);
    r.set_agent(true);
    r.on_start();
    assert_eq!(r.client_request(true), Some(true));
    assert_eq!(r.client_request(true), None);
    assert_eq!(r.client_request(false), Some(false));
    assert_eq!(r.client_request(false), None);
}

#[test]
fn a_request_outside_an_epoch_is_ignored() {
    let mut r = AudioRelay::new(true);
    r.set_agent(true);
    assert_eq!(r.client_request(true), None);
    r.on_start();
    r.on_pause();
    assert_eq!(r.client_request(true), None);
    assert_eq!(r.agent_audio(&body(1, 0), 0), AudioVerdict::Drop);
}

#[test]
fn an_agent_that_cannot_gets_no_audio_on() {
    let mut r = AudioRelay::new(true);
    r.set_agent(false);
    r.on_start();
    assert_eq!(r.client_request(true), None);
    assert_eq!(r.client_request(false), None);
    assert_eq!(r.client_request(true), None);
    assert_eq!(r.agent_audio(&body(1, 0), 0), AudioVerdict::Drop);
}

#[test]
fn packets_forward_only_while_on() {
    let mut r = AudioRelay::new(true);
    r.set_agent(true);
    assert_eq!(r.agent_audio(&body(1, 0), 0), AudioVerdict::Drop);
    r.on_start();
    assert_eq!(r.agent_audio(&body(2, 0), 0), AudioVerdict::Drop);
    r.client_request(true);
    assert_eq!(
        r.agent_audio(&body(3, 1), 0),
        AudioVerdict::Forward(body(3, 1))
    );
    r.client_request(false);
    assert_eq!(r.agent_audio(&body(4, 0), 0), AudioVerdict::Drop);
    r.client_request(true);
    assert_eq!(
        r.agent_audio(&body(5, 0), 0),
        AudioVerdict::Forward(body(5, 0))
    );
    r.on_pause();
    assert_eq!(r.agent_audio(&body(6, 0), 0), AudioVerdict::Drop);
    assert_eq!(r.take_dropped(), 0);
}

#[test]
fn forward_clears_the_reserved_flag_bits() {
    let mut r = on();
    assert_eq!(
        r.agent_audio(&body(1, 0xFF), 0),
        AudioVerdict::Forward(body(1, 1))
    );
}

#[test]
fn a_refused_body_is_fatal() {
    let mut r = AudioRelay::new(false);
    assert_eq!(r.agent_audio(&[], 0), AudioVerdict::Fatal("audio"));
    let mut b = body(1, 0);
    b[16] = 2;
    assert_eq!(r.agent_audio(&b, 0), AudioVerdict::Fatal("audio"));
    assert_eq!(
        r.agent_audio(&body(1, 0)[..AUDIO_HEADER], 0),
        AudioVerdict::Fatal("audio")
    );
}

#[test]
fn an_equal_or_lower_seq_is_fatal_even_while_off() {
    let mut r = AudioRelay::new(true);
    r.set_agent(true);
    assert_eq!(r.agent_audio(&body(5, 0), 0), AudioVerdict::Drop);
    assert_eq!(
        r.agent_audio(&body(5, 0), 0),
        AudioVerdict::Fatal("audio_seq")
    );
    assert_eq!(
        r.agent_audio(&body(4, 0), 0),
        AudioVerdict::Fatal("audio_seq")
    );
    // Kept across epochs.
    r.on_start();
    r.client_request(true);
    assert_eq!(
        r.agent_audio(&body(3, 0), 0),
        AudioVerdict::Fatal("audio_seq")
    );
    assert_eq!(
        r.agent_audio(&body(9, 0), 0),
        AudioVerdict::Forward(body(9, 0))
    );
    r.on_pause();
    assert_eq!(
        r.agent_audio(&body(9, 0), 0),
        AudioVerdict::Fatal("audio_seq")
    );
    let mut d = AudioRelay::new(false);
    assert_eq!(d.agent_audio(&body(0, 0), 0), AudioVerdict::Drop);
    assert_eq!(
        d.agent_audio(&body(0, 0), 0),
        AudioVerdict::Fatal("audio_seq")
    );
}

#[test]
fn the_101st_packet_in_a_second_drops() {
    let mut r = on();
    let t0 = 5_000_000;
    for i in 0..AUDIO_PER_SECOND as u64 {
        assert!(matches!(
            r.agent_audio(&body(i + 1, 0), t0 + i * 9_000),
            AudioVerdict::Forward(_)
        ));
    }
    assert_eq!(
        r.agent_audio(&body(101, 0), t0 + 999_999),
        AudioVerdict::Drop
    );
    assert_eq!(
        r.agent_audio(&body(102, 0), t0 + 999_999),
        AudioVerdict::Drop
    );
    assert_eq!(r.take_dropped(), 2);
    assert_eq!(r.take_dropped(), 0);
    assert_eq!(
        r.agent_audio(&body(103, 0), t0 + SECOND_US),
        AudioVerdict::Forward(body(103, 0))
    );
}

#[test]
fn disabled_never_forwards_and_never_returns_a_request() {
    let mut r = AudioRelay::new(false);
    r.set_agent(true);
    r.on_start();
    assert_eq!(r.client_request(true), None);
    assert_eq!(r.client_request(false), None);
    assert_eq!(r.client_request(true), None);
    for i in 1..=200 {
        assert_eq!(r.agent_audio(&body(i, 0), 0), AudioVerdict::Drop);
    }
    assert_eq!(r.take_dropped(), 0);
}

#[test]
fn stat_for_each_state() {
    let mut r = AudioRelay::new(true);
    r.set_agent(true);
    r.on_start();
    assert_eq!(r.stat(), AudioStat::Off);
    assert_eq!(
        r.agent_state(&[1], 0),
        StateVerdict::Forward(AudioState::Capturing)
    );
    assert_eq!(r.stat(), AudioStat::Off);
    r.client_request(true);
    assert_eq!(r.stat(), AudioStat::On);
    assert_eq!(
        r.agent_state(&[0], 1),
        StateVerdict::Forward(AudioState::NoSource)
    );
    assert_eq!(r.stat(), AudioStat::None);
    assert_eq!(
        r.agent_state(&[2], 2),
        StateVerdict::Forward(AudioState::Shed)
    );
    assert_eq!(r.stat(), AudioStat::Shed);
    assert_eq!(
        r.agent_state(&[1], 3),
        StateVerdict::Forward(AudioState::Capturing)
    );
    assert_eq!(r.stat(), AudioStat::On);
    r.client_request(false);
    assert_eq!(r.stat(), AudioStat::Off);
    r.client_request(true);
    r.on_pause();
    assert_eq!(r.stat(), AudioStat::Off);
}

#[test]
fn an_agent_that_cannot_is_none_without_a_report() {
    let mut r = AudioRelay::new(true);
    r.set_agent(false);
    r.on_start();
    assert_eq!(r.stat(), AudioStat::Off);
    assert_eq!(r.client_request(true), None);
    assert_eq!(r.stat(), AudioStat::None);
    r.agent_state(&[1], 0);
    assert_eq!(r.stat(), AudioStat::None);
}

#[test]
fn the_11th_state_in_a_second_drops() {
    let mut r = on();
    let t0 = 7_000_000;
    for i in 0..STATE_PER_SECOND as u64 - 1 {
        assert_eq!(
            r.agent_state(&[1], t0 + i),
            StateVerdict::Forward(AudioState::Capturing)
        );
    }
    assert_eq!(
        r.agent_state(&[2], t0 + 500_000),
        StateVerdict::Forward(AudioState::Shed)
    );
    assert_eq!(r.agent_state(&[0], t0 + 999_999), StateVerdict::Drop);
    assert_eq!(r.stat(), AudioStat::Shed);
    // Not counted: `audio_drops` counts `audio` packets alone.
    for i in 1..=AUDIO_PER_SECOND as u64 + 1 {
        r.agent_audio(&body(i, 0), t0);
    }
    assert_eq!(r.take_dropped(), 1);
    assert_eq!(
        r.agent_state(&[0], t0 + SECOND_US),
        StateVerdict::Forward(AudioState::NoSource)
    );
    assert_eq!(r.stat(), AudioStat::None);
}

/// Drops `n` `audio` packets at `now_us` past the rate, from `seq` on; returns the next seq.
fn drop_n(r: &mut AudioRelay, seq: u64, n: u64, now_us: u64) -> u64 {
    for i in 0..AUDIO_PER_SECOND as u64 + n {
        let out = r.agent_audio(&body(seq + i, 0), now_us);
        assert_eq!(
            matches!(out, AudioVerdict::Drop),
            i >= AUDIO_PER_SECOND as u64
        );
    }
    seq + AUDIO_PER_SECOND as u64 + n
}

#[test]
fn drop_line_at_most_once_a_minute() {
    let mut r = on();
    assert_eq!(r.drop_line(0), None);
    let t0 = 1_000_000;
    let seq = drop_n(&mut r, 1, 3, t0);
    assert_eq!(r.drop_line(t0), Some(3));
    assert_eq!(r.drop_line(t0), None);
    // Drops in each of the next 59 seconds: no line until 60 s have passed.
    let mut seq = seq;
    for s in 1..60 {
        seq = drop_n(&mut r, seq, 2, t0 + s * SECOND_US);
        assert_eq!(r.drop_line(t0 + s * SECOND_US), None);
    }
    assert_eq!(r.drop_line(t0 + LINE_EVERY_US - 1), None);
    assert_eq!(r.drop_line(t0 + LINE_EVERY_US), Some(59 * 2));
    assert_eq!(r.drop_line(t0 + 2 * LINE_EVERY_US), None);
    // `audio_drops` keeps its own count.
    assert_eq!(r.take_dropped(), 3 + 59 * 2);
}

#[test]
fn state_drops_are_not_in_the_drop_line() {
    let mut r = on();
    for i in 0..3 * STATE_PER_SECOND as u64 {
        r.agent_state(&[1], i);
    }
    assert_eq!(r.drop_line(0), None);
    assert_eq!(r.drop_line(LINE_EVERY_US), None);
    assert_eq!(r.take_dropped(), 0);
}

#[test]
fn early_packets_take_no_place_in_the_rate() {
    let mut r = on();
    let t0 = 3_000_000;
    for i in 0..200 {
        assert_eq!(r.agent_audio_early(&body(i + 1, 0)), AudioVerdict::Drop);
    }
    for i in 0..AUDIO_PER_SECOND as u64 {
        assert_eq!(
            r.agent_audio(&body(201 + i, 0), t0 + i),
            AudioVerdict::Forward(body(201 + i, 0))
        );
    }
    assert_eq!(r.take_dropped(), 0);
    assert_eq!(r.drop_line(t0), None);
}

#[test]
fn an_early_packet_gets_a4s_checks() {
    let mut r = on();
    assert_eq!(r.agent_audio_early(&body(5, 0)), AudioVerdict::Drop);
    assert_eq!(
        r.agent_audio_early(&body(5, 0)),
        AudioVerdict::Fatal("audio_seq")
    );
    assert_eq!(
        r.agent_audio_early(&body(4, 0)),
        AudioVerdict::Fatal("audio_seq")
    );
    assert_eq!(r.agent_audio_early(&[]), AudioVerdict::Fatal("audio"));
    // `last_seq` is kept: the early 5 stays seen.
    assert_eq!(
        r.agent_audio(&body(5, 0), 0),
        AudioVerdict::Fatal("audio_seq")
    );
    assert_eq!(
        r.agent_audio(&body(6, 0), 0),
        AudioVerdict::Forward(body(6, 0))
    );
    assert_eq!(
        r.agent_audio_early(&body(6, 0)),
        AudioVerdict::Fatal("audio_seq")
    );
}

#[test]
fn a_bad_state_is_fatal() {
    let mut r = on();
    assert_eq!(r.agent_state(&[3], 0), StateVerdict::Fatal("audio_state"));
    assert_eq!(r.agent_state(&[], 0), StateVerdict::Fatal("audio_state"));
    assert_eq!(
        r.agent_state(&[1, 0], 0),
        StateVerdict::Fatal("audio_state")
    );
    assert_eq!(r.stat(), AudioStat::On);
    // Fatal even past the rate.
    for _ in 0..20 {
        r.agent_state(&[1], 0);
    }
    assert_eq!(r.agent_state(&[3], 0), StateVerdict::Fatal("audio_state"));
}

#[test]
fn a_start_forgets_the_report() {
    let mut r = on();
    r.agent_state(&[2], 0);
    assert_eq!(r.stat(), AudioStat::Shed);
    r.on_start();
    r.client_request(true);
    assert_eq!(r.stat(), AudioStat::On);
    r.agent_state(&[0], 1);
    assert_eq!(r.stat(), AudioStat::None);
    r.on_pause();
    r.on_start();
    r.client_request(true);
    assert_eq!(r.stat(), AudioStat::On);
}

#[derive(Debug, Clone)]
enum Event {
    Agent(bool),
    Start,
    Pause,
    Request(bool),
    Audio { body: Vec<u8>, dt: u64 },
    State { body: Vec<u8>, dt: u64 },
}

fn audio_body() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..1400),
        (
            0u64..64,
            any::<u8>(),
            0usize..1300,
            prop_oneof![Just(1u8), any::<u8>()]
        )
            .prop_map(|(seq, flags, n, codec)| {
                let mut b = body(seq, flags);
                b[16] = codec;
                b.truncate(AUDIO_HEADER);
                b.resize(AUDIO_HEADER + n, 7);
                b
            }),
    ]
}

fn event() -> impl Strategy<Value = Event> {
    prop_oneof![
        any::<bool>().prop_map(Event::Agent),
        Just(Event::Start),
        Just(Event::Pause),
        any::<bool>().prop_map(Event::Request),
        (audio_body(), 0u64..30_000).prop_map(|(body, dt)| Event::Audio { body, dt }),
        (
            prop_oneof![
                (0u8..4).prop_map(|s| vec![s]),
                proptest::collection::vec(any::<u8>(), 0..3)
            ],
            0u64..200_000
        )
            .prop_map(|(body, dt)| Event::State { body, dt }),
    ]
}

proptest! {
    #[test]
    fn never_panics_and_never_forwards_while_off(
        enabled in any::<bool>(),
        events in proptest::collection::vec(event(), 0..300),
    ) {
        let mut r = AudioRelay::new(enabled);
        let (mut can, mut epoch, mut wish, mut now) = (false, false, false, 0u64);
        for e in events {
            match e {
                Event::Agent(c) => { r.set_agent(c); can = c; }
                Event::Start => { r.on_start(); epoch = true; wish = false; }
                Event::Pause => { r.on_pause(); epoch = false; wish = false; }
                Event::Request(on) => {
                    let out = r.client_request(on);
                    if out.is_some() {
                        prop_assert!(enabled && epoch && can && wish != on);
                        prop_assert_eq!(out, Some(on));
                    }
                    if enabled && epoch { wish = on; }
                }
                Event::Audio { body, dt } => {
                    now += dt;
                    if let AudioVerdict::Forward(f) = r.agent_audio(&body, now) {
                        prop_assert!(enabled && epoch && wish && can);
                        let a = Audio::decode(&f).unwrap();
                        prop_assert_eq!(f[AUDIO_HEADER - 1] & !1, 0);
                        prop_assert_eq!(a.payload, &body[AUDIO_HEADER..]);
                    }
                }
                Event::State { body, dt } => {
                    now += dt;
                    let out = r.agent_state(&body, now);
                    prop_assert_eq!(
                        matches!(out, StateVerdict::Fatal(_)),
                        AudioState::decode(&body).is_err()
                    );
                }
            }
            let s = r.stat();
            prop_assert_eq!(s == AudioStat::Off, !wish);
            if wish && !can { prop_assert_eq!(s, AudioStat::None); }
        }
        let _ = r.take_dropped();
    }
}
