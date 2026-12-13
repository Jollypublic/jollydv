//! Input dispatch: `key`, `pointer_move`, `pointer_button` and `wheel` from
//! jdvd go to the injector on the agent's own X connection. jdvd has already validated and
//! clamped them, so a body that still fails to decode is logged and dropped, never fatal.
//! `touch` is dropped on Linux (X has no touch injection through XTest).

use jdv_proto::input::{Key, PointerButton, PointerMove, Wheel, WheelMode};

use crate::io::Message;

pub(crate) type Res = Result<(), Box<dyn std::error::Error>>;

/// What dispatch needs from jdv-input, so tests can use a fake.
pub trait Injector {
    /// False if the code is unknown.
    fn key(&mut self, code: &str, down: bool) -> Result<bool, Box<dyn std::error::Error>>;
    fn motion(&mut self, x: i16, y: i16) -> Res;
    fn button(&mut self, button: u8, down: bool) -> Res;
    fn wheel(&mut self, dx: i32, dy: i32, mode: WheelMode) -> Res;
    /// Releases every key and button the injector holds, before the agent exits and at a
    /// `pause`. One that tracks none, as X's, has nothing to do.
    fn release_all(&mut self) {}
    /// Batches not sent since the start, for the selftest's `uac`: one dropped
    /// on a desktop not followed or not reached still answers `Ok`. One that counts none has 0.
    #[cfg(any(windows, test))]
    fn unsent(&self) -> u64 {
        0
    }
    /// A `client_alive` or a relayed `ack` reached the agent.
    fn client_alive(&mut self) {}
    /// When [`Injector::repeat`] is next due, in CLOCK_MONOTONIC µs as the loop's clock reads
    /// it; `None` while no key repeats.
    fn repeat_due(&self) -> Option<u64> {
        None
    }
    /// Injects the key repeat that is due, if any.
    fn repeat(&mut self) {}
}

/// X coordinates are 16-bit; the single v0.1 monitor sits at the origin.
fn clamp(v: i32) -> i16 {
    v.clamp(i16::MIN.into(), i16::MAX.into()) as i16
}

fn inject<I: Injector + ?Sized>(inj: &mut I, m: &Message) -> Result<(), String> {
    let bad = |e| format!("bad {} body: {e:?}", m.ty.name);
    match m.ty.name {
        "key" => {
            let k = Key::decode(&m.body).map_err(bad)?;
            if !inj.key(k.code, k.pressed).map_err(|e| e.to_string())? {
                return Err(format!("unknown key code {:?}", k.code));
            }
        }
        "pointer_move" => {
            let p = PointerMove::decode(&m.body).map_err(bad)?;
            inj.motion(clamp(p.x), clamp(p.y))
                .map_err(|e| e.to_string())?;
        }
        "pointer_button" => {
            let p = PointerButton::decode(&m.body).map_err(bad)?;
            // The button's position first, so a click lands where the client says.
            inj.motion(clamp(p.x), clamp(p.y))
                .map_err(|e| e.to_string())?;
            inj.button(p.button, p.pressed).map_err(|e| e.to_string())?;
        }
        "wheel" => {
            let w = Wheel::decode(&m.body).map_err(bad)?;
            inj.wheel(w.dx, w.dy, w.mode).map_err(|e| e.to_string())?;
        }
        _ => {} // touch, and anything else, is dropped
    }
    Ok(())
}

/// Handles one input message; failures are logged to stderr and the message is dropped.
pub fn dispatch<I: Injector + ?Sized>(inj: &mut I, m: &Message) {
    if let Err(e) = inject(inj, m) {
        eprintln!("jdv-agent: input: {e}");
    }
}

/// Is this one of jdvd's input messages (the input channel)?
pub fn is_input(m: &Message) -> bool {
    m.ty.channel == jdv_proto::channel::INPUT
}

#[cfg(test)]
mod tests {
    use super::*;
    use jdv_proto::input::{Touch, TouchPhase};
    use jdv_proto::local_channel::{self, LocalDirection};

    #[derive(Default)]
    struct Fake {
        calls: Vec<String>,
    }
    impl Injector for Fake {
        fn key(&mut self, code: &str, down: bool) -> Result<bool, Box<dyn std::error::Error>> {
            self.calls.push(format!("key {code} {down}"));
            Ok(code != "Bogus")
        }
        fn motion(&mut self, x: i16, y: i16) -> Res {
            self.calls.push(format!("motion {x} {y}"));
            Ok(())
        }
        fn button(&mut self, button: u8, down: bool) -> Res {
            self.calls.push(format!("button {button} {down}"));
            Ok(())
        }
        fn wheel(&mut self, dx: i32, dy: i32, mode: WheelMode) -> Res {
            self.calls.push(format!("wheel {dx} {dy} {mode:?}"));
            Ok(())
        }
    }

    fn msg(name: &str, body: Vec<u8>) -> Message {
        let ty = local_channel::table(LocalDirection::JdvdToAgent)
            .iter()
            .find(|t| t.name == name);
        Message {
            ty: ty.unwrap(),
            body,
        }
    }

    fn run(m: Message) -> Vec<String> {
        let mut f = Fake::default();
        dispatch(&mut f, &m);
        f.calls
    }

    #[test]
    fn key_pointer_and_wheel_reach_the_injector() {
        let key = Key {
            monitor_id: 0,
            pressed: true,
            mods: 0,
            code: "KeyA",
        };
        assert_eq!(run(msg("key", key.encode().unwrap())), ["key KeyA true"]);
        let mv = PointerMove {
            monitor_id: 0,
            x: 10,
            y: -3,
        };
        assert_eq!(
            run(msg("pointer_move", mv.encode().unwrap())),
            ["motion 10 -3"]
        );
        let b = PointerButton {
            monitor_id: 0,
            button: 2,
            pressed: false,
            x: 5,
            y: 6,
        };
        let got = run(msg("pointer_button", b.encode().unwrap()));
        assert_eq!(got, ["motion 5 6", "button 2 false"]);
        let w = Wheel {
            monitor_id: 0,
            dx: 1,
            dy: -240,
            mode: WheelMode::Line,
        };
        assert_eq!(
            run(msg("wheel", w.encode().unwrap())),
            ["wheel 1 -240 Line"]
        );
    }

    #[test]
    fn touch_bad_bodies_and_unknown_codes_inject_nothing() {
        let t = Touch {
            monitor_id: 0,
            id: 1,
            phase: TouchPhase::Start,
            x: 1,
            y: 2,
        };
        assert!(run(msg("touch", t.encode().unwrap())).is_empty());
        assert!(run(msg("key", vec![1, 2, 3])).is_empty());
        assert!(run(msg("wheel", vec![])).is_empty());
        let k = Key {
            monitor_id: 0,
            pressed: true,
            mods: 0,
            code: "Bogus",
        };
        assert_eq!(run(msg("key", k.encode().unwrap())), ["key Bogus true"]);
    }

    #[test]
    fn coordinates_beyond_x_range_are_clamped() {
        let mv = PointerMove {
            monitor_id: 0,
            x: i32::MAX,
            y: i32::MIN,
        };
        let got = run(msg("pointer_move", mv.encode().unwrap()));
        assert_eq!(got, ["motion 32767 -32768"]);
    }

    #[test]
    fn only_channel_3_is_input() {
        assert!(is_input(&msg("touch", vec![])));
        assert!(!is_input(&msg("pause", vec![])));
    }
}
