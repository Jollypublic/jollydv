//! The held set. No OS call.
//!
//! `SendInput` does not reset key state: a key or button the injector pressed stays
//! down on the host until the injector releases it. [`Held`] records what is down through the
//! injector so that detach, supersede, `pause`, a change of input desktop, end-of-file on the
//! channel and agent start can release all of it with [`Held::release_all`].

use super::scancode::{InjectedKey, lookup};

/// One key or pointer button, as the injector sends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Input {
    Key(InjectedKey),
    /// A protocol button (0 primary, 1 middle, 2 secondary, 3 and up extra).
    Button(u8),
}

/// A release to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Up(pub Input);

/// When releases go out around a switch of the input desktop: before it, after it, or
/// both. Which order leaves no key down is what probe check `key-desktop-switch` shows.
// gate: PA-92
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Order {
    Before,
    After,
    #[default]
    Both,
}

/// The modifiers, the Windows keys among them; released after every other key.
const MODIFIERS: [&str; 8] = [
    "ControlLeft",
    "ControlRight",
    "ShiftLeft",
    "ShiftRight",
    "AltLeft",
    "AltRight",
    "MetaLeft",
    "MetaRight",
];

fn is_modifier(input: Input) -> bool {
    match input {
        Input::Key(key) => MODIFIERS.iter().any(|code| lookup(code) == Some(key)),
        Input::Button(_) => false,
    }
}

/// The keys and buttons down through the injector, in the order they went down.
#[derive(Debug, Default)]
pub struct Held {
    down: Vec<Input>,
    unmatched: u64,
}

impl Held {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a press. A second press of a held key (a repeat) is not a second entry.
    pub fn down(&mut self, input: Input) {
        if !self.down.contains(&input) {
            self.down.push(input);
        }
    }

    /// Records a release and returns it to send. A release of something not held is still
    /// sent, and counted in [`Held::unmatched`].
    pub fn up(&mut self, input: Input) -> Up {
        match self.down.iter().position(|&i| i == input) {
            Some(at) => {
                self.down.remove(at);
            }
            None => self.unmatched += 1,
        }
        Up(input)
    }

    /// The releases seen for something that was not held.
    pub fn unmatched(&self) -> u64 {
        self.unmatched
    }

    pub fn is_empty(&self) -> bool {
        self.down.is_empty()
    }

    /// One release per held key and button, the modifiers last, and empties the set.
    pub fn release_all(&mut self) -> Vec<Up> {
        let (modifiers, others): (Vec<Input>, Vec<Input>) =
            self.down.drain(..).partition(|&i| is_modifier(i));
        others.into_iter().chain(modifiers).map(Up).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: &str) -> Input {
        Input::Key(lookup(code).unwrap())
    }

    #[test]
    fn release_all_releases_every_held_key_once() {
        let mut held = Held::new();
        for code in ["KeyA", "Enter", "ArrowUp", "Pause"] {
            held.down(key(code));
        }
        let ups = held.release_all();
        assert_eq!(ups.len(), 4);
        for code in ["KeyA", "Enter", "ArrowUp", "Pause"] {
            assert_eq!(ups.iter().filter(|u| u.0 == key(code)).count(), 1, "{code}");
        }
    }

    #[test]
    fn modifiers_are_released_last() {
        let mut held = Held::new();
        for code in [
            "MetaLeft",
            "ControlLeft",
            "KeyL",
            "ShiftRight",
            "F4",
            "AltRight",
        ] {
            held.down(key(code));
        }
        held.down(Input::Button(0));
        held.down(key("MetaRight"));
        let ups = held.release_all();
        assert_eq!(ups.len(), 8);
        let first_modifier = ups.iter().position(|u| is_modifier(u.0)).unwrap();
        assert_eq!(first_modifier, 3, "{ups:?}");
        assert!(ups[first_modifier..].iter().all(|u| is_modifier(u.0)));
        // The Windows keys are among the modifiers, so last too.
        for code in ["MetaLeft", "MetaRight"] {
            let at = ups.iter().position(|u| u.0 == key(code)).unwrap();
            assert!(at >= first_modifier, "{code}");
        }
    }

    #[test]
    fn a_repeat_down_does_not_add_an_entry() {
        let mut held = Held::new();
        for _ in 0..5 {
            held.down(key("KeyQ"));
        }
        held.down(Input::Button(2));
        held.down(Input::Button(2));
        assert_eq!(held.release_all(), [Up(key("KeyQ")), Up(Input::Button(2))]);
    }

    #[test]
    fn an_unmatched_up_is_still_sent() {
        let mut held = Held::new();
        held.down(key("KeyA"));
        assert_eq!(held.up(key("KeyB")), Up(key("KeyB")));
        assert_eq!(held.up(Input::Button(1)), Up(Input::Button(1)));
        assert_eq!(held.unmatched(), 2);
        assert_eq!(held.up(key("KeyA")), Up(key("KeyA")));
        assert_eq!(held.unmatched(), 2);
        assert_eq!(held.up(key("KeyA")), Up(key("KeyA")));
        assert_eq!(held.unmatched(), 3);
        assert!(held.is_empty());
    }

    #[test]
    fn buttons_are_released_too() {
        let mut held = Held::new();
        held.down(Input::Button(0));
        held.down(Input::Button(4));
        held.down(key("ShiftLeft"));
        held.up(Input::Button(4));
        assert_eq!(
            held.release_all(),
            [Up(Input::Button(0)), Up(key("ShiftLeft"))]
        );
    }

    #[test]
    fn the_set_is_empty_after_release_all() {
        let mut held = Held::new();
        held.down(key("KeyZ"));
        held.down(key("AltLeft"));
        held.down(Input::Button(1));
        assert_eq!(held.release_all().len(), 3);
        assert!(held.is_empty());
        assert!(held.release_all().is_empty());
        // A key held before the release goes down as new afterwards.
        held.down(key("KeyZ"));
        assert_eq!(held.release_all(), [Up(key("KeyZ"))]);
        assert_eq!(held.unmatched(), 0);
    }

    #[test]
    fn the_order_defaults_to_both() {
        assert_eq!(Order::default(), Order::Both);
    }
}
