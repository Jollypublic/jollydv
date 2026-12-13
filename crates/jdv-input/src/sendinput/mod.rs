//! Windows input injection. The tables and state here make no OS
//! call and build and are tested on every target; only the Win32 sender, which wraps
//! `SendInput` (user32) and turns [`record::Record`]s into `INPUT` structures, is
//! `cfg(windows)`.

pub mod held;
pub mod pointer;
pub mod record;
pub mod scancode;
#[cfg(windows)]
pub mod sender;

use std::collections::VecDeque;

use record::{Record, Sent};

/// What injects a batch of records: `sender::Win32Sender` on Windows, [`FakeSender`] on every target.
pub trait Sender {
    /// Injects `records`, in order, in one call, and judges the count ([`Sent::judge`]).
    fn send(&mut self, records: &[Record]) -> Sent;
}

/// A sender with no OS call: it records each batch it is given and answers with the next
/// of `counts`, standing in for `SendInput`'s, or the batch's size once they run out; the
/// count is judged as the Win32 sender's is.
#[derive(Debug, Default)]
pub struct FakeSender {
    /// Every batch given, in order.
    pub batches: Vec<Vec<Record>>,
    /// The counts the next batches get, in turn.
    pub counts: VecDeque<u32>,
}

impl Sender for FakeSender {
    fn send(&mut self, records: &[Record]) -> Sent {
        self.batches.push(records.to_vec());
        let asked = u32::try_from(records.len()).unwrap_or(u32::MAX);
        Sent::judge(asked, self.counts.pop_front().unwrap_or(asked))
    }
}

pub use FakeSender as Fake;

#[cfg(test)]
mod tests {
    use super::record::{MOUSEEVENTF_MOVE, Record, Sent};
    use super::{FakeSender, Sender};

    #[test]
    fn the_fake_records_each_batch() {
        let key = Record::Keyboard {
            vk: 0,
            scan: 0x1E,
            flags: 0,
        };
        let mouse = Record::Mouse {
            dx: 1,
            dy: 2,
            data: 0,
            flags: MOUSEEVENTF_MOVE,
        };
        let mut fake = FakeSender::default();
        fake.counts.push_back(1);
        assert_eq!(fake.send(&[key, mouse]), Sent::Short(1));
        assert_eq!(fake.send(&[mouse]), Sent::Sent);
        assert_eq!(fake.send(&[]), Sent::Sent);
        assert_eq!(fake.batches, vec![vec![key, mouse], vec![mouse], vec![]]);
    }
}
