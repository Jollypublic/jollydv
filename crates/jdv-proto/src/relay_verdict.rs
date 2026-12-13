//! What a relay decides for one message: forward it, drop it, or refuse it, generic over what it forwards.

/// A relay's decision for one message. A relay whose cases and payload match these uses this type; one that needs
/// fewer cases has its own `<Subject>Verdict` with the cases that apply to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayVerdict<T> {
    /// Pass the message on, as `T`.
    Forward(T),
    /// Drop the message and carry on.
    Drop,
    /// The client broke the protocol: answer `bad_message` and close its connection.
    BadMessage,
    /// The agent broke the local channel: end the agent.
    Fatal,
}

#[cfg(test)]
mod tests {
    use super::RelayVerdict::{self, BadMessage, Drop, Fatal, Forward};

    /// A relay of one byte from either side: the client's 0 is its fault and the agent's 0 is the agent's; 1 is
    /// dropped; anything else is forwarded, doubled.
    fn decide(from_client: bool, b: u8) -> RelayVerdict<u16> {
        match (from_client, b) {
            (true, 0) => BadMessage,
            (false, 0) => Fatal,
            (_, 1) => Drop,
            (_, b) => Forward(u16::from(b) * 2),
        }
    }

    #[test]
    fn the_four_cases() {
        assert_eq!(decide(true, 0), BadMessage);
        assert_eq!(decide(false, 0), Fatal);
        assert_eq!(decide(true, 1), Drop);
        assert_eq!(decide(false, 1), Drop);
        assert_eq!(decide(true, 200), Forward(400));
        let all = [Forward(1), Drop, BadMessage, Fatal];
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                assert_eq!(a == b, i == j, "{a:?} {b:?}");
            }
        }
    }
}
