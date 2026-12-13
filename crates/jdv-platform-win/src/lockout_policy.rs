//! The failure budget's arithmetic (ADR-001 A2 decision 2).
//!
//! No OS call and no clock: every time is the caller's `now`. [`Counter`] turns the host's lockout policy, read
//! with `NetUserModalsGet` (level 3) by the caller, into the budget for one account. jdvd's failure budget counts
//! each key's failures against it.

use std::time::Duration;

/// The default fixed budget, for a name that is not local when the host has no threshold, or for any name when the
/// policy cannot be read: 2 failures in 15 minutes. A configuration value replaces it ([`Counter::with_fixed`]).
pub const FIXED: (u32, Duration) = (2, Duration::from_secs(15 * 60));

/// The host's lockout policy as the caller read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// The lockout threshold and its observation window. A threshold of 0 is Windows' "never lock out".
    Host { threshold: u32, window: Duration },
    /// No threshold: no budget for a local name.
    None,
    /// The policy could not be read: the fixed budget.
    Unreadable,
}

/// The budget for one host's policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counter {
    policy: Policy,
    fixed: (u32, Duration),
}

impl Counter {
    /// The budget for `policy`, with [`FIXED`] as the fixed budget.
    pub fn new(policy: Policy) -> Self {
        Self::with_fixed(policy, FIXED)
    }

    /// The budget for `policy`, with `fixed` (failures, window) in [`FIXED`]'s place: the configuration value.
    pub fn with_fixed(policy: Policy, fixed: (u32, Duration)) -> Self {
        Self { policy, fixed }
    }

    /// The fixed budget this counter was made with.
    pub fn fixed(&self) -> (u32, Duration) {
        self.fixed
    }

    /// The budget for an account: the failures allowed and the window they are counted over, or `None` for no
    /// budget. A `local` name (`u`, `.\u`, `HOST\u`) gets the host's threshold less one over the host's window (0
    /// at threshold 1, so never any room). Any other name (`u@suffix`, another `X\u`) can reach the local `u`
    /// or a domain's account, so it gets the stricter of both: min(threshold less one, the fixed count)
    /// over max(the window, the fixed window), or the fixed budget with no threshold. Any name gets the fixed
    /// budget when the policy is unreadable.
    pub fn limit(&self, local: bool) -> Option<(u32, Duration)> {
        let (count, span) = self.fixed;
        match self.policy {
            Policy::Host { threshold: 0, .. } | Policy::None if local => None,
            Policy::Host { threshold: 0, .. } | Policy::None | Policy::Unreadable => {
                Some(self.fixed)
            }
            Policy::Host { threshold, window } if local => Some((threshold - 1, window)),
            Policy::Host { threshold, window } => {
                Some(((threshold - 1).min(count), window.max(span)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    fn host(threshold: u32, minutes: u32) -> Counter {
        Counter::new(Policy::Host {
            threshold,
            window: MIN * minutes,
        })
    }

    /// A name that is not local gets the stricter of the host's limit and the fixed one.
    #[test]
    fn a_non_local_name_gets_the_stricter_of_both_limits() {
        for (counter, limit) in [
            (host(10, 10), (2, MIN * 15)),
            (host(3, 30), (2, MIN * 30)),
            (host(2, 5), (1, MIN * 15)),
            (host(1, 5), (0, MIN * 15)),
            (host(0, 10), (2, MIN * 15)),
            (Counter::new(Policy::None), (2, MIN * 15)),
            (Counter::new(Policy::Unreadable), (2, MIN * 15)),
        ] {
            assert_eq!(counter.limit(false), Some(limit), "{counter:?}");
        }
    }

    #[test]
    fn a_configured_fixed_budget_replaces_two_in_15() {
        let fixed = (5, MIN * 60);
        let unreadable = Counter::with_fixed(Policy::Unreadable, fixed);
        assert_eq!(unreadable.fixed(), fixed);
        assert_eq!(unreadable.limit(true), Some(fixed));
        let none = Counter::with_fixed(Policy::None, fixed);
        assert_eq!((none.limit(true), none.limit(false)), (None, Some(fixed)));
        let host = Counter::with_fixed(host(10, 10).policy, fixed);
        assert_eq!(host.limit(false), Some((5, MIN * 60)));
        assert_eq!(host.limit(true), Some((9, MIN * 10)));
    }
}
