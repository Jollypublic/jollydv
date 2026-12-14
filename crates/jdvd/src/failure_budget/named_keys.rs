//! The Windows sign-in's failure budget: the policy [`NamedKeys`], one count for each name, under the limit
//! `jdv_platform_win::lockout_policy::Counter` makes of the host's lockout policy.
//!
//! The table holds at most [`MAX_KEYS`] names. When it is full, names whose window has passed and that hold no
//! reservation are dropped, and a new name is then refused, whatever the policy. The trade: about 1,024 junk names'
//! failures inside one window deny every new name's sign-in until that window passes; names already in the table
//! keep their own budgets.

use std::time::{Duration, Instant};

use jdv_platform_win::lockout_policy::{Counter, FIXED, Policy};

use super::{BudgetPolicy, Count, FailureBudget};
use crate::bounded_map::{BoundedMap, Capped};
use crate::sign_in::lock;

/// The most names the table holds.
pub(crate) const MAX_KEYS: usize = 1024;

impl Capped for String {
    const CAPS: &'static [usize] = &[MAX_KEYS];

    fn class(&self) -> usize {
        0
    }
}

/// A count for each name, under the limit the host's policy gives a local name or another.
pub(crate) struct NamedKeys {
    counter: Counter,
    counts: BoundedMap<String, Count>,
}

impl NamedKeys {
    /// The budget for `policy`, with `fixed` (failures, window) as the fixed budget.
    pub(crate) fn with_fixed(policy: Policy, fixed: (u32, Duration)) -> Self {
        Self {
            counter: Counter::with_fixed(policy, fixed),
            counts: BoundedMap::default(),
        }
    }

    /// The longest window any account's limit counts over: a name idle that long may be dropped.
    fn window(&self) -> Duration {
        let window = |local| self.counter.limit(local).map_or(FIXED.1, |(_, w)| w);
        window(true).max(window(false))
    }
}

impl BudgetPolicy for NamedKeys {
    /// The name's key, and whether it names a local account.
    type Ask<'a> = (&'a str, bool);
    type Slot = String;
    /// The wait.
    type Refusal = Duration;

    fn reserve(&mut self, (key, local): (&str, bool), now: Instant) -> Result<String, Duration> {
        let (key, limit, window) = (key.to_owned(), self.counter.limit(local), self.window());
        if !self.counts.contains_key(&key) && !self.counts.has_room(&key) {
            self.counts.retain(|_, count| !count.idle(now, window));
        }
        let Some(count) = self.counts.get_or_insert(key.clone()) else {
            return Err(window);
        };
        count.room(now, limit)?;
        count.reserve();
        Ok(key)
    }

    fn count(&mut self, key: &String) -> Option<&mut Count> {
        self.counts.get_mut(key)
    }
}

impl FailureBudget<NamedKeys> {
    /// Replaces the policy (the 15-minute re-read), keeping the fixed budget and every count and reservation.
    pub(crate) fn set_policy(&self, policy: Policy) {
        let mut keys = lock(&self.0);
        keys.counter = Counter::with_fixed(policy, keys.counter.fixed());
    }
}
