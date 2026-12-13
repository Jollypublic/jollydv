use super::hashed_buckets::{HashedBuckets, LIMIT};
use super::named_keys::NamedKeys;
use super::*;
use jdv_platform_win::budget_table::{Budget, Reservation as Old, Verdict};
use jdv_platform_win::lockout_policy::Policy;

/// A seeded run of `len` steps: a check at most 4 minutes after the one before, or the settling of one of the
/// reservations in flight, never more than `in_flight` of them. Each step's name or reservation (an index taken
/// modulo their number), the time to it, and its kind (0 a check, 1 a failure, 2 a success, 3 a drop).
fn script(seed: u64, len: usize, in_flight: usize) -> Vec<(usize, Duration, u64)> {
    let mut x = seed;
    let mut next = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    let mut held = 0;
    let mut steps = Vec::with_capacity(len);
    for _ in 0..len {
        let kind = match next(4) {
            0 | 1 if held < in_flight => 0,
            _ => 1 + next(3),
        };
        let after = Duration::from_millis(next(240_000));
        held = if kind == 0 {
            held + 1
        } else {
            held.saturating_sub(1)
        };
        steps.push((next(1 << 16) as usize, after, kind));
    }
    steps
}

/// Runs `steps` over `names` names from `t0`: `check` gives a check's reservation or its wait, and `fail` and
/// `succeed` end a reservation. Each check's answer: the wait of a refusal, or `None`.
fn run<R>(
    (steps, t0, names): (&[(usize, Duration, u64)], Instant, usize),
    mut check: impl FnMut(usize, Instant) -> Result<R, Duration>,
    fail: fn(R, Instant),
    succeed: fn(R),
) -> Vec<Option<Duration>> {
    let (mut now, mut held, mut answers) = (t0, Vec::new(), Vec::new());
    for &(i, after, kind) in steps {
        match kind {
            0 => {
                now += after;
                answers.push(check(i % names, now).map(|r| held.push(r)).err());
            }
            _ if held.is_empty() => {}
            1 => fail(held.remove(i % held.len()), now),
            2 => succeed(held.remove(i % held.len())),
            _ => drop(held.remove(i % held.len())),
        }
    }
    answers
}

/// For names each in a bucket of its own, `HashedBuckets` answers every check of a scripted run of failures,
/// successes and drops as the Windows table did for those names under the same limit, while fewer reservations are
/// in flight than the limit.
#[test]
fn hashed_buckets_answer_as_the_windows_table_did_under_their_limit() {
    let new = FailureBudget::<HashedBuckets>::new().unwrap();
    let mut names: Vec<String> = Vec::new();
    for i in 0.. {
        let name = format!("n{i}");
        if names.iter().all(|n| new.index(n) != new.index(&name)) {
            names.push(name);
        }
        if names.len() == 6 {
            break;
        }
    }
    for seed in 1..=3 {
        names.iter().for_each(|n| new.clear(n));
        let was = Budget::with_fixed(Policy::Unreadable, LIMIT);
        let (steps, t0) = (script(seed, 5000, 9), Instant::now());
        let at = (&steps[..], t0, names.len());
        let answers = run(
            at,
            |n, now| new.check(&names[n], now).map_err(|r| r.retry_after),
            Reservation::failed,
            Reservation::succeeded,
        );
        let before = run(
            at,
            |n, now| match was.check(&names[n], true, now) {
                Verdict::Allow(r) => Ok(r),
                Verdict::Refuse { retry_after } => Err(retry_after),
            },
            Old::failed,
            Old::succeeded,
        );
        assert!(before.iter().flatten().count() > 50, "{seed}");
        assert_eq!(answers, before, "{seed}");
    }
}

/// The Windows table's answer to a check, a reservation or the wait.
fn table(was: &Budget, name: &str, local: bool, now: Instant) -> Result<Old, Duration> {
    match was.check(name, local, now) {
        Verdict::Allow(r) => Ok(r),
        Verdict::Refuse { retry_after } => Err(retry_after),
    }
}

/// `NamedKeys` answers every check of a scripted run as the Windows table did: under each kind of policy, for local
/// names and others, past its 1,024 names, and across a change of policy.
#[test]
fn named_keys_answer_as_the_windows_table_did() {
    let host = |threshold, mins: u64| Policy::Host {
        threshold,
        window: Duration::from_secs(mins * 60),
    };
    let fixed = (2, Duration::from_secs(15 * 60));
    for policy in [host(4, 10), Policy::None, Policy::Unreadable] {
        // Six names, then 1,500 names checked a thousand times as often, which fill the table.
        for (seed, names, faster) in [(1, 6, 1), (2, 1500, 1000)] {
            let mut steps = script(seed, 8000, 12);
            steps.iter_mut().for_each(|step| step.1 /= faster);
            let at = (&steps[..], Instant::now(), names);
            let (new, was) = (
                FailureBudget::from(NamedKeys::with_fixed(policy, fixed)),
                Budget::with_fixed(policy, fixed),
            );
            let (name, local) = (|n| format!("u{n}"), |n| n % 3 != 0);
            let (mut a, mut b) = (0, 0);
            let answers = run(
                at,
                |n, now| {
                    a += 1;
                    if a == 2000 {
                        new.set_policy(host(3, 5));
                    }
                    new.check((&name(n), local(n)), now)
                },
                Reservation::failed,
                Reservation::succeeded,
            );
            let before = run(
                at,
                |n, now| {
                    b += 1;
                    if b == 2000 {
                        was.set_policy(host(3, 5));
                    }
                    table(&was, &name(n), local(n), now)
                },
                Old::failed,
                Old::succeeded,
            );
            assert!(before.iter().flatten().count() > 50, "{policy:?} {seed}");
            assert_eq!(answers, before, "{policy:?} {seed}");
        }
    }
}
