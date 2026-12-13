use super::hashed_buckets::HashedBuckets;
use super::named_keys::NamedKeys;
use super::*;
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

/// A run's answers as the number of refusals and an FNV-1a hash of every answer, each wait in nanoseconds.
fn digest(answers: &[Option<Duration>]) -> (usize, u64) {
    let hash = answers.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, a| {
        let v = a.map_or(u64::MAX, |d| d.as_nanos() as u64);
        v.to_le_bytes()
            .iter()
            .fold(h, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
    });
    (answers.iter().flatten().count(), hash)
}

/// For names each in a bucket of its own, `HashedBuckets` answers every check of a scripted run of failures,
/// successes and drops as the Windows table did for those names under the same limit, while fewer reservations are
/// in flight than the limit. The table's answers to each run were recorded, as their digest, before it was removed.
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
    let table = [
        (535, 5_034_046_701_463_966_038),
        (534, 5_028_326_795_872_642_046),
        (550, 12_352_576_010_544_501_849),
    ];
    for (seed, before) in (1..).zip(table) {
        names.iter().for_each(|n| new.clear(n));
        let steps = script(seed, 5000, 9);
        let answers = run(
            (&steps[..], Instant::now(), names.len()),
            |n, now| new.check(&names[n], now).map_err(|r| r.retry_after),
            Reservation::failed,
            Reservation::succeeded,
        );
        assert_eq!(digest(&answers), before, "{seed}");
    }
}

/// `NamedKeys` answers every check of a scripted run as the Windows table did: under each kind of policy, for local
/// names and others, past its 1,024 names, and across a change of policy. The table's answers to each run were
/// recorded, as their digest, before it was removed.
#[test]
fn named_keys_answer_as_the_windows_table_did() {
    let host = |threshold, mins: u64| Policy::Host {
        threshold,
        window: Duration::from_secs(mins * 60),
    };
    let fixed = (2, Duration::from_secs(15 * 60));
    let table = [
        (
            host(4, 10),
            [
                (611, 14_429_203_534_323_304_202),
                (1051, 13_236_578_746_830_349_833),
            ],
        ),
        (
            Policy::None,
            [
                (504, 797_412_421_339_611_314),
                (1031, 1_069_830_074_038_058_158),
            ],
        ),
        (
            Policy::Unreadable,
            [
                (853, 14_548_944_020_850_612_946),
                (1147, 14_904_920_013_707_910_778),
            ],
        ),
    ];
    for (policy, recorded) in table {
        // Six names, then 1,500 names checked a thousand times as often, which fill the table.
        for ((seed, names, faster), before) in
            [(1, 6, 1), (2, 1500, 1000)].into_iter().zip(recorded)
        {
            let mut steps = script(seed, 8000, 12);
            steps.iter_mut().for_each(|step| step.1 /= faster);
            let new = FailureBudget::from(NamedKeys::with_fixed(policy, fixed));
            let mut a = 0;
            let answers = run(
                (&steps[..], Instant::now(), names),
                |n, now| {
                    a += 1;
                    if a == 2000 {
                        new.set_policy(host(3, 5));
                    }
                    new.check((&format!("u{n}"), n % 3 != 0), now)
                },
                Reservation::failed,
                Reservation::succeeded,
            );
            assert_eq!(digest(&answers), before, "{policy:?} {seed}");
        }
    }
}

/// One key's count under the limits the host's lockout policy gives.
mod count {
    use super::*;
    use jdv_platform_win::lockout_policy::Counter;

    const MIN: Duration = Duration::from_secs(60);

    fn host(threshold: u32, minutes: u32) -> Counter {
        Counter::new(Policy::Host {
            threshold,
            window: MIN * minutes,
        })
    }

    /// How many failures fit under `limit` at `now` before a check finds no room.
    fn fits(limit: Option<(u32, Duration)>, now: Instant) -> u32 {
        let mut count = Count::default();
        let mut n = 0;
        while count.room(now, limit).is_ok() && n < 100 {
            count.fail(now);
            n += 1;
        }
        n
    }

    #[test]
    fn nine_fit_and_the_tenth_does_not_under_10_in_10() {
        let limit = host(10, 10).limit(true);
        assert_eq!(limit, Some((9, MIN * 10)));
        assert_eq!(fits(limit, Instant::now()), 9);
    }

    #[test]
    fn two_fit_and_the_third_does_not_under_3_in_15() {
        let limit = host(3, 15).limit(true);
        assert_eq!(limit, Some((2, MIN * 15)));
        assert_eq!(fits(limit, Instant::now()), 2);
    }

    #[test]
    fn unreadable_allows_two_in_15_minutes() {
        let limit = Counter::new(Policy::Unreadable).limit(true);
        assert_eq!(limit, Some((2, MIN * 15)));
        assert_eq!(fits(limit, Instant::now()), 2);
    }

    #[test]
    fn no_threshold_always_has_room() {
        let now = Instant::now();
        for counter in [Counter::new(Policy::None), host(0, 10)] {
            let limit = counter.limit(true);
            assert_eq!(limit, None);
            let mut count = Count::default();
            for _ in 0..1000 {
                count.fail(now);
                count.reserve();
            }
            assert_eq!(count.room(now, limit), Ok(()));
        }
    }

    #[test]
    fn a_failure_inside_the_window_restarts_the_wait() {
        let t0 = Instant::now();
        let limit = Some((2, MIN * 15));
        let mut count = Count::default();
        count.fail(t0);
        count.fail(t0 + MIN * 10);
        // A whole window after the first failure, the second still counts.
        assert_eq!(count.room(t0 + MIN * 16, limit), Err(MIN * 9));
        assert_eq!(count.room(t0 + MIN * 25, limit), Ok(()));
    }

    #[test]
    fn a_whole_quiet_window_clears_the_count() {
        let t0 = Instant::now();
        let window = MIN * 15;
        let limit = Some((2, window));
        let mut count = Count::default();
        count.fail(t0);
        count.fail(t0);
        assert!(
            count
                .room(t0 + window - Duration::from_secs(1), limit)
                .is_err()
        );
        let t1 = t0 + window;
        assert_eq!(count.room(t1, limit), Ok(()));
        // Cleared, not just waiting: two more fit again, and only two.
        count.fail(t1);
        assert_eq!(count.room(t1, limit), Ok(()));
        count.fail(t1);
        assert_eq!(count.room(t1, limit), Err(window));
    }

    #[test]
    fn threshold_1_never_has_room() {
        let t0 = Instant::now();
        let limit = host(1, 30).limit(true);
        assert_eq!(limit, Some((0, MIN * 30)));
        let mut count = Count::default();
        for t in [t0, t0 + MIN * 31, t0 + MIN * 600] {
            assert_eq!(count.room(t, limit), Err(MIN * 30));
        }
    }

    #[test]
    fn the_wait_is_the_time_to_clear() {
        let t0 = Instant::now();
        let limit = Some((2, MIN * 15));
        let mut count = Count::default();
        count.fail(t0);
        count.fail(t0 + MIN);
        assert_eq!(count.room(t0 + MIN * 5, limit), Err(MIN * 11));
        assert_eq!(count.room(t0 + MIN * 16, limit), Ok(()));
    }

    #[test]
    fn reservations_count_against_the_limit_and_a_success_clears_nothing() {
        let t0 = Instant::now();
        let window = MIN * 15;
        let limit = Some((2, window));
        let mut count = Count::default();
        count.fail(t0);
        count.reserve();
        assert_eq!(count.room(t0, limit), Err(window));
        // The reservation succeeds: it is released and the failure still counts.
        count.release();
        assert_eq!(count.room(t0, limit), Ok(()));
        count.fail(t0 + MIN);
        assert_eq!(count.room(t0 + MIN * 2, limit), Err(MIN * 14));
    }

    #[test]
    fn an_older_failure_does_not_move_the_window_back() {
        let t0 = Instant::now();
        let window = MIN * 15;
        let mut count = Count::default();
        count.fail(t0 + MIN * 5);
        count.fail(t0);
        assert_eq!(count.room(t0 + MIN * 6, Some((2, window))), Err(MIN * 14));
    }
}
