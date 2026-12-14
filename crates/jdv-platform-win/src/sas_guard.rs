//! The attention sequence's guarded policy write and its recovery at service start.
//!
//! No OS call: everything goes through [`SasPolicy`]. [`Written::write`] sets the service's marker, then
//! writes [`WRITE`]; [`Written::finish`], or its `Drop` after a panic or an early return, deletes the value only if
//! it still reads [`WRITE`] and then clears the marker. [`recover`], once at service start, undoes in the same way
//! what a crash between the write and the clear left behind. A value that reads anything else is never touched.
//! This crate has no logging dependency, so nothing here logs: each result is the caller's to log.
//!
//! One gap remains (PA-65): a Group Policy refresh that sets 3 between the write and the delete is deleted with
//! JollyDV's own value, and stays lost until its next refresh.

use crate::probe::Code;
use crate::sas_plan::{Policy, WRITE};
use crate::sas_policy::{Call, SasPolicy};

/// A step that failed: the seam's call and its code, for the caller's log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failed {
    pub call: Call,
    pub code: Code,
}

impl Failed {
    fn win32(call: Call, code: u32) -> Self {
        let code = Code::Win32(code);
        Self { call, code }
    }
}

/// What [`recover`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovered {
    /// No marker: nothing was touched.
    Unmarked,
    /// The marker was set and the value read 3: the value was deleted and the marker cleared.
    Restored,
    /// The marker was set and the value was absent or another: the value was left and the marker cleared.
    NotOurs,
}

/// [`WRITE`], written for one sequence behind `service`'s marker. Dropping it undoes the write as
/// [`Written::finish`] does, its result dropped.
#[must_use = "dropping it deletes the value again"]
pub struct Written<'a, P: SasPolicy + ?Sized> {
    policy: &'a P,
    service: &'a str,
    /// Cleared by `finish`, so that `Drop` does not undo twice.
    armed: bool,
}

impl<'a, P: SasPolicy + ?Sized> Written<'a, P> {
    /// Sets `service`'s marker, then writes [`WRITE`]. If either fails, the marker is cleared again (a marker left
    /// set by a failed clear is the next [`recover`]'s) and the caller calls nothing.
    pub fn write(policy: &'a P, service: &'a str) -> Result<Self, Failed> {
        let marked = (policy.set_marker(service))
            .map_err(|code| Failed::win32(Call::SetMarker(service.to_owned()), code));
        let write =
            |()| (policy.write(WRITE)).map_err(|code| Failed::win32(Call::Write(WRITE), code));
        if let Err(failed) = marked.and_then(write) {
            let _ = policy.clear_marker(service);
            return Err(failed);
        }
        let armed = true;
        Ok(Self {
            policy,
            service,
            armed,
        })
    }

    /// Deletes the value if it still reads [`WRITE`], then clears the marker once the value is gone or not ours. A
    /// failed read, delete or clear is returned with its code, the marker kept for the next [`recover`].
    pub fn finish(mut self) -> Result<(), Failed> {
        self.armed = false;
        undo(self.policy, self.service).map(|_| ())
    }
}

impl<P: SasPolicy + ?Sized> Drop for Written<'_, P> {
    fn drop(&mut self) {
        if self.armed {
            let _ = undo(self.policy, self.service);
        }
    }
}

/// Runs once at service start: with `service`'s marker set, a crash came between the write and the clear, and the
/// value is undone as [`Written::finish`] does; with none, nothing is touched. A marker that cannot be read is
/// `Failed` with its code, and nothing is touched.
pub fn recover<P: SasPolicy + ?Sized>(policy: &P, service: &str) -> Result<Recovered, Failed> {
    let marker = |code| Failed::win32(Call::Marker(service.to_owned()), code);
    if !policy.marker(service).map_err(marker)? {
        return Ok(Recovered::Unmarked);
    }
    undo(policy, service)
}

/// Reads the value, deletes it only while it reads [`WRITE`], and clears the marker once it is gone or not ours. A
/// value that cannot be read is left, and so is the marker.
fn undo<P: SasPolicy + ?Sized>(policy: &P, service: &str) -> Result<Recovered, Failed> {
    let recovered = match policy.read() {
        Policy::Value(WRITE) => {
            let delete = |code| Failed::win32(Call::Delete, code);
            policy.delete().map_err(delete)?;
            Recovered::Restored
        }
        Policy::Absent | Policy::Value(_) => Recovered::NotOurs,
        Policy::Unreadable(code) => {
            let call = Call::Read;
            return Err(Failed { call, code });
        }
    };
    let marker = |code| Failed::win32(Call::ClearMarker(service.to_owned()), code);
    policy.clear_marker(service).map_err(marker)?;
    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::*;
    use crate::sas_policy::FakeSasPolicy;

    const SVC: &str = "svc";

    fn svc() -> String {
        SVC.to_owned()
    }

    fn failed(call: Call, code: u32) -> Failed {
        Failed::win32(call, code)
    }

    /// The value and whether the marker is set, now.
    fn state(fake: &FakeSasPolicy) -> (Policy, bool) {
        (fake.policy(), fake.marked(SVC))
    }

    #[test]
    fn the_marker_is_set_first() {
        let fake = FakeSasPolicy::new(Policy::Absent);
        let written = Written::write(&fake, SVC).unwrap();
        assert_eq!(fake.calls(), [Call::SetMarker(svc()), Call::Write(3)]);
        assert_eq!(state(&fake), (Policy::Value(3), true));
        drop(written);
    }

    #[test]
    fn a_failed_write_clears_the_marker() {
        let fake = FakeSasPolicy::new(Policy::Absent).failing(Call::Write(3), 5);
        let written = Written::write(&fake, SVC).err();
        assert_eq!(written, Some(failed(Call::Write(3), 5)));
        let calls = [
            Call::SetMarker(svc()),
            Call::Write(3),
            Call::ClearMarker(svc()),
        ];
        assert_eq!(fake.calls(), calls);
        assert_eq!(state(&fake), (Policy::Absent, false));

        // A marker that cannot be set writes nothing, and is cleared again all the same.
        let fake = FakeSasPolicy::new(Policy::Absent).failing(Call::SetMarker(svc()), 6);
        let written = Written::write(&fake, SVC).err();
        assert_eq!(written, Some(failed(Call::SetMarker(svc()), 6)));
        let calls = [Call::SetMarker(svc()), Call::ClearMarker(svc())];
        assert_eq!(fake.calls(), calls);
        assert_eq!(state(&fake), (Policy::Absent, false));
    }

    #[test]
    fn finish_deletes_and_clears() {
        let fake = FakeSasPolicy::new(Policy::Absent);
        let written = Written::write(&fake, SVC).unwrap();
        assert_eq!(written.finish(), Ok(()));
        // Read, delete and clear once: the drop after `finish` touches nothing.
        let calls = [Call::Read, Call::Delete, Call::ClearMarker(svc())];
        assert_eq!(fake.calls()[2..], calls);
        assert_eq!(state(&fake), (Policy::Absent, false));
    }

    #[test]
    fn a_panic_still_deletes() {
        let fake = FakeSasPolicy::new(Policy::Absent);
        let run = catch_unwind(AssertUnwindSafe(|| {
            let _written = Written::write(&fake, SVC).unwrap();
            panic!("between the write and the delete");
        }));
        assert!(run.is_err());
        assert_eq!(state(&fake), (Policy::Absent, false));

        // An early return drops it the same way.
        let early = || -> Option<()> {
            let _written = Written::write(&fake, SVC).ok()?;
            None?
        };
        assert_eq!(early(), None);
        let calls = [Call::Read, Call::Delete, Call::ClearMarker(svc())];
        assert_eq!(fake.calls()[7..], calls);
        assert_eq!(state(&fake), (Policy::Absent, false));
    }

    #[test]
    fn a_changed_value_is_not_deleted() {
        for changed in [Policy::Value(1), Policy::Value(0), Policy::Absent] {
            let fake = FakeSasPolicy::new(Policy::Absent);
            let written = Written::write(&fake, SVC).unwrap();
            fake.set(changed);
            assert_eq!(written.finish(), Ok(()), "{changed:?}");
            assert!(!fake.calls().contains(&Call::Delete), "{changed:?}");
            assert_eq!(state(&fake), (changed, false), "{changed:?}");
        }
    }

    #[test]
    fn a_failed_delete_keeps_the_marker() {
        let fake = FakeSasPolicy::new(Policy::Absent).failing(Call::Delete, 5);
        let written = Written::write(&fake, SVC).unwrap();
        assert_eq!(written.finish(), Err(failed(Call::Delete, 5)));
        assert!(!fake.calls().contains(&Call::ClearMarker(svc())));
        assert_eq!(state(&fake), (Policy::Value(3), true));

        // A failed clear is returned too, the value already gone.
        let fake = FakeSasPolicy::new(Policy::Absent).failing(Call::ClearMarker(svc()), 6);
        let written = Written::write(&fake, SVC).unwrap();
        let finished = written.finish();
        assert_eq!(finished, Err(failed(Call::ClearMarker(svc()), 6)));
        assert_eq!(state(&fake), (Policy::Absent, true));
    }

    #[test]
    fn an_unreadable_value_is_left_with_the_marker() {
        let fake = FakeSasPolicy::new(Policy::Absent).failing(Call::Read, 5);
        let written = Written::write(&fake, SVC).unwrap();
        assert_eq!(written.finish(), Err(failed(Call::Read, 5)));
        assert_eq!(state(&fake), (Policy::Value(3), true));
        assert_eq!(recover(&fake, SVC), Err(failed(Call::Read, 5)));
        assert_eq!(state(&fake), (Policy::Value(3), true));
        assert!(!fake.calls().contains(&Call::Delete));
    }

    #[test]
    fn recover_deletes_our_3() {
        let fake = FakeSasPolicy::new(Policy::Value(3)).with_marker(SVC);
        assert_eq!(recover(&fake, SVC), Ok(Recovered::Restored));
        assert_eq!(state(&fake), (Policy::Absent, false));
    }

    #[test]
    fn recover_leaves_a_1() {
        for left in [Policy::Value(1), Policy::Absent] {
            let fake = FakeSasPolicy::new(left).with_marker(SVC);
            assert_eq!(recover(&fake, SVC), Ok(Recovered::NotOurs), "{left:?}");
            assert!(!fake.calls().contains(&Call::Delete), "{left:?}");
            assert_eq!(state(&fake), (left, false), "{left:?}");
        }
    }

    #[test]
    fn no_marker_touches_nothing() {
        let fake = FakeSasPolicy::new(Policy::Value(3)).with_marker("other");
        assert_eq!(recover(&fake, SVC), Ok(Recovered::Unmarked));
        assert_eq!(fake.calls(), [Call::Marker(svc())]);
        assert_eq!(
            (fake.policy(), fake.marked("other")),
            (Policy::Value(3), true)
        );
    }

    #[test]
    fn an_unreadable_marker_fails_and_touches_nothing() {
        let fake = FakeSasPolicy::new(Policy::Value(3)).with_marker(SVC);
        let fake = fake.failing(Call::Marker(svc()), 5);
        assert_eq!(recover(&fake, SVC), Err(failed(Call::Marker(svc()), 5)));
        assert_eq!(fake.calls(), [Call::Marker(svc())]);
        assert_eq!(state(&fake), (Policy::Value(3), true));
    }
}
