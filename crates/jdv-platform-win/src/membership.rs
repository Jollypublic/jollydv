//! The membership and re-check decisions (ADR-001 A2 decision 3).
//!
//! No OS call. [`member`] scans a token's groups, copied by the logon seam, for a group's SID; [`decide`] turns
//! its answer into the sign-in's verdict; [`recheck`] judges the lookups by SID that every attach makes. A group is
//! only ever named by its SID: no function takes a group name, and `CheckTokenMembership`, which answers
//! FALSE for a deny-only entry, is never the test.

use std::borrow::Cow;

/// A security identifier in its binary form, as `GetLengthSid` bounds it; two SIDs are equal when their bytes are.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Sid(Cow<'static, [u8]>);

impl Sid {
    /// The SID whose binary form is `bytes`.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Cow::Owned(bytes))
    }

    /// The binary form.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The local Administrators group, S-1-5-32-544: revision 1, two sub-authorities, the NT authority (5), then 32
/// (`BUILTIN`) and 544, little-endian. The group is not configurable in v0.2.0.
pub const ADMINISTRATORS: Sid = Sid(Cow::Borrowed(&[
    1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0,
]));

/// `SE_GROUP_ENABLED`.
pub const ENABLED: u32 = 0x0000_0004;
/// `SE_GROUP_USE_FOR_DENY_ONLY`: the entry a filtered token keeps for a group it disables.
pub const DENY_ONLY: u32 = 0x0000_0010;

/// One entry of a token's `TokenGroups`: the SID and its attributes, unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub sid: Sid,
    pub attributes: u32,
}

/// Whether a token's groups show the account in a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Member {
    /// An entry for the group carries the enabled or the deny-only attribute.
    Yes,
    /// No entry for the group, or one with neither attribute: the token alone cannot say.
    Unsure,
}

/// The answer of [`member`] for the group `sid` in a token's `groups`.
pub fn member(groups: &[Group], sid: &Sid) -> Member {
    let counts = |g: &Group| g.sid == *sid && g.attributes & (ENABLED | DENY_ONLY) != 0;
    if groups.iter().any(counts) {
        Member::Yes
    } else {
        Member::Unsure
    }
}

/// The sign-in's verdict on membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Admit,
    /// The one `auth_failed` reply.
    Refuse,
}

/// The verdict for an account whose token gave `member`; `local` is the account's locality as its SID shows it
/// (`crate::domain::is_local`, never the typed name: `X\u` may log on to the local `u` or to a domain's) and `user`
/// its SID from `TokenUser`. `list` is the group's member list read by SID, `Some` only when the fallback is
/// on: the caller reads it only then, and only for a local account. [`Member::Unsure`] is a refusal unless the
/// fallback is on, the account is local and the list holds `user`; the scan alone decides for an account that is
/// not local.
// gate: PA-25
pub fn decide(member: Member, local: bool, user: &Sid, list: Option<&[Sid]>) -> Decision {
    match (member, list) {
        (Member::Yes, _) => Decision::Admit,
        (Member::Unsure, Some(list)) if local && list.contains(user) => Decision::Admit,
        (Member::Unsure, _) => Decision::Refuse,
    }
}

/// What the lookup by the token's SID found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// The token's record says the account is not local: the caller makes no lookup.
    NotLocal,
    /// No local account has the SID: it was deleted (a re-created account has a new SID; ADR-001 A3).
    Missing,
    /// A local account has the SID; `sid` is what the lookup returned.
    Found { sid: Sid, enabled: bool },
}

/// The re-check's verdict at an attach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recheck {
    /// The attach proceeds.
    Ok,
    /// The token is revoked as for `bye sign_out` and the attach gets `error auth_failed`.
    Revoke,
    /// Not a local account: no re-check, the attach proceeds.
    Skip,
    /// A lookup itself failed: this attach gets `error internal` and the token stays live.
    Error,
}

/// The verdict on `account`, the lookup by the token's SID, and `members`, the group's member list read by SID;
/// each `Err` holds the lookup's code. `Ok` only when the account exists, is enabled and is in the list.
pub fn recheck(account: Result<Lookup, u32>, members: Result<&[Sid], u32>) -> Recheck {
    match account {
        Ok(Lookup::NotLocal) => Recheck::Skip,
        Err(_) => Recheck::Error,
        Ok(Lookup::Missing) | Ok(Lookup::Found { enabled: false, .. }) => Recheck::Revoke,
        Ok(Lookup::Found { sid, enabled: true }) => match members {
            Err(_) => Recheck::Error,
            Ok(list) if list.contains(&sid) => Recheck::Ok,
            Ok(_) => Recheck::Revoke,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// S-1-5-21-1-2-3-`rid`: a local account's SID.
    fn account(rid: u32) -> Sid {
        let mut b = vec![1, 5, 0, 0, 0, 0, 0, 5];
        for sub in [21, 1, 2, 3, rid] {
            b.extend_from_slice(&u32::to_le_bytes(sub));
        }
        Sid::new(b)
    }

    /// S-1-5-32-545, Users.
    fn users() -> Sid {
        Sid::new(vec![
            1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x21, 0x02, 0, 0,
        ])
    }

    fn group(sid: Sid, attributes: u32) -> Group {
        Group { sid, attributes }
    }

    /// `SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT`, without `ENABLED`.
    const OTHER: u32 = 0x0000_0003;

    #[test]
    fn administrators_is_s_1_5_32_544() {
        assert_eq!(
            ADMINISTRATORS.as_bytes(),
            [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0]
        );
        assert_eq!(u32::from_le_bytes([0x20, 0x02, 0, 0]), 544);
    }

    #[test]
    fn an_enabled_entry_is_membership() {
        let groups = [
            group(users(), ENABLED),
            group(ADMINISTRATORS, ENABLED | OTHER),
        ];
        assert_eq!(member(&groups, &ADMINISTRATORS), Member::Yes);
    }

    #[test]
    fn a_deny_only_entry_is_membership() {
        let groups = [group(users(), ENABLED), group(ADMINISTRATORS, DENY_ONLY)];
        assert_eq!(member(&groups, &ADMINISTRATORS), Member::Yes);
    }

    #[test]
    fn an_absent_sid_is_unsure() {
        assert_eq!(member(&[], &ADMINISTRATORS), Member::Unsure);
        let groups = [group(users(), ENABLED | DENY_ONLY)];
        assert_eq!(member(&groups, &ADMINISTRATORS), Member::Unsure);
    }

    #[test]
    fn an_entry_with_neither_attribute_is_unsure() {
        for attributes in [0, OTHER, !(ENABLED | DENY_ONLY)] {
            let groups = [group(users(), ENABLED), group(ADMINISTRATORS, attributes)];
            assert_eq!(
                member(&groups, &ADMINISTRATORS),
                Member::Unsure,
                "{attributes:#x}"
            );
        }
    }

    #[test]
    fn unsure_is_refused_without_the_fallback() {
        let user = account(1001);
        assert_eq!(decide(Member::Unsure, true, &user, None), Decision::Refuse);
        assert_eq!(decide(Member::Unsure, false, &user, None), Decision::Refuse);
        assert_eq!(decide(Member::Yes, true, &user, None), Decision::Admit);
        assert_eq!(decide(Member::Yes, false, &user, None), Decision::Admit);
    }

    #[test]
    fn the_fallback_admits_a_local_account_in_the_list() {
        let user = account(1001);
        let list = [account(500), user.clone()];
        assert_eq!(
            decide(Member::Unsure, true, &user, Some(&list)),
            Decision::Admit
        );
        // Not in the list, or not local: still refused.
        assert_eq!(
            decide(Member::Unsure, true, &account(1002), Some(&list)),
            Decision::Refuse
        );
        assert_eq!(
            decide(Member::Unsure, false, &user, Some(&list)),
            Decision::Refuse
        );
        assert_eq!(
            decide(Member::Unsure, true, &user, Some(&[])),
            Decision::Refuse
        );
    }

    fn found(sid: &Sid, enabled: bool) -> Result<Lookup, u32> {
        Ok(Lookup::Found {
            sid: sid.clone(),
            enabled,
        })
    }

    #[test]
    fn an_enabled_member_is_ok() {
        let user = account(1001);
        let list = [account(500), user.clone()];
        assert_eq!(recheck(found(&user, true), Ok(&list)), Recheck::Ok);
    }

    #[test]
    fn a_deleted_account_is_revoked() {
        let user = account(1001);
        assert_eq!(recheck(Ok(Lookup::Missing), Ok(&[user])), Recheck::Revoke);
        assert_eq!(recheck(Ok(Lookup::Missing), Err(5)), Recheck::Revoke);
    }

    #[test]
    fn a_disabled_account_is_revoked() {
        let user = account(1001);
        let list = [user.clone()];
        assert_eq!(recheck(found(&user, false), Ok(&list)), Recheck::Revoke);
    }

    #[test]
    fn an_account_removed_from_the_group_is_revoked() {
        let user = account(1001);
        assert_eq!(
            recheck(found(&user, true), Ok(&[account(500)])),
            Recheck::Revoke
        );
        assert_eq!(recheck(found(&user, true), Ok(&[])), Recheck::Revoke);
    }

    #[test]
    fn a_lookup_error_keeps_the_token() {
        let user = account(1001);
        let list = [user.clone()];
        assert_eq!(recheck(Err(1332), Ok(&list)), Recheck::Error);
        assert_eq!(recheck(Err(5), Err(5)), Recheck::Error);
        assert_eq!(recheck(found(&user, true), Err(2221)), Recheck::Error);
    }

    #[test]
    fn a_domain_account_is_skipped() {
        assert_eq!(recheck(Ok(Lookup::NotLocal), Ok(&[])), Recheck::Skip);
        assert_eq!(recheck(Ok(Lookup::NotLocal), Err(5)), Recheck::Skip);
    }
}
