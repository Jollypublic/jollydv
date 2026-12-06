//! The installer's reading of an access list: which entries name a writer.
//!
//! Pure, so the Linux suite tests it; `win/acl.rs` decodes a descriptor's entries into [`Ace`]s and calls
//! [`writers`].

use std::cell::RefCell;
use std::collections::HashMap;

use crate::system::{Principal, Security, Writer};

const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const OWNER_RIGHTS: &str = "S-1-3-4";
/// Write data, append data, write attributes, delete child, delete, write-DAC, write owner, generic all, generic
/// write. Write attributes counts because it may let a mount point be set on an empty directory (#1533).
const WRITE: u32 =
    0x2 | 0x4 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;
/// Write-DAC, or generic all, which holds it.
const WRITE_DAC_BITS: u32 = 0x4_0000 | 0x1000_0000;

/// One access-list entry: its type, whether it is inherit-only, its mask and its SID. A type other than allow (0)
/// or deny (1) isn't decoded: its mask is 0 and its SID empty, since [`writers`] names it a writer by its type alone.
#[rustfmt::skip]
pub struct Ace { pub kind: u8, pub inherit_only: bool, pub mask: u32, pub sid: String }

/// The principal a SID names.
#[rustfmt::skip]
pub fn principal(sid: &str) -> Principal {
    match sid {
        "S-1-5-18" => Principal::System, "S-1-5-32-544" => Principal::Administrators,
        TRUSTED_INSTALLER => Principal::TrustedInstaller, other => Principal::Other(other.to_owned()),
    }
}

/// The reading: an allow entry granting a kind of write names a writer (OWNER RIGHTS names the owner); a deny
/// grants nothing; another type may grant, so names a writer by its type; a NULL list lets everyone write. OWNER
/// RIGHTS withholds write-DAC when it has an entry on the object itself and none of those grants it.
#[rustfmt::skip]
pub fn writers(owner: Principal, dacl: Option<&[Ace]>) -> Security {
    let Some(aces) = dacl else {
        let writers = vec![Writer { principal: Principal::Other("everyone (a NULL access list)".into()), inherit_only: false }];
        return Security { owner, writers, owner_rights_withhold_write_dac: false, readers: Vec::new() };
    };
    let (mut writers, mut readers, mut rights, mut rights_dac) = (Vec::new(), Vec::new(), false, false);
    for ace in aces {
        let principal = match ace.kind {
            1 => continue,
            0 if ace.sid == OWNER_RIGHTS => {
                rights |= !ace.inherit_only;
                rights_dac |= !ace.inherit_only && ace.mask & WRITE_DAC_BITS != 0;
                owner.clone()
            }
            0 => principal(&ace.sid),
            kind => Principal::Other(format!("an entry of type {kind}")),
        };
        if ace.kind != 0 || ace.mask & WRITE != 0 { writers.push(Writer { principal, inherit_only: ace.inherit_only }); } else { readers.push(principal); }
    }
    Security { owner, writers, owner_rights_withhold_write_dac: rights && !rights_dac, readers }
}

/// Names an account SID for a message: `DOMAIN\name`, or the local name; `None` when it can't.
type Lookup = Box<dyn FnMut(&str) -> Option<String>>;

/// The lookup set for this thread (`None`: the platform's), and what it gave each SID so far.
type Names = (Option<Lookup>, HashMap<String, Option<String>>);

thread_local! {
    static NAMES: RefCell<Names> = RefCell::new((None, HashMap::new()));
}

/// Sets the lookup [`principal_name`] uses on this thread, in place of the platform's, and forgets earlier answers.
pub fn set_account_lookup(lookup: impl FnMut(&str) -> Option<String> + 'static) {
    NAMES.with_borrow_mut(|n| *n = (Some(Box::new(lookup)), HashMap::new()));
}

#[cfg(windows)]
fn platform(sid: &str) -> Option<String> {
    crate::win::account(sid)
}

#[cfg(not(windows))]
fn platform(_: &str) -> Option<String> {
    None
}

/// A principal as a message prints it. Another principal's SID is named by the lookup beside it in brackets, looked up
/// only here, so only for what is printed, and once per SID: a domain SID's lookup can wait on a domain controller. A
/// SID the lookup can't name stays alone.
#[rustfmt::skip]
pub fn principal_name(p: &Principal) -> String {
    let sid = match p {
        Principal::System => return "SYSTEM".into(), Principal::Administrators => return "Administrators".into(),
        Principal::TrustedInstaller => return "TrustedInstaller".into(), Principal::Other(s) if !s.starts_with("S-1-") => return s.clone(),
        Principal::Other(sid) => sid,
    };
    let account = NAMES.with_borrow_mut(|(lookup, seen)| seen.entry(sid.clone()).or_insert_with(|| lookup.as_mut().map_or_else(|| platform(sid), |f| f(sid))).clone());
    account.map_or_else(|| sid.clone(), |a| format!("{a} ({sid})"))
}

#[cfg(test)]
#[rustfmt::skip]
mod tests {
    use super::{Ace, principal, principal_name, writers};
    use crate::system::{Principal, Principal::Other, Writer};

    fn ace(kind: u8, inherit_only: bool, mask: u32, sid: &str) -> Ace { Ace { kind, inherit_only, mask, sid: sid.into() } }
    fn who(principal: Principal, inherit_only: bool) -> Writer { Writer { principal, inherit_only } }
    const TI: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    #[test]
    fn writers_are_allow_entries_granting_a_kind_of_write_or_a_null_list() {
        let aces = [ace(0, false, 0x1f01ff, "S-1-5-18"), ace(0, false, 0x1200a9, "S-1-5-32-545"), ace(0, true, 0x2, "S-1-5-32-545"),
            ace(1, false, 0x1f01ff, "S-1-1-0"), ace(0, false, 0x1000_0000, TI), ace(9, false, 0, "")];
        let s = writers(Principal::Administrators, Some(&aces));
        assert_eq!(s.writers, [who(Principal::System, false), who(Other("S-1-5-32-545".into()), true),
            who(Principal::TrustedInstaller, false), who(Other("an entry of type 9".into()), false)]);
        assert!(!s.owner_rights_withhold_write_dac);
        assert_eq!(s.readers, [Other("S-1-5-32-545".into())], "Users' read entry"); // a kept data directory's check reads these
        assert_eq!(writers(Principal::System, None).writers, [who(Other("everyone (a NULL access list)".into()), false)]);
        assert_eq!((principal("S-1-5-32-544"), principal("S-1-5-32-545")), (Principal::Administrators, Other("S-1-5-32-545".into())));
    }

    /// FILE_WRITE_ATTRIBUTES alone may let a mount point be set on an empty directory, so it counts as a write (#1533).
    #[test]
    fn write_attributes_alone_names_a_writer() {
        let s = writers(Principal::Administrators, Some(&[ace(0, false, 0x100, "S-1-5-32-545")]));
        assert_eq!(s.writers, [who(Other("S-1-5-32-545".into()), false)]);
    }

    #[test]
    fn owner_rights_name_the_owner_and_may_withhold_write_dac() {
        let owner = Other("S-1-5-21-1-2-3-1001".into());
        let s = writers(owner.clone(), Some(&[ace(0, false, 0x2, "S-1-3-4")]));
        assert_eq!((s.writers, s.owner_rights_withhold_write_dac), (vec![who(owner.clone(), false)], true));
        assert!(!writers(owner.clone(), Some(&[ace(0, false, 0x4_0000, "S-1-3-4")])).owner_rights_withhold_write_dac);
        let s = writers(owner, Some(&[ace(0, true, 0x1200a9, "S-1-3-4")]));
        assert!(!s.owner_rights_withhold_write_dac && s.writers.is_empty());
    }

    /// A refusal names the account beside its SID, as `LookupAccountSidW` gives it; a SID it can't name stays alone.
    /// Reading the access list looks nothing up; a message looks up what it prints, each SID once.
    #[test]
    fn an_owner_or_a_writer_is_named_beside_its_sid() {
        use std::{cell::RefCell, rc::Rc};
        let (admin, user) = ("S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-1001");
        let asked = Rc::new(RefCell::new(Vec::<String>::new()));
        let log = Rc::clone(&asked);
        super::set_account_lookup(move |sid: &str| { log.borrow_mut().push(sid.to_owned()); (sid == admin || sid == "S-1-5-32-545").then(|| if sid == admin { r"EXAMPLE\Administrator" } else { r"BUILTIN\Users" }.to_owned()) });
        let aces = [ace(0, false, 0x1f01ff, "S-1-5-18"), ace(0, false, 0x2, "S-1-5-32-545"), ace(0, false, 0x2, user),
            ace(0, false, 0x1200a9, "S-1-5-11"), ace(9, false, 0, "")];
        let s = writers(Other(admin.into()), Some(&aces));
        assert!(asked.borrow().is_empty(), "nothing is looked up when the access list is read");
        let refused = crate::plan::refuse_writable(r"C:\ProgramData\JollyDV\log\jdvd.log", &s).unwrap_err().to_string();
        assert_eq!(refused, r"C:\ProgramData\JollyDV\log\jdvd.log is owned by EXAMPLE\Administrator (S-1-5-21-1-2-3-500), not by SYSTEM, Administrators or TrustedInstaller");
        let named: Vec<String> = s.writers.iter().map(|w| principal_name(&w.principal)).collect();
        assert_eq!(named, ["SYSTEM", r"BUILTIN\Users (S-1-5-32-545)", user, "an entry of type 9"]);
        assert_eq!(principal_name(&Other(admin.into())), r"EXAMPLE\Administrator (S-1-5-21-1-2-3-500)");
        assert_eq!(*asked.borrow(), [admin, "S-1-5-32-545", user], "only a printed SID, each once");
        let none = writers(Other("(none)".into()), None);
        assert_eq!((principal_name(&none.owner), principal_name(&none.writers[0].principal)), ("(none)".into(), "everyone (a NULL access list)".into()));
        assert_eq!(asked.borrow().len(), 3, "a principal that isn't a SID is never looked up");
    }
}
