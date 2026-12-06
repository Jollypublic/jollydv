//! Uninstall, the run and the rollback, observed through the fake.

mod common;

use common::{Call, Fake, Machine, admin_only, owned_by};
use jdv_platform_win_setup::args::Scope;
use jdv_platform_win_setup::manifest::{Manifest, Record};
use jdv_platform_win_setup::plan::{self, Options, Outcome};
use jdv_platform_win_setup::system::{Principal, Step, SystemError, Writer};
use jdv_platform_win_setup::vdd::{SETTINGS_DIR, SETTINGS_FILE, SIGNER_THUMBPRINT};

const SRC: &str = r"C:\src";
const PF: &str = r"C:\Program Files";
const PD: &str = r"C:\ProgramData";
const DIR: &str = r"C:\Program Files\JollyDV";
const DATA: &str = r"C:\ProgramData\JollyDV";
const SCOPE: &str = "2001:db8::/32";

#[rustfmt::skip]
fn at(dir: &str, rel: &str) -> String { format!(r"{dir}\{rel}") }

#[rustfmt::skip]
fn machine() -> Machine { // a clean machine with an extracted zip at `SRC`
    let mut m = Machine::clean();
    [SRC.into(), at(SRC, "web"), at(SRC, "licenses")].iter().for_each(|d| m.dir(d, admin_only()));
    let files = ["jdvd.exe", "jdv-agent.exe", "jdv-setup.exe", "uninstall.ps1", "LICENSE.txt", "NOTICE.txt", r"web\index.html",
                 r"licenses\third-party-licenses.txt"];
    files.iter().for_each(|f| m.file(&at(SRC, f), f, admin_only()));
    m.ship_vdd(SRC);
    m
}

#[rustfmt::skip]
fn opts() -> Options {
    Options { source: SRC.into(), version: "0.1.0".into(), commit: "abc1234".into(), openh264: false, remote_address: Some(SCOPE.into()),
              jdvd_args: Some("--max-fps 30".into()), vdd_trust: None, self_signed_ok: true }
}

/// Observes the fake, plans a first install or, with a manifest, an upgrade, and runs it.
#[rustfmt::skip]
fn install(f: &mut Fake, o: &Options) -> Outcome {
    let mut obs = plan::observe(f, &o.source).expect("observe");
    if o.vdd_trust.is_some() { plan::observe_vdd(f, &mut obs, &o.source, true).expect("observe"); }
    let steps = match &obs.manifest { None => plan::install(&obs, o), Some(m) => plan::upgrade(&obs, m, o) };
    plan::run(&steps.expect("a plan"), f, &mut obs.manifest.clone().unwrap_or_default())
}

#[rustfmt::skip]
fn installed() -> Fake { let mut f = Fake::new(machine()); assert_eq!(install(&mut f, &opts()), Outcome::Done); f }

#[rustfmt::skip]
fn manifest(f: &Fake) -> Manifest { Manifest::parse(f.machine.file_text(&at(DIR, "setup-manifest.txt")).unwrap(), PF, PD).unwrap() }

#[rustfmt::skip]
fn uninstall(f: &mut Fake, purge: bool) -> Outcome { let mut m = manifest(f); let seen = plan::vdd_now(f, &m).expect("the facts"); plan::run(&plan::uninstall(&m, purge, PF, PD, seen.as_ref()).unwrap(), f, &mut m) }

#[test]
#[rustfmt::skip]
fn a_stop_that_does_not_reach_stopped_in_30_s_fails_before_any_file_changes() {
    let mut f = installed();
    let before = f.machine.clone();
    f.log.clear();
    f.fail(|c| c == &Call::Step(Step::StopService), SystemError("jdvd didn't reach stopped in 30 s".into()));
    assert_eq!(install(&mut f, &Options { version: "0.2.0".into(), ..opts() }).code(), 1);
    assert_eq!((f.steps(), f.machine), (vec![Step::StopService], before));
}

#[test]
#[rustfmt::skip]
fn a_first_install_failing_at_the_rule_leaves_the_machine_as_it_was() {
    let mut f = Fake::new(machine());
    f.fail(|c| matches!(c, Call::Step(Step::AddRule { .. })), SystemError("access denied".into()));
    let out = install(&mut f, &opts());
    assert!(out.code() == 1 && matches!(&out, Outcome::Failed(why) if why.contains("access denied")), "{out:?}");
    assert_eq!(f.machine, machine());
}

#[test]
#[rustfmt::skip]
fn uninstall_keeps_the_data_directory_and_purge_removes_it() {
    let mut f = installed();
    f.machine.file(&at(DATA, "jdvd.toml"), "the operator's", admin_only());
    assert_eq!(uninstall(&mut f, false), Outcome::Done);
    assert!(f.machine.file_text(&at(DATA, "jdvd.toml")).is_some());
    assert!(!f.machine.entries.keys().any(|p| p.starts_with(DIR)), "{:?}", f.machine.entries.keys());
    assert_eq!((&f.machine.service, &f.machine.rule, &f.machine.uninstall_key), (&None, &None, &None));
    let mut f = installed();
    assert_eq!(uninstall(&mut f, true), Outcome::Done);
    assert_eq!(f.machine, machine());
}

/// #2049: a plain uninstall ends with the marker, after the manifest and the install directory; `purge`
/// writes none, and removes one already there with the rest of the data directory.
#[test]
#[rustfmt::skip]
fn a_plain_uninstall_ends_with_the_marker_and_purge_writes_none() {
    let marker = at(DATA, "setup-kept.txt");
    let mut f = installed();
    f.log.clear();
    assert_eq!(uninstall(&mut f, false), Outcome::Done);
    let steps = f.steps();
    assert_eq!(steps[steps.len() - 3..], [Step::DeleteManifest { path: at(DIR, "setup-manifest.txt") },
        Step::RemoveDir { path: DIR.into() }, Step::WriteKeptMarker { path: marker.clone() }]);
    let text = f.machine.file_text(&marker).expect("the marker");
    assert_eq!((text.lines().next(), text), (Some(plan::KEPT_MARKER_HEADER), plan::kept_marker_text().as_str()));
    assert_eq!(plan::KEPT_MARKER_HEADER, "jdv-setup-kept\t1");
    assert_eq!(f.machine.entries[&marker].security, admin_only());
    let mut f = installed();
    f.machine.file(&marker, "left by an earlier uninstall", admin_only());
    f.log.clear();
    assert_eq!(uninstall(&mut f, true), Outcome::Done);
    assert!(!f.steps().iter().any(|s| matches!(s, Step::WriteKeptMarker { .. })), "{:?}", f.steps());
    assert_eq!(f.machine, machine());
}

#[test]
fn a_locked_file_or_a_service_still_marked_for_deletion_gives_3010() {
    let mut f = installed();
    f.machine.locked.insert(at(DIR, "jdvd.exe"));
    assert_eq!(uninstall(&mut f, false).code(), 3010);
    assert!(f.machine.at_restart.contains(&at(DIR, "jdvd.exe")));
    let mut f = installed();
    f.machine.service_marked = true;
    assert_eq!(uninstall(&mut f, false), Outcome::Restart);
}

#[test]
#[rustfmt::skip]
fn a_manifest_naming_a_path_outside_the_two_directories_is_refused_with_nothing_changed() {
    let f = installed(); // `uninstall` makes no call: refused, there is no list for `run` to apply
    for outside in [r"C:\Windows\System32\drivers\etc\hosts", r"C:\Program Files\JollyDVx\a.exe"] {
        let mut m = manifest(&f);
        m.records.push(Record::File(outside.into()));
        assert!(plan::uninstall(&m, true, PF, PD, None).is_err(), "{outside}");
    }
}

/// #1454: the manifest `run` keeps records the build, `-RemoteAddress` and `-JdvdArgs`.
#[test]
#[rustfmt::skip]
fn an_install_records_the_build_scope_and_arguments_so_a_reconfigure_keeps_them() {
    let mut f = installed();
    let r = manifest(&f).records;
    assert!(r.iter().any(|r| matches!(r, Record::Build { version, .. } if version == "0.1.0")), "{r:?}");
    assert!(r.contains(&Record::RemoteAddress(SCOPE.into())) && r.contains(&Record::JdvdArgs("--max-fps 30 --self-signed-ok".into())));
    let same = Options { remote_address: None, jdvd_args: None, ..opts() };
    let obs = plan::observe(&mut f, SRC).expect("observe");
    assert_eq!(plan::upgrade(&obs, obs.manifest.as_ref().expect("a manifest"), &same), Ok(Vec::new()));
    let faster = Options { jdvd_args: Some("--max-fps 60".into()), ..same };
    assert_eq!(install(&mut f, &faster), Outcome::Done);
    assert_eq!(f.machine.rule.as_ref().map(|r| &r.scope), Some(&Scope::List(vec![SCOPE.into()])), "keeps its scope");
    assert!(manifest(&f).records.contains(&Record::JdvdArgs("--max-fps 60 --self-signed-ok".into())));
    // New arguments replace the recorded ones, the acceptance among them: without it again, nothing changes.
    let obs = plan::observe(&mut f, SRC).expect("observe");
    let bare = Options { self_signed_ok: false, ..faster };
    let refusal = plan::upgrade(&obs, obs.manifest.as_ref().expect("a manifest"), &bare).expect_err("a refusal");
    assert!(refusal.to_string().contains("-SelfSignedOk"), "{refusal}");
}

const VDD_READ: fn(&Call) -> bool = |c| matches!(c, Call::Observe("vdd", _));

/// `m` after a `trust` first install, the manifest's records then changed by `edit`.
#[rustfmt::skip]
fn trusted(m: Machine, edit: impl FnOnce(&mut Vec<Record>)) -> Fake {
    let mut f = Fake::new(m);
    assert_eq!(install(&mut f, &Options { vdd_trust: Some(true), ..opts() }), Outcome::Done);
    let mut recorded = manifest(&f);
    edit(&mut recorded.records);
    f.machine.file(&at(DIR, "setup-manifest.txt"), &recorded.to_text().unwrap(), admin_only());
    f.log.clear();
    f
}

/// The removal: after the stop, the device, then the package (the fake would delete one in use, so the order is
/// the log's), the settings, the certificate last, then the rest; Root as it was. A removal's 3010 is the run's.
#[test]
#[rustfmt::skip]
fn a_trust_uninstall_removes_the_virtual_display_in_its_order() {
    let mut f = trusted(machine(), |_| ());
    assert_eq!((uninstall(&mut f, true), &f.machine), (Outcome::Done, &machine()), "no device, package, folder or certificate; Root as it was");
    let (s, cert) = (f.steps(), Step::RemoveTrust { thumbprint: SIGNER_THUMBPRINT.into() });
    let order = [Step::StopService, Step::RemoveVddDevice { instance_id: r"ROOT\DISPLAY\0000".into() }, Step::DeleteVddPackage { name: "oem0.inf".into() }, Step::RemoveVddSettings, cert]
        .map(|want| s.iter().position(|x| *x == want).expect("the step"));
    assert!(order.is_sorted() && Some(order[4]) < s.iter().position(|x| matches!(x, Step::DeleteFile { .. })), "{s:?}");
    let mut f = trusted(machine(), |_| ());
    f.machine.vdd_restart = true;
    assert_eq!(uninstall(&mut f, true).code(), 3010);
    let mut f = installed(); // an Off uninstall never reads the virtual display's facts (#1712); then a folder left
    assert!(uninstall(&mut f, true) == Outcome::Done && !f.log.iter().any(VDD_READ), "{:?}", f.log);
    let mut f = trusted(machine(), |_| ());
    f.machine.reparse(SETTINGS_DIR);
    assert_eq!(install(&mut f, &Options { vdd_trust: Some(false), ..opts() }), Outcome::Done);
    let r = manifest(&f).records;
    assert!(r.contains(&Record::VddDir(SETTINGS_DIR.into())) && !r.iter().any(|r| matches!(r, Record::VddDevice(_) | Record::VddCert { .. })), "a folder a reconfigure to Off left stays recorded: {r:?}");
}

/// #1712: only an `added` certificate under the pin is removed: never a `found` one, one a
/// hand-written manifest records both ways, or an `added` one under 40 hex digits no build pinned.
#[test]
#[rustfmt::skip]
fn only_a_certificate_the_installer_added_under_its_pin_is_removed() {
    let cert = |t: &str, added| Record::VddCert { thumbprint: t.into(), added };
    let (mut pre, other) = (machine(), "A".repeat(40));
    pre.trusted_publisher.insert(SIGNER_THUMBPRINT.into());
    let mut f = trusted(pre.clone(), |r| assert!(r.contains(&cert(SIGNER_THUMBPRINT, false))));
    assert_eq!((uninstall(&mut f, true), f.machine), (Outcome::Done, pre.clone()), "found: it survives");
    let mut f = trusted(machine(), |r| r.push(cert(SIGNER_THUMBPRINT, false)));
    assert_eq!((uninstall(&mut f, true), f.machine), (Outcome::Done, pre), "added and found: not shown to be the installer's");
    let mut f = trusted(machine(), |r| r.iter_mut().for_each(|x| if matches!(x, Record::VddCert { .. }) { *x = cert(&other, true) }));
    f.machine.trusted_publisher = [other.clone()].into();
    assert_eq!(uninstall(&mut f, true), Outcome::Done);
    assert!(f.machine.trusted_publisher.contains(&other) && !f.steps().iter().any(|s| matches!(s, Step::RemoveTrust { .. })), "{:?}", f.steps());
}

/// #1712: `packages()` leaves out an `oem*.inf` whose location read gives an orphan's code
/// (`system::ORPHAN_INF_CODES`), and the removal deletes only a recorded package the observation lists. So a recorded
/// package read as an orphan is never deleted, and the rest of the virtual display's removal goes on.
#[test]
#[rustfmt::skip]
fn a_recorded_package_the_observation_skips_as_an_orphan_is_never_deleted() {
    let mut f = trusted(machine(), |_| ());
    let m = manifest(&f);
    let mut seen = plan::vdd_now(&mut f, &m).expect("the facts").expect("a device and a package recorded");
    assert_eq!(seen.packages, ["oem0.inf"]);
    seen.packages.clear(); // what `packages()` returns when oem0.inf's read gives 2
    let s = plan::uninstall(&m, true, PF, PD, Some(&seen)).unwrap();
    assert!(!s.iter().any(|s| matches!(s, Step::DeleteVddPackage { .. })), "{s:?}");
    assert!(s.contains(&Step::RemoveVddDevice { instance_id: r"ROOT\DISPLAY\0000".into() }) && s.contains(&Step::RemoveVddSettings), "{s:?}");
}

/// #1712: when the machine's facts can't be read, nothing is shown to be the installer's. The
/// uninstall leaves the device and the package and removes the rest, the settings and the certificate with it; it
/// fails, naming both, and keeps the manifest with their records and its own directory's. The next uninstall, the
/// machine read, removes them. A first install's rollback (it reads them again, after preflight) keeps the same.
#[test]
#[rustfmt::skip]
fn an_unreadable_machine_leaves_the_device_and_the_package_and_says_so() {
    let unread = || SystemError("SetupDiGetClassDevsW: 13".into());
    let kept = [Record::Dir(DIR.into()), Record::VddDevice(r"ROOT\DISPLAY\0000".into()), Record::VddPackage("oem0.inf".into())];
    let below = |f: &Fake| f.machine.entries.keys().filter(|p| p.starts_with(DIR)).count();
    let mut f = trusted(machine(), |_| ());
    let (m, devices) = (manifest(&f), f.machine.devices.clone());
    f.fail(VDD_READ, unread());
    let left = plan::vdd_now(&mut f, &m).expect_err("unread").to_string();
    assert!(left.contains("are left") && left.contains("SetupDiGetClassDevsW: 13"), "{left}");
    let out = plan::run(&plan::uninstall(&m, true, PF, PD, None).unwrap(), &mut f, &mut m.clone());
    assert!(out.code() == 1 && matches!(&out, Outcome::Failed(why) if why.contains(r"device ROOT\DISPLAY\0000 and driver package oem0.inf")), "{out:?}");
    assert_eq!((manifest(&f).records.as_slice(), below(&f), &f.machine.devices, f.machine.packages.len()), (&kept[..], 2, &devices, 1), "the manifest alone in its directory");
    assert!(f.machine.trusted_publisher.is_empty() && !f.machine.is_dir(SETTINGS_DIR) && f.machine.service.is_none() && !f.machine.is_dir(DATA), "the rest of the uninstall went on");
    assert!(plan::check(&manifest(&f), &mut f).iter().filter(|l| l.contains(" FAIL ") && l.ends_with("left over, not in use")).count() == 2, "check names both");
    assert_eq!((uninstall(&mut f, true), &f.machine), (Outcome::Done, &machine()), "the second uninstall, the machine read");
    // The rollback: the first read is preflight's, before the device was made; the second is the rollback's own.
    let (mut f, mut reads) = (Fake::new(machine()), 0);
    f.fail(move |c| VDD_READ(c) && { reads += 1; reads == 2 }, unread());
    f.fail(|c| matches!(c, Call::Step(Step::AddRule { .. })), SystemError("access denied".into()));
    let out = install(&mut f, &Options { vdd_trust: Some(true), ..opts() });
    assert!(matches!(&out, Outcome::Failed(why) if why.contains("access denied") && why.contains("are left") && why.contains("and driver package oem0.inf left on")), "{out:?}");
    assert_eq!((manifest(&f).records.as_slice(), below(&f), &f.machine.devices, f.machine.packages.len()), (&kept[..], 2, &devices, 1));
    assert!(f.machine.trusted_publisher.is_empty() && !f.machine.is_dir(SETTINGS_DIR) && !f.machine.is_dir(DATA));
    // A retry with `trust` over the kept manifest is refused before any step, so no trust is granted (#1824).
    f.log.clear();
    let mut obs = plan::observe(&mut f, SRC).expect("observe");
    plan::observe_vdd(&mut f, &mut obs, SRC, true).expect("observe");
    let refusal = plan::upgrade(&obs, obs.manifest.as_ref().expect("the kept manifest"), &Options { vdd_trust: Some(true), ..opts() }).expect_err("a refusal").to_string();
    assert!(f.steps().is_empty() && refusal.contains(&format!("jdv-setup.exe uninstall --manifest \"{}\"", at(DIR, "setup-manifest.txt"))), "{refusal}");
    assert_eq!((uninstall(&mut f, true), &f.machine), (Outcome::Done, &machine()));
}

/// #1712: a settings file in use fails the uninstall, but not before the certificate's removal.
/// The trust grant goes with its record, the settings stay with theirs, and nothing later runs; the next uninstall,
/// the file free, finishes.
#[test]
#[rustfmt::skip]
fn a_settings_file_in_use_fails_the_uninstall_after_the_certificate_is_removed() {
    let mut f = trusted(machine(), |_| ());
    f.fail(|c| c == &Call::Step(Step::RemoveVddSettings), SystemError(format!("delete {SETTINGS_FILE}: 32")));
    let out = uninstall(&mut f, true);
    assert!(out.code() == 1 && matches!(&out, Outcome::Failed(why) if why.contains("vdd_settings.xml: 32")), "{out:?}");
    let (r, s) = (manifest(&f).records, f.steps());
    assert!(f.machine.trusted_publisher.is_empty() && !r.iter().any(|r| matches!(r, Record::VddCert { .. })), "the certificate and its record: {r:?}");
    assert!(r.contains(&Record::VddDir(SETTINGS_DIR.into())) && r.contains(&Record::VddFile(SETTINGS_FILE.into())) && f.machine.file_text(SETTINGS_FILE).is_some(), "{r:?}");
    assert!(!s.iter().any(|x| matches!(x, Step::DeleteFile { .. } | Step::DeleteManifest { .. })) && f.machine.is_dir(DIR), "{s:?}");
    assert_eq!((uninstall(&mut f, true), &f.machine), (Outcome::Done, &machine()));
}

/// #2049: the machine after an install and a plain uninstall, the operator's file kept with the marker.
#[rustfmt::skip]
fn kept() -> Fake {
    let mut f = installed();
    f.machine.file(&at(DATA, "jdvd.toml"), "the operator's", admin_only());
    assert_eq!(uninstall(&mut f, false), Outcome::Done);
    f.log.clear();
    f
}

const MARKER: &str = r"C:\ProgramData\JollyDV\setup-kept.txt";

#[test]
#[rustfmt::skip]
fn a_plain_uninstall_then_an_install_adopts_the_kept_directory_and_purge_removes_it_all() {
    let mut f = kept();
    assert_eq!(install(&mut f, &opts()), Outcome::Done);
    let steps = f.steps();
    let adopt = steps.iter().position(|s| s == &Step::AdoptDataDir { path: DATA.into() }).expect("adopted");
    // The manifest records the directory before the marker goes.
    assert_eq!(steps[adopt + 1..adopt + 3], [Step::WriteManifest { path: at(DIR, "setup-manifest.txt") }, Step::DeleteFile { path: MARKER.into() }]);
    assert!(!steps.iter().any(|s| matches!(s, Step::CreateDir { path, .. } if path == DATA)), "{steps:?}");
    assert_eq!((f.machine.file_text(&at(DATA, "jdvd.toml")), f.machine.file_text(MARKER)), (Some("the operator's"), None));
    assert!(manifest(&f).records.contains(&Record::Dir(DATA.into())));
    assert_eq!(uninstall(&mut f, true), Outcome::Done);
    assert_eq!(f.machine, machine());
}

/// The first install's refusal on `f`'s machine, which must make no call that changes it.
#[rustfmt::skip]
fn refusal(f: &mut Fake) -> String {
    let before = f.machine.clone();
    let obs = plan::observe(f, SRC).expect("observe");
    let why = plan::install(&obs, &opts()).expect_err("refused").to_string();
    assert_eq!((f.steps(), &f.machine), (Vec::new(), &before));
    why
}

/// `kept()`, changed by `edit`.
#[rustfmt::skip]
fn kept_with(edit: impl FnOnce(&mut Machine)) -> Fake { let mut f = kept(); edit(&mut f.machine); f }

/// The calls `f` logged that read below the data directory: the marker's read and the walk.
#[rustfmt::skip]
fn below_read(f: &Fake) -> Vec<&Call> { f.log.iter().filter(|c| matches!(c, Call::Observe("kept_marker" | "kept_tree", _))).collect() }

/// A data directory that fails its own check gets the plain refusal whatever the marker says, and nothing below
/// it is opened: no marker read, no walk (#2079: a planted junction could reach a pipe).
#[test]
#[rustfmt::skip]
fn a_directory_failing_its_own_check_gets_the_plain_refusal_and_nothing_below_it_is_read() {
    let user = || Principal::Other("S-1-5-21-1000-2000-3000-1001".into());
    let plain = format!("directory {DATA} already exists without the installer's manifest");
    let edits: [fn(&mut Machine); 4] = [|m| m.reparse(DATA), |m| m.entries.get_mut(DATA).unwrap().security.owner = Principal::Other("S-1-5-21-1".into()),
        |m| m.entries.get_mut(DATA).unwrap().security.readers.push(Principal::Other("S-1-5-32-545".into())), // Users read
        |m| m.entries.get_mut(DATA).unwrap().security.writers.push(Writer { principal: Principal::Other("S-1-3-0".into()), inherit_only: true })]; // CREATOR OWNER
    for edit in edits {
        let mut f = kept_with(edit);
        assert_eq!(refusal(&mut f), plain);
        assert_eq!(below_read(&f), Vec::<&Call>::new());
    }
    // The case the refusal guards: a directory a user made, with a copied marker, on a machine with nothing of ours.
    let mut f = Fake::new(machine());
    f.machine.dir(DATA, owned_by(user()));
    f.machine.file(MARKER, &plan::kept_marker_text(), owned_by(user()));
    assert_eq!((refusal(&mut f), below_read(&f)), (plain, Vec::new()));
}

#[test]
#[rustfmt::skip]
fn a_bad_marker_or_what_is_below_the_directory_is_refused_by_its_cause() {
    // The fake machine's SIDs name no account here; the real lookup would name BUILTIN\Users on Windows.
    jdv_platform_win_setup::access::set_account_lookup(|_| None);
    let users = Principal::Other("S-1-5-32-545".into());
    let not = format!(r"directory {DATA} holds the uninstaller's marker but isn't adopted: ");
    assert_eq!(refusal(&mut kept_with(|m| _ = m.entries.remove(MARKER))), format!("directory {DATA} already exists without the installer's manifest"));
    let not_a_file = format!("{not}{MARKER} is a directory or a reparse point, not a file");
    assert_eq!(refusal(&mut kept_with(|m| m.dir(MARKER, admin_only()))), not_a_file);
    assert_eq!(refusal(&mut kept_with(|m| m.reparse(MARKER))), not_a_file);
    for text in ["jdv-setup-manifest\t1\n".to_owned(), format!("{}{}", plan::kept_marker_text(), "x".repeat(1024))] {
        assert_eq!(refusal(&mut kept_with(|m| m.file(MARKER, &text, admin_only()))), format!("{not}{MARKER} isn't the uninstaller's marker"));
    }
    let link = at(DATA, "link");
    assert_eq!(refusal(&mut kept_with(|m| { m.dir(&link, admin_only()); m.reparse(&link); })), format!("{not}{link} is a reparse point"));
    let mut open = admin_only();
    open.writers.push(Writer { principal: users.clone(), inherit_only: false });
    let toml = at(DATA, "jdvd.toml");
    assert_eq!(refusal(&mut kept_with(|m| m.file(&toml, "planted", open))),
        format!("{not}{toml} is writable by S-1-5-32-545, not only by SYSTEM, Administrators or TrustedInstaller"));
    // Below the directory only writers and owners count: a read grant passes, and the directory is walked once.
    let mut f = kept_with(|m| m.entries.get_mut(&toml).unwrap().security.readers.push(users));
    assert_eq!(install(&mut f, &opts()), Outcome::Done);
    assert_eq!(below_read(&f).len(), 2, "{:?}", below_read(&f));
}

#[test]
#[rustfmt::skip]
fn an_install_that_adopted_and_failed_leaves_the_directory_and_its_marker() {
    let mut f = kept();
    let before = f.machine.clone();
    f.fail(|c| matches!(c, Call::Step(Step::AddRule { .. })), SystemError("access denied".into()));
    assert_eq!(install(&mut f, &opts()).code(), 1);
    assert!(f.steps().contains(&Step::WriteKeptMarker { path: MARKER.into() }), "{:?}", f.steps());
    assert_eq!(f.machine, before);
    assert_eq!(install(&mut f, &opts()), Outcome::Done);
}
