//! Upgrade and reconfigure, which never delete the service, and the virtual display's part, observed through the fake.

mod common;

use common::{Call, Fake, Kind, Machine, Rule, Service, admin_only, owned_by};
use jdv_platform_win_setup::args::{self, ArgsError, Scope};
use jdv_platform_win_setup::manifest::{Manifest, Record};
use jdv_platform_win_setup::plan::{self, OPENH264_PIN, Options, Outcome, Refusal};
use jdv_platform_win_setup::system::{DirAccess, Principal, Step, SystemError};
use jdv_platform_win_setup::vdd::{CAT, PAST_SIGNER_THUMBPRINTS, SETTINGS_DIR, SIGNER_THUMBPRINT};

const SRC: &str = r"C:\src";
const DIR: &str = r"C:\Program Files\JollyDV";
const DATA: &str = r"C:\ProgramData\JollyDV";
const USER: &str = "S-1-5-21-1000-2000-3000-1001";
const SCOPE: &str = "2001:db8::/32";
/// The acceptance `machine`'s installation recorded, which `opts` gives again as `-SelfSignedOk`.
const OK: &str = "--self-signed-ok";
/// A file 0.1.0 installed that 0.2.0 no longer ships.
const OLD: &str = r"web\assets\old.js";

#[rustfmt::skip]
fn at(dir: &str, rel: &str) -> String { format!(r"{dir}\{rel}") }

/// An extracted zip at `SRC`, and 0.1.0 installed from it with `SCOPE`, OpenH264 as `openh264` records it and the
/// service's SID type unrestricted; OpenH264's file there when on.
#[rustfmt::skip]
fn machine(openh264: Record) -> Machine {
    let mut m = Machine::clean();
    let dirs = ["web", r"web\assets", "licenses", "vdd"];
    let files = ["jdvd.exe", "jdv-agent.exe", "jdv-setup.exe", "uninstall.ps1", "LICENSE.txt", "NOTICE.txt", r"web\index.html",
                 r"web\assets\app.js", r"licenses\third-party-licenses.txt"];
    m.dir(SRC, admin_only());
    dirs.iter().for_each(|d| m.dir(&at(SRC, d), admin_only()));
    files.iter().for_each(|f| m.file(&at(SRC, f), f, admin_only()));

    let mut records = vec![Record::Build { version: "0.1.0".into(), commit: "abc1234".into() }, Record::Dir(DIR.into())];
    m.dir(DIR, admin_only());
    for d in dirs {
        m.dir(&at(DIR, d), admin_only());
        records.push(Record::Dir(at(DIR, d)));
    }
    // Each shipped file as the zip has it, so the same build again finds nothing to repair.
    for f in files.iter().chain([&OLD]) {
        m.file(&at(DIR, f), f, admin_only());
        records.push(Record::File(at(DIR, f)));
    }
    if let Record::OpenH264 { on: true, sha256: Some(pin) } = &openh264 { m.file(&at(DIR, "openh264.dll"), pin, admin_only()); }
    m.dir(DATA, admin_only());
    records.extend([
        Record::Dir(DATA.into()), Record::Service("jdvd".into()), Record::Rule("jollydv-tcp-8443-in".into()),
        Record::Key("JollyDV".into()), openh264, Record::RemoteAddress(SCOPE.into()), Record::JdvdArgs(OK.into()),
    ]);
    let text = Manifest { records }.to_text().expect("a manifest");
    m.file(&at(DIR, "setup-manifest.txt"), &text, admin_only());
    (m.service, m.service_sid) = (Some(Service { command_line: args::command_line(DIR, DATA, &[OK.into()]), running: true }), true);
    m.rule = Some(Rule { program: at(DIR, "jdvd.exe"), scope: Scope::List(vec![SCOPE.into()]), enabled: true });
    m.uninstall_key = Some(("0.1.0".into(), DIR.into()));
    m
}

#[rustfmt::skip]
fn off() -> Record { Record::OpenH264 { on: false, sha256: None } }

/// `machine` with `version` installed in place of 0.1.0: its manifest's build record, its files and its Uninstall key.
fn machine_at(version: &str) -> Machine {
    let mut m = machine(off());
    let manifest = at(DIR, "setup-manifest.txt");
    let text = m
        .file_text(&manifest)
        .expect("a manifest")
        .replace("\t0.1.0\t", &format!("\t{version}\t"));
    m.file(&manifest, &text, admin_only());
    m.uninstall_key = Some((version.into(), DIR.into()));
    m
}

/// A pre-release (such as v0.2.0-beta.1) is upgraded by its final release like any other build, and the
/// same pre-release again replaces no file.
#[test]
#[rustfmt::skip]
fn the_final_release_upgrades_a_pre_release() {
    let beta = machine_at("0.2.0-beta.1");
    let s = steps(beta, &opts("0.2.0"));
    assert_eq!(s[0], Step::StopService);
    assert!(s.contains(&Step::WriteFile { from: at(SRC, "jdvd.exe"), to: at(DIR, "jdvd.exe") }), "{s:?}");
    assert!(s.contains(&Step::WriteUninstallKey { version: "0.2.0".into(), commit: "abc1234".into(), install_dir: DIR.into() }));
    assert_eq!(s.last(), Some(&Step::StartService));
    let again = steps(machine_at("0.2.0-beta.1"), &opts("0.2.0-beta.1"));
    assert!(!again.iter().any(|s| matches!(s, Step::WriteFile { .. })), "{again:?}");
}

/// Dev builds share a version: a build of another commit, `unknown` among them, writes the files again and
/// records its commit; the same commit again changes nothing (#13).
#[test]
#[rustfmt::skip]
fn another_commit_of_the_same_version_upgrades_and_the_same_commit_changes_nothing() {
    for commit in ["def5678", "unknown"] {
        let o = Options { commit: commit.into(), ..opts("0.1.0") };
        let mut m = machine(off());
        m.ship_vdd(SRC);
        let mut f = Fake::new(m);
        let obs = plan::observe(&mut f, SRC).expect("observe");
        let mut manifest = obs.manifest.clone().expect("a manifest");
        let s = plan::upgrade(&obs, &manifest, &o).expect("a plan");
        assert!(s.contains(&Step::WriteFile { from: at(SRC, "jdvd.exe"), to: at(DIR, "jdvd.exe") }), "{s:?}");
        assert!(s.contains(&Step::DeleteFile { path: at(DIR, OLD) }), "{s:?}");
        assert_eq!(plan::run(&s, &mut f, &mut manifest), Outcome::Done);
        assert!(manifest.records.contains(&Record::Build { version: "0.1.0".into(), commit: commit.into() }), "{:?}", manifest.records);
        assert_eq!(steps(f.machine, &o), Vec::new());
    }
    assert_eq!(steps(machine(off()), &opts("0.1.0")), Vec::new());
}

#[rustfmt::skip]
fn opts(version: &str) -> Options {
    Options { source: SRC.into(), version: version.into(), commit: "abc1234".into(), openh264: false, remote_address: None, jdvd_args: None, vdd_trust: None, self_signed_ok: true }
}

/// Observes the fake machine, then plans an upgrade from its manifest; the fake is returned to show no step ran.
fn plan_on(m: Machine, o: &Options) -> (Fake, Result<Vec<Step>, Refusal>) {
    let mut f = Fake::new(m);
    let obs = plan::observe(&mut f, &o.source).expect("observe");
    let result = plan::upgrade(&obs, obs.manifest.as_ref().expect("a manifest"), o);
    (f, result)
}

fn steps(m: Machine, o: &Options) -> Vec<Step> {
    let (f, result) = plan_on(m, o);
    assert!(f.steps().is_empty(), "{:?}", f.steps());
    result.expect("a plan")
}

#[test]
#[rustfmt::skip]
fn an_upgrade_keeps_the_service_stops_first_and_deletes_a_file_the_new_build_lacks() {
    let s = steps(machine(off()), &opts("0.2.0"));
    assert!(!s.iter().any(|s| matches!(s, Step::DeleteService | Step::CreateService { .. })), "{s:?}");
    assert!(s.contains(&Step::ReconfigureService { command_line: args::command_line(DIR, DATA, &[OK.into()]) }));
    let first_write = s.iter().position(|s| matches!(s, Step::WriteFile { .. })).expect("a file write");
    assert_eq!(s[0], Step::StopService);
    assert!(first_write > 0);
    assert!(s.contains(&Step::WriteFile { from: at(SRC, "jdvd.exe"), to: at(DIR, "jdvd.exe") }));
    assert!(s.contains(&Step::DeleteFile { path: at(DIR, OLD) }));
    assert!(!s.iter().any(|s| matches!(s, Step::DeleteFile { path } if path != &at(DIR, OLD))), "{s:?}");
    assert!(s.contains(&Step::SetDirAccess { path: DIR.into(), access: DirAccess::Install }));
    assert!(s.contains(&Step::SetDirAccess { path: DATA.into(), access: DirAccess::Data }));
    assert!(!s.iter().any(|s| matches!(s, Step::CreateDir { .. })), "every directory is recorded: {s:?}");
    assert!(s.contains(&Step::WriteUninstallKey { version: "0.2.0".into(), commit: "abc1234".into(), install_dir: DIR.into() }));
    assert_eq!(s.last(), Some(&Step::StartService));
}

/// An upgrade sets the SID type after the reconfigure, before the start; so does a reconfigure that changes
/// nothing else, on a service installed before its SID type was set. A failure there stops the run and starts the
/// service again, as a failed reconfigure does, and a run again sets it.
#[test]
#[rustfmt::skip]
fn an_upgrade_and_a_reconfigure_set_the_sid_type_before_the_start() {
    let order = |s: &[Step]| ["reconfigure", "set service jdvd's SID", "set firewall", "write Uninstall", "start"].map(|w| s.iter().position(|s| s.to_string().starts_with(w)));
    let ordered = |s: &[Step]| order(s).windows(2).all(|w| w[0].is_some() && w[0] < w[1]);
    assert!(ordered(&steps(machine(off()), &opts("0.2.0"))));
    let before = || { let mut m = machine(off()); m.service_sid = false; m };
    let s = steps(before(), &opts("0.1.0"));
    assert!(ordered(&s) && s[0] == Step::StopService && !s.iter().any(|s| matches!(s, Step::WriteFile { .. })), "{s:?}");
    let run = |fail: bool| {
        let mut f = Fake::new(before());
        let obs = plan::observe(&mut f, SRC).expect("observe");
        let mut manifest = obs.manifest.clone().expect("a manifest");
        let s = plan::upgrade(&obs, &manifest, &opts("0.1.0")).expect("a plan");
        if fail { f.fail(|c| matches!(c, Call::Step(Step::SetServiceSid)), SystemError("scripted".into())); }
        let outcome = plan::run(&s, &mut f, &mut manifest);
        (outcome, f.machine.service_sid, f.machine.service.expect("the service").running)
    };
    assert_eq!(run(false), (Outcome::Done, true, true));
    assert!(matches!(run(true), (Outcome::Failed(c), false, true) if c.contains("SID type") && c.contains("scripted")));
}

/// A step of an upgrade or reconfigure that fails after the stop starts the service again, and the cause says so; a
/// start that fails too is named after the step's own failure. A failed stop starts nothing.
#[test]
#[rustfmt::skip]
fn a_failed_upgrade_or_reconfigure_starts_the_service_again() {
    let run = |version: &str, fail: &[fn(&Call) -> bool]| {
        let mut m = machine(off());
        m.ship_vdd(SRC);
        m.ship_vdd(DIR);
        let mut f = Fake::new(m);
        let obs = plan::observe(&mut f, SRC).expect("observe");
        let mut manifest = obs.manifest.clone().expect("a manifest");
        let s = plan::upgrade(&obs, &manifest, &Options { jdvd_args: Some("--max-fps 30".into()), ..opts(version) }).expect("a plan");
        fail.iter().for_each(|hit| f.fail(*hit, SystemError("scripted".into())));
        let outcome = plan::run(&s, &mut f, &mut manifest);
        let steps = f.steps();
        (outcome, f.machine.service.expect("the service").running, steps)
    };
    const RULE: fn(&Call) -> bool = |c| matches!(c, Call::Step(Step::UpdateRule { .. }));
    const WRITE: fn(&Call) -> bool = |c| matches!(c, Call::Step(Step::WriteFile { .. }));
    const START: fn(&Call) -> bool = |c| c == &Call::Step(Step::StartService);
    const STOP: fn(&Call) -> bool = |c| c == &Call::Step(Step::StopService);
    for (version, hit) in [("0.1.0", RULE), ("0.2.0", WRITE), ("0.2.0", RULE)] {
        let (outcome, running, _) = run(version, &[hit]);
        assert!(matches!(&outcome, Outcome::Failed(c) if c.contains("scripted") && c.ends_with("; the service is started again; run the install again to finish")), "{outcome:?}");
        assert!(running, "{version}");
    }
    let (outcome, running, _) = run("0.1.0", &[RULE, START]);
    assert!(matches!(&outcome, Outcome::Failed(c) if c.matches("scripted").count() == 2 && c.contains("start service")), "{outcome:?}");
    assert!(!running);
    let (outcome, _, steps) = run("0.1.0", &[STOP]);
    assert!(matches!(&outcome, Outcome::Failed(c) if c.matches("scripted").count() == 1), "{outcome:?}");
    assert!(!steps.contains(&Step::StartService), "{steps:?}");
}

/// An installation from before the rule recorded no certificate and no acceptance: its upgrade and its reconfigure
/// are refused before any step. `-SelfSignedOk` adds the acceptance, the next run keeps it without the switch, and
/// new arguments without it are refused.
#[test]
#[rustfmt::skip]
fn an_upgrade_wants_a_certificate_or_self_signed_ok_and_then_keeps_it() {
    let old = || {
        let (mut m, manifest) = (machine(off()), at(DIR, "setup-manifest.txt"));
        let text = m.file_text(&manifest).expect("a manifest").replace(&format!("jdvd-args\t{OK}"), "jdvd-args\t");
        m.file(&manifest, &text, admin_only());
        m
    };
    let given = |version: &str, args: Option<&str>, ok| Options { jdvd_args: args.map(Into::into), self_signed_ok: ok, ..opts(version) };
    for version in ["0.2.0", "0.1.0"] {
        let (f, result) = plan_on(old(), &given(version, None, false));
        let refusal = result.expect_err("a refusal");
        assert!(f.steps().is_empty() && refusal == Refusal::Args(ArgsError::NoCertificate), "{refusal}");
        assert!(refusal.to_string().contains("--tls-cert") && refusal.to_string().contains("-SelfSignedOk"), "{refusal}");
        // With the switch, or a certificate, the command line holds it and the installer's `--listen`.
        let line = |o: &Options| steps(old(), o).into_iter()
            .find_map(|s| if let Step::ReconfigureService { command_line } = s { Some(command_line) } else { None }).expect("the service");
        let ours = r#" --listen "0.0.0.0:8443" --data-dir "C:\ProgramData\JollyDV""#;
        assert!(line(&given(version, None, true)).ends_with(&format!("{ours} {OK}")));
        assert!(line(&given(version, Some("--tls-cert c --tls-key k"), false)).ends_with(&format!("{ours} --tls-cert c --tls-key k")));
    }
    let kept = steps(machine(off()), &given("0.2.0", None, false));
    assert!(kept.contains(&Step::ReconfigureService { command_line: args::command_line(DIR, DATA, &[OK.into()]) }), "{kept:?}");
    assert_eq!(steps(machine(off()), &given("0.1.0", None, false)), Vec::new(), "nothing to change");
    let (f, result) = plan_on(machine(off()), &given("0.2.0", Some("--max-fps 30"), false));
    assert!(f.steps().is_empty() && result == Err(Refusal::Args(ArgsError::NoCertificate)), "{result:?}");
}

#[test]
fn a_reconfigure_with_nothing_to_change_has_no_step() {
    assert_eq!(steps(machine(off()), &opts("0.1.0")), Vec::new());
    let on = Record::OpenH264 {
        on: true,
        sha256: Some(OPENH264_PIN.into()),
    };
    let o = Options {
        openh264: true,
        remote_address: Some(SCOPE.into()),
        ..opts("0.1.0")
    };
    assert_eq!(steps(machine(on), &o), Vec::new(), "the same values given");
}

/// The same build again repairs what is gone or changed on the machine, whatever the manifest records: a missing or
/// changed file is written again from the zip, and nothing else is; then a run again has nothing to change.
#[test]
#[rustfmt::skip]
fn the_same_build_again_writes_back_a_missing_or_changed_file() {
    let mut m = machine(off());
    m.entries.remove(&at(DIR, "jdvd.exe"));
    m.file(&at(DIR, r"web\index.html"), "changed", admin_only());
    let mut f = Fake::new(m);
    let obs = plan::observe(&mut f, SRC).expect("observe");
    let mut manifest = obs.manifest.clone().expect("a manifest");
    let s = plan::upgrade(&obs, &manifest, &opts("0.1.0")).expect("a plan");
    let written: Vec<&Step> = s.iter().filter(|s| matches!(s, Step::WriteFile { .. })).collect();
    assert_eq!(written, [&Step::WriteFile { from: at(SRC, "jdvd.exe"), to: at(DIR, "jdvd.exe") },
        &Step::WriteFile { from: at(SRC, r"web\index.html"), to: at(DIR, r"web\index.html") }], "{s:?}");
    assert!(s[0] == Step::StopService && s.last() == Some(&Step::StartService), "{s:?}");
    assert!(!s.iter().any(|s| matches!(s, Step::DeleteFile { .. })), "{s:?}");
    assert_eq!(plan::run(&s, &mut f, &mut manifest), Outcome::Done);
    assert_eq!(f.machine.file_text(&at(DIR, "jdvd.exe")), Some("jdvd.exe"));
    assert_eq!(steps(f.machine, &opts("0.1.0")), Vec::new());
}

/// The same build again creates a deleted service, with no stop first, and adds a deleted rule; a service or a rule
/// changed by hand is set back, the rule removed and added again. Then a run again has nothing to change.
#[test]
#[rustfmt::skip]
fn the_same_build_again_puts_back_the_service_the_rule_and_the_key() {
    let line = args::command_line(DIR, DATA, &[OK.into()]);
    let rule = Step::AddRule { program: at(DIR, "jdvd.exe"), scope: Scope::List(vec![SCOPE.into()]) };
    let key = Step::WriteUninstallKey { version: "0.1.0".into(), commit: "abc1234".into(), install_dir: DIR.into() };
    for (gone, want) in [(true, vec![Step::CreateService { command_line: line.clone() }, rule.clone(), key.clone()]),
                         (false, vec![Step::ReconfigureService { command_line: line.clone() }, Step::RemoveRule, rule.clone(), key.clone()])] {
        let mut m = machine(off());
        if gone {
            (m.service, m.rule, m.uninstall_key) = (None, None, None);
        } else {
            m.service.as_mut().expect("the service").command_line = format!("{line} --evil");
            m.rule.as_mut().expect("the rule").enabled = false;
            m.uninstall_key = Some(("0.0.9".into(), DIR.into()));
        }
        let mut f = Fake::new(m);
        let obs = plan::observe(&mut f, SRC).expect("observe");
        let mut manifest = obs.manifest.clone().expect("a manifest");
        let s = plan::upgrade(&obs, &manifest, &opts("0.1.0")).expect("a plan");
        assert!(want.iter().all(|w| s.contains(w)), "{s:?}");
        assert_eq!(s.contains(&Step::StopService), f.machine.service.is_some(), "{s:?}");
        assert!(!s.iter().any(|s| matches!(s, Step::WriteFile { .. } | Step::UpdateRule { .. })), "{s:?}");
        assert_eq!(plan::run(&s, &mut f, &mut manifest), Outcome::Done);
        assert!(f.machine.service.as_ref().is_some_and(|s| s.running && s.command_line == line));
        assert!(f.machine.rule.as_ref().is_some_and(|r| r.enabled));
        assert_eq!(steps(f.machine, &opts("0.1.0")), Vec::new());
    }
}

/// OpenH264 recorded on, its file gone: the same build again fetches it again.
#[test]
fn the_same_build_again_fetches_a_missing_openh264() {
    let on = || Record::OpenH264 {
        on: true,
        sha256: Some(OPENH264_PIN.into()),
    };
    let o = Options {
        openh264: true,
        ..opts("0.1.0")
    };
    let target = at(DIR, "openh264.dll");
    let mut m = machine(on());
    assert_eq!(steps(m.clone(), &o), Vec::new());
    m.entries.remove(&target);
    assert!(steps(m, &o).contains(&Step::EnableOpenH264 { target }));
}

#[test]
#[rustfmt::skip]
fn a_reconfigure_writes_no_file_and_reconfigures_in_place() {
    let o = Options { jdvd_args: Some("--max-fps 30".into()), ..opts("0.1.0") };
    let s = steps(machine(off()), &o);
    let tokens = ["--max-fps".to_owned(), "30".to_owned(), OK.to_owned()];
    assert_eq!(s.first(), Some(&Step::StopService));
    assert!(!s.iter().any(|s| matches!(s, Step::WriteFile { .. } | Step::DeleteFile { .. } | Step::DeleteService)));
    assert!(s.contains(&Step::ReconfigureService { command_line: args::command_line(DIR, DATA, &tokens) }));
    assert_eq!(s.last(), Some(&Step::StartService));
}

#[test]
fn a_data_directory_now_owned_by_a_user_refuses() {
    let mut m = machine(off());
    m.entries.get_mut(DATA).unwrap().security = owned_by(Principal::Other(USER.into()));
    let (f, result) = plan_on(m, &opts("0.2.0"));
    assert!(f.steps().is_empty());
    let r = result.expect_err("a refusal");
    assert!(
        matches!(r, Refusal::RecordedOwner { ref path, .. } if path == DATA),
        "{r:?}"
    );
    assert!(
        r.to_string().contains(USER) && r.to_string().contains(DATA),
        "{r}"
    );
}

#[test]
#[rustfmt::skip]
fn a_recorded_scope_is_kept_unless_given_and_any_resets_it() {
    let kept = Step::UpdateRule { scope: Scope::List(vec![SCOPE.into()]) };
    assert!(steps(machine(off()), &opts("0.2.0")).contains(&kept));
    let o = Options { remote_address: Some("Any".into()), ..opts("0.1.0") };
    let s = steps(machine(off()), &o);
    assert!(s.contains(&Step::UpdateRule { scope: Scope::Any }), "{s:?}");
    // A manifest that records no scope: the upgrade and the reconfigure want one, as a first install does.
    let unscoped = || {
        let (mut m, manifest) = (machine(off()), at(DIR, "setup-manifest.txt"));
        let text = m.file_text(&manifest).expect("a manifest").replace(&format!("remote-address\t{SCOPE}\n"), "");
        m.file(&manifest, &text, admin_only());
        m
    };
    for version in ["0.2.0", "0.1.0"] {
        let (f, result) = plan_on(unscoped(), &opts(version));
        assert!(f.steps().is_empty() && result == Err(Refusal::Args(ArgsError::NoScope)), "{result:?}");
        let s = steps(unscoped(), &Options { remote_address: Some(SCOPE.into()), ..opts(version) });
        assert!(s.contains(&kept), "{s:?}");
    }
}

#[test]
fn a_missing_data_directory_is_created_again_with_its_security_descriptor() {
    let mut m = machine(off());
    m.entries.remove(DATA);
    let s = steps(m, &opts("0.1.0"));
    let create = Step::CreateDir {
        path: DATA.into(),
        access: DirAccess::Data,
    };
    assert!(s.contains(&create), "{s:?}");
    let set = |s: &Step| matches!(s, Step::SetDirAccess { path, .. } if path == DATA);
    assert!(!s.iter().any(set));
    assert!(s.contains(&Step::SetDirAccess {
        path: DIR.into(),
        access: DirAccess::Install
    }));
}

#[test]
#[rustfmt::skip]
fn openh264_is_redone_when_the_answer_or_the_pin_changed() {
    let target = at(DIR, "openh264.dll");
    let enable = Step::EnableOpenH264 { target: target.clone() };
    let on = |o: Options| Options { openh264: true, ..o };
    assert!(steps(machine(off()), &on(opts("0.1.0"))).contains(&enable), "No to Yes");
    let old_pin = Record::OpenH264 { on: true, sha256: Some("00".repeat(32)) };
    assert!(steps(machine(old_pin), &on(opts("0.1.0"))).contains(&enable), "another pin");
    let pinned = || Record::OpenH264 { on: true, sha256: Some(OPENH264_PIN.into()) };
    assert!(!steps(machine(pinned()), &on(opts("0.2.0"))).contains(&enable), "the same pin is kept");
    let s = steps(machine(pinned()), &opts("0.1.0"));
    assert!(s.contains(&Step::DeleteFile { path: target }), "Yes to No: {s:?}");
}

/// The virtual display on an upgrade and a reconfigure, which keep the recorded choice unless given (#1712).
#[rustfmt::skip]
mod virtual_display {
    use super::*;
    /// An earlier build's signer pin, for these tests: the shipped list is empty.
    const OLD_PIN: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const DEVICE: &str = r"ROOT\DISPLAY\0000";
    const MANIFEST: &str = r"C:\Program Files\JollyDV\setup-manifest.txt";
    const OFF: Record = Record::Vdd { trust: false, catalog_sha256: None };
    const PACKAGE: fn(&Call) -> bool = |c| matches!(c, Call::Step(Step::InstallVddPackage { .. }));

    fn installed(name: &str) -> String { at(DIR, &format!(r"vdd\{name}")) }
    fn choice(version: &str, trust: Option<bool>) -> Options { Options { vdd_trust: trust, ..opts(version) } }
    fn cert(thumbprint: &str, added: bool) -> Record { Record::VddCert { thumbprint: thumbprint.into(), added } }
    fn pinned() -> Record { Record::Vdd { trust: true, catalog_sha256: Some(CAT.sha256.into()) } }
    /// The service's command line, with the installer's mode or without.
    fn line(mode: bool) -> String { args::command_line(DIR, DATA, &if mode { vec!["--display-mode".to_owned(), "1920x1080".to_owned(), OK.to_owned()] } else { vec![OK.to_owned()] }) }
    fn on_disk(m: &Machine) -> Manifest { Manifest::parse(m.file_text(MANIFEST).expect("a manifest"), r"C:\Program Files", r"C:\ProgramData").expect("parses") }
    /// `m` without its manifest and the access a reconfigure sets again on each directory, to compare the rest.
    fn rest(mut m: Machine) -> Machine {
        m.entries.remove(MANIFEST);
        m.entries.values_mut().for_each(|e| if let Kind::Dir(access) = &mut e.kind { *access = None });
        m
    }
    /// `machine(off())` with the driver's four files in the zip and in the install directory.
    fn shipped() -> Machine { let mut m = machine(off()); m.ship_vdd(SRC); m.ship_vdd(DIR); m }
    /// `m` with `OLD_PIN` in `TrustedPublisher`, `alone` or beside what is there.
    fn with_old(mut m: Machine, alone: bool) -> Machine { if alone { m.trusted_publisher.clear(); } m.trusted_publisher.insert(OLD_PIN.into()); m }
    /// The plan for `o` on `m`, `past` the earlier signer pins, with the virtual display's facts read first (#1712).
    fn planned(m: Machine, o: &Options, past: &[&str]) -> (Fake, Manifest, Result<Vec<Step>, Refusal>) {
        let mut f = Fake::new(m);
        let mut obs = plan::observe(&mut f, &o.source).expect("observe");
        plan::observe_vdd(&mut f, &mut obs, &o.source, true).expect("observe");
        let manifest = obs.manifest.clone().expect("a manifest");
        (f, manifest.clone(), plan::upgrade_from(&obs, &manifest, o, past))
    }
    /// That plan, run with the first call each of `fail` matches failing: the machine after, the plan, the virtual display's records on disk, the outcome.
    fn ran(m: Machine, o: &Options, past: &[&str], fail: &[fn(&Call) -> bool]) -> (Machine, Vec<Step>, Vec<Record>, Outcome) {
        let (mut f, mut manifest, steps) = planned(m, o, past);
        let steps = steps.expect("a plan");
        fail.iter().for_each(|hit| f.fail(*hit, SystemError("scripted".into())));
        let outcome = plan::run(&steps, &mut f, &mut manifest);
        let ours = |r: &Record| matches!(r, Record::Vdd { .. } | Record::VddCert { .. } | Record::VddDir(_) | Record::VddFile(_) | Record::VddDevice(_) | Record::VddPackage(_));
        let records = on_disk(&f.machine).records.into_iter().filter(ours).collect();
        (f.machine, steps, records, outcome)
    }
    /// `shipped()` after a reconfigure to `trust`.
    fn trusted() -> Machine { ran(shipped(), &choice("0.1.0", Some(true)), &[], &[]).0 }
    /// `trusted()` as a build with another catalog pin left it, `cert` its certificate record.
    fn repinned(cert: Record) -> Machine {
        let (mut m, mut manifest) = (trusted(), on_disk(&trusted()));
        manifest.records.iter_mut().for_each(|r| match r { Record::Vdd { catalog_sha256, .. } => *catalog_sha256 = Some("0".repeat(64)), Record::VddCert { .. } => *r = cert.clone(), _ => {} });
        m.file(MANIFEST, &manifest.to_text().expect("a manifest"), admin_only());
        m
    }
    /// `m` with its manifest's records changed by `edit`.
    fn edited(mut m: Machine, edit: impl FnOnce(&mut Vec<Record>)) -> Machine {
        let mut manifest = on_disk(&m);
        edit(&mut manifest.records);
        m.file(MANIFEST, &manifest.to_text().expect("a manifest"), admin_only());
        m
    }
    /// `trusted()` as an undo that failed part-way left it: Off recorded, every item still there and recorded, the
    /// service reconfigured without the mode.
    fn leftover() -> Machine {
        let mut m = edited(trusted(), |r| r.iter_mut().for_each(|x| if matches!(x, Record::Vdd { .. }) { *x = OFF }));
        m.service.as_mut().expect("the service").command_line = line(false);
        m
    }

    /// The four transitions, each with the service stopped first and started last.
    #[test]
    fn the_four_transitions_give_their_step_lists() {
        let add = Step::AddTrust { catalog: installed("mttvdd.cat"), thumbprint: SIGNER_THUMBPRINT.into() };
        let driver = [Step::CreateVddDir, Step::WriteVddSettings { from: installed("vdd_settings.xml") }, Step::CreateVddDevice { inf: installed("MttVDD.inf") }, Step::InstallVddPackage { inf: installed("MttVDD.inf") }];
        let removal = [Step::StopService, Step::RemoveVddDevice { instance_id: DEVICE.into() }, Step::DeleteVddPackage { name: "oem0.inf".into() }, Step::RemoveVddSettings];
        let tail = |mode| [Step::ReconfigureService { command_line: line(mode) }, Step::SetServiceSid, Step::UpdateRule { scope: Scope::List(vec![SCOPE.into()]) },
                           Step::WriteUninstallKey { version: "0.1.0".into(), commit: "abc1234".into(), install_dir: DIR.into() }, Step::StartService];
        let core = |s: &[Step]| s.iter().filter(|s| !matches!(s, Step::SetDirAccess { .. })).cloned().collect::<Vec<_>>();
        // Off to `trust`: the trust and driver steps with the service stopped, and the mode on the command line.
        let (on, s, records, outcome) = ran(shipped(), &choice("0.1.0", Some(true)), &[], &[]);
        assert_eq!((core(&s), outcome), ([&[Step::StopService, add.clone()][..], &driver, &tail(true)].concat(), Outcome::Done));
        assert!(records.len() == 6 && records.contains(&pinned()) && records.contains(&cert(SIGNER_THUMBPRINT, true)), "{records:?}");
        // `trust` kept under the same pin, with the flag or without: nothing to change.
        for flag in [None, Some(true)] { assert_eq!(planned(on.clone(), &choice("0.1.0", flag), &[]).2, Ok(Vec::new())); }
        // `trust` to Off: the removal, the certificate's last, and no mode; the machine is as before `trust`.
        let (after, s, records, outcome) = ran(on, &choice("0.1.0", Some(false)), &[], &[]);
        assert_eq!((core(&s), outcome), ([&removal[..], &[Step::RemoveTrust { thumbprint: SIGNER_THUMBPRINT.into() }], &tail(false)].concat(), Outcome::Done));
        assert_eq!((records, rest(after)), (vec![OFF], rest(shipped())));
        // Another pin, the old signer `added` and listed: the recorded driver's removal, the new files, that
        // certificate's removal, then the trust and driver steps. Windows may give the package its old name again, as the fake does.
        let (after, s, records, outcome) = ran(with_old(repinned(cert(OLD_PIN, true)), true), &choice("0.1.0", None), &[OLD_PIN], &[]);
        let files = s.iter().filter(|s| matches!(s, Step::WriteFile { .. })).count();
        assert_eq!((&s[..4], outcome), (&removal[..], Outcome::Done), "{s:?}");
        assert!(s[4..4 + files].iter().all(|s| matches!(s, Step::WriteFile { .. })) && s.contains(&Step::WriteFile { from: at(SRC, r"vdd\mttvdd.cat"), to: installed("mttvdd.cat") }), "{s:?}");
        assert_eq!(s[s.len() - 11..], [&[Step::RemoveTrust { thumbprint: OLD_PIN.into() }, add][..], &driver, &tail(true)].concat());
        assert_eq!(after.trusted_publisher.iter().collect::<Vec<_>>(), [SIGNER_THUMBPRINT]);
        assert!(records.len() == 6 && [cert(SIGNER_THUMBPRINT, true), pinned(), Record::VddPackage("oem0.inf".into())].iter().all(|r| records.contains(r)), "{records:?}");
    }

    /// A choice not given is the recorded one, and the adapter check refuses only a new `trust`, never a kept one.
    #[test]
    fn an_upgrade_without_the_flag_keeps_the_choice_and_a_kept_trust_passes_the_adapter_check() {
        let gpu = |mut m: Machine| { m.adapter(r"PCI\VEN_0001&DEV_0002\3", "Example GPU", "examplegpu", &[r"PCI\VEN_0001&DEV_0002"]); m };
        // Off kept: the plain upgrade. `trust` kept, on a host that now has another adapter: those steps with the mode, and the driver as it was.
        let (_, plain, records, _) = ran(shipped(), &choice("0.2.0", None), &[], &[]);
        assert!(plain.contains(&Step::ReconfigureService { command_line: line(false) }) && records == [OFF], "{plain:?}");
        let kept: Vec<Step> = plain.iter().map(|s| if matches!(s, Step::ReconfigureService { .. }) { Step::ReconfigureService { command_line: line(true) } } else { s.clone() }).collect();
        for flag in [None, Some(true)] {
            let (after, s, records, outcome) = ran(gpu(trusted()), &choice("0.2.0", flag), &[], &[]);
            assert_eq!((s, outcome), (kept.clone(), Outcome::Done));
            assert!(records.len() == 6 && records.contains(&pinned()) && after.devices == gpu(trusted()).devices, "{records:?}");
        }
        assert!(planned(gpu(repinned(cert(SIGNER_THUMBPRINT, true))), &choice("0.2.0", None), &[]).2.is_ok(), "another pin, kept");
        // A new `trust` on that host is refused before any step, naming the adapter.
        let (f, _, result) = planned(gpu(shipped()), &choice("0.1.0", Some(true)), &[]);
        let refusal = result.expect_err("a refusal").to_string();
        assert!(f.steps().is_empty() && refusal.contains("Example GPU") && refusal.contains("-VirtualDisplay Off"), "{refusal}");
    }

    /// #1712: at a pin change a certificate is removed only when recorded `added` under a listed earlier pin.
    #[test]
    fn a_pin_change_removes_only_an_added_certificate_of_a_listed_pin() {
        assert!(PAST_SIGNER_THUMBPRINTS.is_empty(), "no release has changed the signer yet");
        let trust = |s: &[Step]| s.iter().any(|s| matches!(s, Step::AddTrust { .. } | Step::RemoveTrust { .. }));
        // `added`, but not a listed pin (any 40 hex digits): left in the store, its record kept beside the new one.
        let (after, s, records, _) = ran(with_old(repinned(cert(OLD_PIN, true)), true), &choice("0.1.0", None), &[], &[]);
        assert!(!s.iter().any(|s| matches!(s, Step::RemoveTrust { .. })) && after.trusted_publisher.contains(OLD_PIN), "{s:?}");
        assert!(records.contains(&cert(OLD_PIN, true)) && records.contains(&cert(SIGNER_THUMBPRINT, true)), "{records:?}");
        // `found`, though listed: left; its record gives way to the new pin's, `found` since that is there already.
        let (after, s, records, _) = ran(with_old(repinned(cert(OLD_PIN, false)), false), &choice("0.1.0", None), &[OLD_PIN], &[]);
        assert!(!trust(&s) && after.trusted_publisher.contains(OLD_PIN), "{s:?}");
        assert!(!records.contains(&cert(OLD_PIN, false)) && records.contains(&cert(SIGNER_THUMBPRINT, false)), "{records:?}");
        // The same signer under another catalog pin: neither removed nor added again, and still `added`.
        let (after, s, records, _) = ran(repinned(cert(SIGNER_THUMBPRINT, true)), &choice("0.1.0", None), &[OLD_PIN], &[]);
        assert!(!trust(&s) && after.trusted_publisher.contains(SIGNER_THUMBPRINT), "{s:?}");
        assert!(records.contains(&cert(SIGNER_THUMBPRINT, true)) && records.contains(&pinned()), "{records:?}");
    }

    /// #1712: a recorded device is removed only while its hardware ID is `Root\MttVDD`, and a recorded package only
    /// while its store INF is `mttvdd.inf`: by the plan, and by a failed step's undo.
    #[test]
    fn a_device_or_package_that_is_not_the_drivers_is_never_removed() {
        let mut m = trusted();
        m.devices.iter_mut().filter(|d| d.adapter.instance_id == DEVICE).for_each(|d| d.adapter.hardware_ids = vec![r"Root\OtherVendor".into()]);
        m.packages.insert("oem0.inf".into(), r"C:\Windows\System32\DriverStore\FileRepository\other.inf_amd64_0\other.inf".into());
        let (after, s, _, outcome) = ran(m.clone(), &choice("0.1.0", Some(false)), &[], &[]);
        assert!(outcome == Outcome::Done && !s.iter().any(|s| matches!(s, Step::RemoveVddDevice { .. } | Step::DeleteVddPackage { .. })), "{s:?}");
        assert_eq!((after.devices, after.packages), (m.devices.clone(), m.packages.clone()));
        let mut again = repinned(cert(SIGNER_THUMBPRINT, true));
        (again.devices, again.packages) = (m.devices.clone(), m.packages.clone());
        let (after, _, _, outcome) = ran(again, &choice("0.1.0", None), &[], &[PACKAGE]);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert_eq!((after.devices, after.packages), (m.devices, m.packages));
    }

    /// A failed driver step on a reconfigure leaves no device, settings or added certificate, the service
    /// running, `vdd off` recorded and exit code 1; a certificate that was there before stays.
    #[test]
    fn a_failed_virtual_display_step_on_a_reconfigure_turns_the_virtual_display_off() {
        let (after, _, records, outcome) = ran(shipped(), &choice("0.1.0", Some(true)), &[], &[PACKAGE]);
        assert!(matches!(&outcome, Outcome::Failed(cause) if cause.contains("scripted") && cause.contains("-VirtualDisplay Off")), "{outcome:?}");
        assert_eq!((outcome.code(), records, &after.service), (1, vec![OFF], &Some(Service { command_line: line(false), running: true })));
        assert_eq!(rest(after), rest(shipped()));
        // A service from before its SID type was set gets it from the undo, before it starts again.
        let mut old = shipped();
        old.service_sid = false;
        assert!(ran(old, &choice("0.1.0", Some(true)), &[], &[PACKAGE]).0.service_sid);
        let mut found = shipped();
        found.trusted_publisher.insert(SIGNER_THUMBPRINT.into());
        assert_eq!(rest(ran(found.clone(), &choice("0.1.0", Some(true)), &[], &[PACKAGE]).0), rest(found));
        // A removal that fails on the way to Off is tried again by the undo: Off, the service running, exit code 1.
        let (after, _, records, outcome) = ran(trusted(), &choice("0.1.0", Some(false)), &[], &[|c| matches!(c, Call::Step(Step::RemoveVddDevice { .. }))]);
        assert_eq!((outcome.code(), records, rest(after)), (1, vec![OFF], rest(shipped())));
        // A kept `trust` under another pin: the command line loses the mode; an undo step that fails too is named,
        // its record stays, and the service still starts.
        let (after, _, records, outcome) = ran(repinned(cert(SIGNER_THUMBPRINT, true)), &choice("0.1.0", None), &[], &[PACKAGE, |c| matches!(c, Call::Step(Step::RemoveTrust { .. }))]);
        assert!(matches!(&outcome, Outcome::Failed(cause) if cause.matches("scripted").count() == 2), "{outcome:?}");
        assert_eq!(after.service, Some(Service { command_line: line(false), running: true }));
        assert!(!after.is_dir(SETTINGS_DIR) && after.devices == shipped().devices && after.trusted_publisher.contains(SIGNER_THUMBPRINT));
        assert!(records.len() == 2 && records.contains(&cert(SIGNER_THUMBPRINT, true)) && records.contains(&OFF), "{records:?}");
    }

    /// #1835: a failed `ReconfigureService` on an Off-to-`trust`
    /// list turns the virtual display off again, as a failed driver step does, whether the list added the certificate
    /// or found it there; a certificate found is never removed. On every other list it fails as before.
    #[test]
    fn a_failed_reconfigure_on_a_new_trust_turns_the_virtual_display_off_and_other_lists_fail_as_before() {
        const RECONFIGURE: fn(&Call) -> bool = |c| matches!(c, Call::Step(Step::ReconfigureService { .. }));
        let trust = choice("0.1.0", Some(true));
        let old = Some(Service { command_line: line(false), running: true });
        let failed = |o: &Outcome, times: usize, hint: bool| matches!(o, Outcome::Failed(cause) if cause.matches("scripted").count() == times && cause.ends_with("; -VirtualDisplay Off installs without the virtual display") == hint);
        let adds = |s: &[Step]| s.iter().any(|s| matches!(s, Step::AddTrust { .. }));
        // The certificate added by this list: no pin, device, package or folder is left, the manifest says `off`
        // with no item, and the service runs on its old command line. A second failed reconfigure is named too.
        for (fail, times) in [(&[RECONFIGURE][..], 1), (&[RECONFIGURE, RECONFIGURE][..], 2)] {
            let (after, s, records, outcome) = ran(shipped(), &trust, &[], fail);
            assert!(adds(&s) && failed(&outcome, times, true), "{outcome:?}");
            assert_eq!((outcome.code(), records, &after.service), (1, vec![OFF], &old));
            assert!(after.trusted_publisher.is_empty() && after.packages.is_empty() && after.devices == shipped().devices && !after.is_dir(SETTINGS_DIR));
            assert_eq!(rest(after), rest(shipped()));
        }
        // The same with the new build's files written first: the build recorded is still the old one, for a re-run.
        let (after, _, records, outcome) = ran(shipped(), &choice("0.2.0", Some(true)), &[], &[RECONFIGURE]);
        assert!(failed(&outcome, 1, true) && records == [OFF] && after.service == old && after.trusted_publisher.is_empty() && after.devices == shipped().devices, "{outcome:?}");
        assert!(on_disk(&after).records.contains(&Record::Build { version: "0.1.0".into(), commit: "abc1234".into() }));
        // The certificate there before, so no `AddTrust` in the list: the same removal, and the certificate stays, recorded `found`.
        let mut found = shipped();
        found.trusted_publisher.insert(SIGNER_THUMBPRINT.into());
        let (after, s, records, outcome) = ran(found.clone(), &trust, &[], &[RECONFIGURE]);
        assert!(!adds(&s) && failed(&outcome, 1, true) && outcome.code() == 1, "{outcome:?}");
        assert!(records.len() == 2 && records.contains(&cert(SIGNER_THUMBPRINT, false)) && records.contains(&OFF), "{records:?}");
        assert!(after.trusted_publisher.contains(SIGNER_THUMBPRINT) && after.service == old);
        assert_eq!(rest(after), rest(found));
        // Every other list fails as before: a re-pin under a kept `trust`, a kept `trust` with nothing redone, a
        // plain upgrade. Nothing is removed, the records stay, and the service runs again on its old command line.
        for (m, version, kept) in [(repinned(cert(SIGNER_THUMBPRINT, true)), "0.1.0", true), (trusted(), "0.2.0", true), (shipped(), "0.2.0", false)] {
            let (after, _, records, outcome) = ran(m.clone(), &choice(version, None), &[], &[RECONFIGURE]);
            assert!(failed(&outcome, 1, false) && outcome.code() == 1, "{outcome:?}");
            assert_eq!(after.service, Some(Service { command_line: line(kept), running: true }));
            assert_eq!((records.len(), records.contains(&pinned()), after.is_dir(SETTINGS_DIR)), (if kept { 6 } else { 0 }, kept, kept), "{records:?}");
            assert_eq!((&after.devices, &after.packages, &after.trusted_publisher), (&m.devices, &m.packages, &m.trusted_publisher));
        }
    }

    /// #1712: a change of choice or pin is refused while the manifest records virtual display items and the
    /// machine's facts were not read; a kept choice under the same pin needs none.
    #[test]
    fn a_change_of_choice_or_pin_is_refused_while_the_machines_facts_are_unread() {
        for (m, o) in [(trusted(), choice("0.1.0", Some(false))), (repinned(cert(SIGNER_THUMBPRINT, true)), choice("0.1.0", None))] {
            let (f, result) = plan_on(m, &o);
            let refusal = result.expect_err("a refusal").to_string();
            assert!(f.steps().is_empty() && refusal.contains("not read"), "{refusal}");
        }
        assert_eq!(plan_on(trusted(), &choice("0.1.0", None)).1, Ok(Vec::new()));
        assert!(plan_on(trusted(), &choice("0.2.0", None)).1.is_ok(), "an upgrade that keeps the choice and the pin");
    }

    /// #1712: the undo puts `vdd off` on disk before its first step, names a reconfigure it had to skip,
    /// and says when a removal waits for a restart.
    #[test]
    fn the_undo_saves_off_first_and_names_a_skipped_reconfigure_and_a_pending_restart() {
        let (mut f, mut manifest, steps) = planned(shipped(), &choice("0.1.0", Some(true)), &[]);
        f.machine.vdd_restart = true;
        [PACKAGE, |c| matches!(c, Call::Observe("program_files_dir", _))].into_iter().for_each(|hit| f.fail(hit, SystemError("scripted".into())));
        let outcome = plan::run(&steps.expect("a plan"), &mut f, &mut manifest);
        let log = f.steps();
        let failed = log.iter().position(|s| matches!(s, Step::InstallVddPackage { .. })).expect("the failed step");
        assert!(matches!(log[failed + 1], Step::WriteManifest { .. }), "{log:?}");
        assert!(matches!(&outcome, Outcome::Failed(cause) if cause.contains("the service is not reconfigured: scripted") && cause.contains("restart Windows to finish")), "{outcome:?}");
        assert!(on_disk(&f.machine).records.contains(&OFF) && f.machine.service.as_ref().is_some_and(|s| s.running) && f.machine.devices == shipped().devices);
    }

    /// #1712: a new `trust` is refused before any step while the settings folder exists, recorded
    /// (an earlier run left it, and Off removes it) or not. A re-pin, whose folder is recorded and in use, goes on.
    #[test]
    fn a_new_trust_is_refused_while_the_settings_folder_exists_recorded_or_not() {
        let folder = |recorded: bool| { let mut m = shipped(); m.dir(SETTINGS_DIR, admin_only()); edited(m, |r| if recorded { r.extend([OFF, Record::VddDir(SETTINGS_DIR.into())]) }) };
        let left = "left by an earlier run: run with -VirtualDisplay Off to remove it, then -VirtualDisplay Trust";
        for (recorded, says) in [(true, left), (true, "by hand"), (false, "the manifest doesn't record it")] {
            let (f, _, result) = planned(folder(recorded), &choice("0.1.0", Some(true)), &[]);
            let refusal = result.expect_err("a refusal").to_string();
            assert!(f.steps().is_empty() && refusal.contains(SETTINGS_DIR) && refusal.contains(says), "{refusal}");
        }
        assert_eq!(ran(repinned(cert(SIGNER_THUMBPRINT, true)), &choice("0.1.0", None), &[], &[]).3, Outcome::Done, "a re-pin");
    }

    /// #1712: an explicit Off over a recorded Off redoes the gated removal of what an undo
    /// left, and is refused while the machine is unread; without the flag a kept Off changes nothing.
    #[test]
    fn an_explicit_off_removes_what_a_recorded_off_still_records_and_no_flag_removes_nothing() {
        let off = choice("0.1.0", Some(false));
        let (f, _, kept) = planned(leftover(), &choice("0.1.0", None), &[]);
        assert!(kept == Ok(Vec::new()) && f.steps().is_empty(), "{kept:?}");
        let refusal = plan_on(leftover(), &off).1.expect_err("unread").to_string();
        assert!(refusal.contains("not read"), "{refusal}");
        let (after, s, records, outcome) = ran(leftover(), &off, &[], &[]);
        let removal = [Step::RemoveVddDevice { instance_id: DEVICE.into() }, Step::DeleteVddPackage { name: "oem0.inf".into() }, Step::RemoveVddSettings, Step::RemoveTrust { thumbprint: SIGNER_THUMBPRINT.into() }];
        assert!(s[0] == Step::StopService && s[1..4] == removal[..3] && s.contains(&removal[3]), "{s:?}");
        assert_eq!((outcome, records, rest(after.clone())), (Outcome::Done, vec![OFF], rest(shipped())));
        assert_eq!(planned(after, &off, &[]).2, Ok(Vec::new()), "nothing is left to redo");
        // No leftover: a certificate recorded `found`, which no removal touches, and a device the machine doesn't show.
        assert_eq!(plan_on(edited(shipped(), |r| r.extend([OFF, cert(SIGNER_THUMBPRINT, false)])), &off).1, Ok(Vec::new()));
        assert_eq!(planned(edited(shipped(), |r| r.extend([OFF, Record::VddDevice(DEVICE.into())])), &off, &[]).2, Ok(Vec::new()));
    }

    /// #1712, #1824: a manifest that records no service, no build or no Uninstall key is what an
    /// earlier run left, not an installation. An install or upgrade over it is refused before any step, whatever the
    /// choice, naming the uninstall that removes what it records.
    #[test]
    fn a_manifest_without_a_service_a_build_or_a_key_is_refused_before_any_step() {
        type Is = fn(&Record) -> bool;
        let drops: [(&str, Is); 3] = [("no service", |r| matches!(r, Record::Service(_))), ("no build", |r| matches!(r, Record::Build { .. })), ("no Uninstall key", |r| matches!(r, Record::Key(_)))];
        for (lacks, drop) in drops {
            for o in [choice("0.2.0", Some(true)), choice("0.1.0", None)] {
                let (f, _, result) = planned(edited(shipped(), |r| r.retain(|x| !drop(x))), &o, &[]);
                let refusal = result.expect_err("a refusal").to_string();
                assert!(f.steps().is_empty() && refusal.contains(lacks) && refusal.contains(&format!("jdv-setup.exe uninstall --manifest \"{MANIFEST}\"")), "{refusal}");
            }
        }
    }
}
