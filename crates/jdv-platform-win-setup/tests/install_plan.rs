//! Preflight and the first-install plan, observed through the fake.

mod common;

use common::{Call, Fake, Machine, Rule, STORE_LOCATION, Service, admin_only, owned_by};
use jdv_platform_win_setup::args::{self, ArgsError, Scope};
use jdv_platform_win_setup::manifest::{Manifest, Record};
use jdv_platform_win_setup::plan::{self, Options, Outcome, Refusal};
#[rustfmt::skip]
use jdv_platform_win_setup::system::{DirAccess, InstallationType, Principal, Security, Step, SystemError, Writer};
use jdv_platform_win_setup::vdd::{CAT, SETTINGS_DIR, SETTINGS_FILE, SIGNER_THUMBPRINT};

const SRC: &str = r"C:\src";
const DIR: &str = r"C:\Program Files\JollyDV";
const DATA: &str = r"C:\ProgramData\JollyDV";
const PF: &str = r"C:\Program Files";
const PD: &str = r"C:\ProgramData";
const USERS: &str = "S-1-5-32-545";
const USER: &str = "S-1-5-21-1000-2000-3000-1001";
/// What `-SelfSignedOk`, which `opts` gives, adds to the service's command line.
const OK: &str = "--self-signed-ok";

#[rustfmt::skip]
fn user() -> Principal { Principal::Other(USER.into()) }
#[rustfmt::skip]
fn at(dir: &str, rel: &str) -> String { format!(r"{dir}\{rel}") }

#[rustfmt::skip]
fn writable_by(sid: &str, inherit_only: bool) -> Security {
    let mut s = admin_only();
    s.writers.push(Writer { principal: Principal::Other(sid.into()), inherit_only });
    s
}

/// `machine()`, changed by `change`.
fn with(change: impl FnOnce(&mut Machine)) -> Machine {
    let mut m = machine();
    change(&mut m);
    m
}

/// A clean machine with an extracted zip at `SRC`, owned and writable by Administrators only.
#[rustfmt::skip]
fn machine() -> Machine {
    let mut m = Machine::clean();
    m.dir(SRC, admin_only());
    for d in ["web", r"web\assets", "licenses"] {
        m.dir(&at(SRC, d), admin_only());
    }
    for f in ["install.ps1", "README-PREVIEW.txt", "jdvd.exe", "jdv-agent.exe", "jdv-setup.exe", "uninstall.ps1",
              "LICENSE.txt", "NOTICE.txt", r"web\index.html", r"web\assets\app.js", r"licenses\third-party-licenses.txt"] {
        m.file(&at(SRC, f), f, admin_only());
    }
    m.ship_vdd(SRC);
    m
}

#[rustfmt::skip]
fn opts() -> Options {
    Options { source: SRC.into(), version: "0.2.0".into(), commit: "abc1234".into(), openh264: false, remote_address: Some("Any".into()), jdvd_args: None, vdd_trust: None, self_signed_ok: true }
}
#[rustfmt::skip]
fn trust() -> Options { Options { vdd_trust: Some(true), jdvd_args: Some("--max-fps 30".into()), ..opts() } }

/// Observes the fake machine (the virtual display's facts only on a `trust` run), then plans; the fake is returned
/// to show that no step ran.
fn plan_on(m: Machine, o: &Options) -> (Fake, Result<Vec<Step>, Refusal>) {
    let mut f = Fake::new(m);
    let mut obs = plan::observe(&mut f, &o.source).expect("observe");
    if o.vdd_trust == Some(true) {
        plan::observe_vdd(&mut f, &mut obs, &o.source, true).expect("observe");
    }
    (f, plan::install(&obs, o))
}

/// Refused, with no step attempted, and the refusal naming `names` in its message.
fn refused(m: Machine, o: &Options, names: &str) -> Refusal {
    let (f, result) = plan_on(m, o);
    assert!(f.steps().is_empty(), "{:?}", f.steps());
    let refusal = result.expect_err("a refusal");
    assert!(refusal.to_string().contains(names), "{refusal}");
    refusal
}

#[test]
#[rustfmt::skip]
fn a_clean_machine_gives_the_first_install_list_in_order() {
    let (f, result) = plan_on(machine(), &opts());
    let steps = result.expect("a plan");
    assert!(f.steps().is_empty());
    let dir = |rel: &str| Step::CreateDir { path: at(DIR, rel), access: DirAccess::Install };
    let file = |rel: &str| Step::WriteFile { from: at(SRC, rel), to: at(DIR, rel) };
    let want = vec![
        Step::CreateDir { path: DIR.into(), access: DirAccess::Install },
        Step::WriteManifest { path: at(DIR, "setup-manifest.txt") },
        file("LICENSE.txt"), file("NOTICE.txt"), file("jdv-agent.exe"), file("jdv-setup.exe"), file("jdvd.exe"),
        dir("licenses"), file(r"licenses\third-party-licenses.txt"),
        file("uninstall.ps1"),
        dir("vdd"), file(r"vdd\MttVDD.dll"), file(r"vdd\MttVDD.inf"), file(r"vdd\mttvdd.cat"), file(r"vdd\vdd_settings.xml"),
        dir("web"), dir(r"web\assets"), file(r"web\assets\app.js"), file(r"web\index.html"),
        Step::CreateDir { path: DATA.into(), access: DirAccess::Data },
        Step::CreateService { command_line: args::command_line(DIR, DATA, &[OK.into()]) },
        Step::SetServiceSid,
        Step::AddRule { program: at(DIR, "jdvd.exe"), scope: Scope::Any },
        Step::WriteUninstallKey { version: "0.2.0".into(), commit: "abc1234".into(), install_dir: DIR.into() },
        Step::StartService,
    ];
    assert_eq!(steps, want);
    let list = plan::change_list(&steps);
    assert_eq!(list.lines().count(), steps.len());
    for (line, step) in list.lines().zip(&steps) {
        assert_eq!(line, step.to_string());
    }
}

#[test]
#[rustfmt::skip]
fn openh264_scope_and_operator_tokens_reach_their_steps() {
    let o = Options { openh264: true, remote_address: Some("2001:db8::/32".into()), jdvd_args: Some("--max-fps 30".into()), ..opts() };
    let steps = plan_on(machine(), &o).1.expect("a plan");
    let data = steps.iter().position(|s| matches!(s, Step::CreateDir { path, .. } if path == DATA)).unwrap();
    let tokens = ["--max-fps".to_owned(), "30".to_owned(), OK.to_owned()];
    assert_eq!(steps[data + 1..data + 3], [
        Step::EnableOpenH264 { target: at(DIR, "openh264.dll") },
        Step::CreateService { command_line: args::command_line(DIR, DATA, &tokens) },
    ]);
    let scope = Scope::List(vec!["2001:db8::/32".into()]);
    assert!(steps.contains(&Step::AddRule { program: at(DIR, "jdvd.exe"), scope }));
}

#[test]
#[rustfmt::skip]
fn not_elevated_server_core_and_an_old_build_refuse() {
    assert_eq!(refused(with(|m| m.elevated = false), &opts(), "elevated"), Refusal::NotElevated);
    let core = with(|m| m.installation_type = InstallationType::ServerCore);
    assert_eq!(refused(core, &opts(), "Server Core"), Refusal::ServerCore);
    assert_eq!(refused(with(|m| m.build = 26099), &opts(), "26099"), Refusal::BuildTooOld(26099));
    let client = with(|m| m.installation_type = InstallationType::Client);
    assert!(plan_on(client, &opts()).1.is_ok(), "a client edition goes on");
}

#[test]
#[rustfmt::skip]
fn each_pre_existing_object_refuses() {
    let service = Service { command_line: "x".into(), running: false };
    let rule = Rule { program: "x".into(), scope: Scope::Any, enabled: true };
    type Make<'a> = &'a dyn Fn(&mut Machine);
    let cases: [(Make, &str); 5] = [
        (&|m| m.service = Some(service.clone()), "service jdvd"),
        (&|m| m.dir(DIR, admin_only()), DIR),
        (&|m| m.dir(DATA, owned_by(user())), DATA),
        (&|m| m.rule = Some(rule.clone()), "jollydv-tcp-8443-in"),
        (&|m| m.uninstall_key = Some(("0.1.0".into(), DIR.into())), "Uninstall key JollyDV"),
    ];
    for (make, name) in cases {
        assert!(matches!(refused(with(make), &opts(), name), Refusal::Exists(_)));
    }
}

#[test]
#[rustfmt::skip]
fn the_install_directorys_parent_must_be_ours_alone() {
    let r = refused(with(|m| m.dir(PF, writable_by(USERS, false))), &opts(), USERS);
    assert!(matches!(r, Refusal::Writer { ref path, .. } if path == PF));
    let r = refused(with(|m| m.dir(PF, owned_by(user()))), &opts(), USER);
    assert!(matches!(r, Refusal::Owner { ref path, .. } if path == PF));
}

#[test]
#[rustfmt::skip]
fn a_source_writable_or_owned_by_others_refuses() {
    let (app, jdvd, web) = (at(SRC, r"web\assets\app.js"), at(SRC, "jdvd.exe"), at(SRC, "web"));
    let cases: [(&str, Security, &str); 4] = [
        (SRC, writable_by(USERS, false), "writable"),
        (&app, writable_by(USERS, false), "writable"),
        (&jdvd, owned_by(user()), "owned"), // its access list stays admin-only
        (&web, owned_by(user()), "owned"),
    ];
    for (path, security, what) in cases {
        let r = refused(with(|m| m.entries.get_mut(path).unwrap().security = security), &opts(), path);
        assert!(r.to_string().contains(what), "{r}");
        assert!(matches!(r, Refusal::Writer { path: ref p, .. } | Refusal::Owner { path: ref p, .. } if p == path), "{r:?}");
    }
}

/// An install that nothing refuses looks up no account, however many objects name another principal; a refusal
/// looks up the one it prints.
#[test]
#[rustfmt::skip]
fn only_a_printed_principal_is_looked_up() {
    use std::sync::{Arc, Mutex};
    let asked = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = Arc::clone(&asked);
    jdv_platform_win_setup::access::set_account_lookup(move |sid: &str| { log.lock().unwrap().push(sid.to_owned()); Some(r"EXAMPLE\someone".into()) });
    let readable = |m: &mut Machine| m.entries.iter_mut().filter(|(p, _)| p.starts_with(SRC)).for_each(|(_, e)| e.security.readers.push(user()));
    let (_, result) = plan_on(with(readable), &opts());
    assert!(result.is_ok() && asked.lock().unwrap().is_empty(), "{result:?} {:?}", asked.lock().unwrap());
    let r = refused(with(|m| { readable(m); m.entries.get_mut(&at(SRC, "jdvd.exe")).unwrap().security = writable_by(USER, false); }), &opts(), USER);
    assert!(r.to_string().contains(&format!(r"EXAMPLE\someone ({USER})")), "{r}");
    assert_eq!(*asked.lock().unwrap(), [USER]);
}

#[test]
fn an_inherit_only_entry_for_another_principal_is_accepted() {
    let m = with(|m| m.entries.get_mut(SRC).unwrap().security = writable_by(USERS, true));
    assert!(plan_on(m, &opts()).1.is_ok());
}

#[test]
fn a_reparse_point_below_the_source_refuses() {
    let link = at(SRC, r"web\assets");
    let r = refused(with(|m| m.reparse(&link)), &opts(), &link);
    assert_eq!(r, Refusal::ReparsePoint(link));
}

/// The service serves every address, so an install wants a certificate or `-SelfSignedOk`, before any change.
#[test]
#[rustfmt::skip]
fn an_install_wants_a_certificate_or_self_signed_ok() {
    let given = |args: Option<&str>, ok| Options { jdvd_args: args.map(Into::into), self_signed_ok: ok, ..opts() };
    for args in [None, Some("--max-fps 30")] {
        let r = refused(machine(), &given(args, false), "--tls-cert");
        assert!(r == Refusal::Args(ArgsError::NoCertificate) && r.to_string().contains("-SelfSignedOk"), "{r}");
    }
    let line = |o: &Options| plan_on(machine(), o).1.expect("a plan").into_iter()
        .find_map(|s| if let Step::CreateService { command_line } = s { Some(command_line) } else { None }).expect("the service");
    let ours = r#" --listen "0.0.0.0:8443" --data-dir "C:\ProgramData\JollyDV""#;
    assert!(line(&given(Some("--tls-cert c --tls-key k"), false)).ends_with(&format!("{ours} --tls-cert c --tls-key k")));
    assert!(line(&given(None, true)).ends_with(&format!("{ours} --self-signed-ok")));
    // The operator's own `--listen` and acceptance are kept as written, and nothing is added.
    let own = line(&given(Some("--self-signed-ok --listen [::]:8443"), true));
    assert!(own.ends_with(r#"--data-dir "C:\ProgramData\JollyDV" --self-signed-ok --listen [::]:8443"#) && !own.contains("0.0.0.0"), "{own}");
}

/// A first install wants `-RemoteAddress`, before any change: a list, or the word `Any` for every address.
#[test]
#[rustfmt::skip]
fn a_first_install_wants_its_firewall_scope() {
    let given = |scope: Option<&str>| Options { remote_address: scope.map(Into::into), ..opts() };
    let r = refused(machine(), &given(None), "-RemoteAddress");
    assert!(r == Refusal::Args(ArgsError::NoScope) && r.to_string().contains("Any") && r.to_string().contains("every address"), "{r}");
    let rule = |scope: &str| plan_on(machine(), &given(Some(scope))).1.expect("a plan").into_iter()
        .find_map(|s| if let Step::AddRule { scope, .. } = s { Some(scope) } else { None }).expect("the rule");
    assert_eq!((rule("Any"), rule("any")), (Scope::Any, Scope::Any));
    assert_eq!(rule("2001:db8::/32, 2001:db8::1"), Scope::List(vec!["2001:db8::/32".into(), "2001:db8::1".into()]));
    // `Any` is a word of its own, and the only way to every address.
    assert!(matches!(refused(machine(), &given(Some("2001:db8::/32,Any")), "Any"), Refusal::Args(ArgsError::Scope { .. })));
    assert!(matches!(refused(machine(), &given(Some("0.0.0.0/0,::/0")), "write Any"), Refusal::Args(ArgsError::Scope { .. })));
}

#[test]
#[rustfmt::skip]
fn a_bad_operator_token_and_a_bad_scope_refuse() {
    let o = Options { jdvd_args: Some("--max-fps 30 --foreground".into()), ..opts() };
    assert!(matches!(refused(machine(), &o, "--foreground"), Refusal::Args(ArgsError::Token { .. })));
    let o = Options { remote_address: Some("2001:db8::/32,nowhere".into()), ..opts() };
    assert!(matches!(refused(machine(), &o, "nowhere"), Refusal::Args(ArgsError::Scope { .. })));
}

/// NOTICE.txt is copied on install and on an upgrade, recorded, and removed by the uninstall.
#[test]
#[rustfmt::skip]
fn notice_is_copied_on_install_and_upgrade_and_removed_by_uninstall() {
    let (notice, path) = (Step::WriteFile { from: at(SRC, "NOTICE.txt"), to: at(DIR, "NOTICE.txt") }, at(DIR, "NOTICE.txt"));
    let manifest_path = at(DIR, "setup-manifest.txt");
    let mut f = Fake::new(machine());
    let obs = plan::observe(&mut f, SRC).expect("observe");
    let steps = plan::install(&obs, &opts()).expect("a plan");
    assert!(steps.contains(&notice), "{steps:?}");
    assert_eq!(plan::run(&steps, &mut f, &mut Manifest::default()), Outcome::Done);
    assert!(f.machine.file_text(&path).is_some());

    // As 0.1.0 left it, from a zip without NOTICE.txt: neither the file nor its record.
    let text = f.machine.file_text(&manifest_path).expect("a manifest").to_owned();
    let mut old = Manifest::parse(&text, PF, PD).expect("parses");
    assert!(old.records.contains(&Record::File(path.clone())));
    old.records.retain(|r| *r != Record::File(path.clone()));
    old.records.iter_mut().for_each(|r| if let Record::Build { version, .. } = r { *version = "0.1.0".into() });
    f.machine.file(&manifest_path, &old.to_text().expect("a manifest"), admin_only());
    f.machine.entries.remove(&path);
    let obs = plan::observe(&mut f, SRC).expect("observe");
    let mut m = obs.manifest.clone().expect("a manifest");
    let steps = plan::upgrade(&obs, &m, &opts()).expect("a plan");
    assert!(steps.contains(&notice), "{steps:?}");
    assert_eq!(plan::run(&steps, &mut f, &mut m), Outcome::Done);
    assert!(m.records.contains(&Record::File(path.clone())) && f.machine.file_text(&path).is_some());

    let steps = plan::uninstall(&m, false, PF, PD, None).expect("an uninstall list");
    assert!(steps.contains(&Step::DeleteFile { path: path.clone() }), "{steps:?}");
    assert_eq!(plan::run(&steps, &mut f, &mut m), Outcome::Done);
    assert!(f.machine.file_text(&path).is_none());
}

#[test]
fn a_source_missing_a_shipped_file_refuses() {
    let agent = at(SRC, "jdv-agent.exe");
    let r = refused(with(|m| _ = m.entries.remove(&agent)), &opts(), &agent);
    assert_eq!(r, Refusal::Missing(agent));
}

/// A `trust` first install on `m`, run with a scripted failure of the first call each of `fail` matches.
#[rustfmt::skip]
fn run_trust(m: Machine, fail: &[fn(&Call) -> bool]) -> (Fake, Outcome) {
    let (mut f, steps) = plan_on(m, &trust());
    fail.iter().for_each(|hit| f.fail(*hit, SystemError("scripted".into())));
    let outcome = plan::run(&steps.expect("a plan"), &mut f, &mut Manifest::default());
    (f, outcome)
}

/// The manifest on the fake's disk, which must parse.
#[rustfmt::skip]
fn on_disk(f: &Fake) -> Vec<Record> { Manifest::parse(f.machine.file_text(&at(DIR, "setup-manifest.txt")).expect("a manifest"), PF, PD).expect("parses").records }

const ADD_TRUST: fn(&Call) -> bool = |c| matches!(c, Call::Step(Step::AddTrust { .. }));
const PACKAGE: fn(&Call) -> bool = |c| matches!(c, Call::Step(Step::InstallVddPackage { .. }));

/// `trust` is the Off list with the trust and driver steps before the service, whose
/// command line gains the mode; Off never reads the virtual display's facts (#1712).
#[test]
#[rustfmt::skip]
fn trust_adds_the_trust_and_driver_steps_before_the_service() {
    let (f, off) = plan_on(machine(), &Options { vdd_trust: Some(false), ..trust() });
    assert!(!f.log.iter().any(|c| matches!(c, Call::Observe("vdd" | "catalog", _))), "{:?}", f.log);
    let (off, on) = (off.expect("a plan"), plan_on(machine(), &trust()).1.expect("a plan"));
    let i = off.iter().position(|s| matches!(s, Step::CreateService { .. })).unwrap();
    let vdd = |name: &str| at(DIR, &format!(r"vdd\{name}"));
    let tokens = ["--display-mode".to_owned(), "1920x1080".to_owned(), "--max-fps".to_owned(), "30".to_owned(), OK.to_owned()];
    assert_eq!(on[i..i + 6], [
        Step::AddTrust { catalog: vdd("mttvdd.cat"), thumbprint: SIGNER_THUMBPRINT.into() },
        Step::CreateVddDir, Step::WriteVddSettings { from: vdd("vdd_settings.xml") },
        Step::CreateVddDevice { inf: vdd("MttVDD.inf") }, Step::InstallVddPackage { inf: vdd("MttVDD.inf") },
        Step::CreateService { command_line: args::command_line(DIR, DATA, &tokens) },
    ]);
    assert_eq!((&on[..i], &on[i + 6..]), (&off[..i], &off[i + 1..]));
    // A certificate that is there already is used: no `AddTrust`, the rest the same.
    let found = plan_on(with(|m| _ = m.trusted_publisher.insert(SIGNER_THUMBPRINT.into())), &trust()).1.expect("a plan");
    assert_eq!((&found[..i], &found[i..]), (&on[..i], &on[i + 1..]));
}

/// Each item is recorded as made, in a manifest that reads back; Root is never touched.
#[test]
#[rustfmt::skip]
fn a_trust_install_records_each_item_and_off_records_the_choice() {
    let (f, outcome) = run_trust(machine(), &[]);
    assert_eq!(outcome, Outcome::Done);
    let (records, cert) = (on_disk(&f), |added| Record::VddCert { thumbprint: SIGNER_THUMBPRINT.into(), added });
    for want in [Record::Vdd { trust: true, catalog_sha256: Some(CAT.sha256.into()) }, cert(true), Record::VddDir(SETTINGS_DIR.into()),
                 Record::VddFile(SETTINGS_FILE.into()), Record::VddDevice(r"ROOT\DISPLAY\0000".into()),
                 Record::VddPackage("oem0.inf".into()), Record::JdvdArgs("--max-fps 30 --self-signed-ok".into())] {
        assert!(records.contains(&want), "{want:?} in {records:?}");
    }
    assert!(f.machine.service.as_ref().unwrap().command_line.ends_with(r#"" --display-mode 1920x1080 --max-fps 30 --self-signed-ok"#));
    assert_eq!(f.machine.root, Machine::clean().root);
    // Off: the plain install, and the choice recorded.
    let (mut f, steps) = plan_on(machine(), &opts());
    assert_eq!(plan::run(&steps.expect("a plan"), &mut f, &mut Manifest::default()), Outcome::Done);
    let text = f.machine.file_text(&at(DIR, "setup-manifest.txt")).unwrap();
    assert_eq!(text.lines().filter(|l| l.starts_with("vdd")).collect::<Vec<_>>(), ["vdd\toff"]);
    assert_eq!(f.machine.devices, Machine::clean().devices);
    // A certificate already there is recorded `found`; a restart Windows asks for is exit code 3010.
    let (f, outcome) = run_trust(with(|m| { m.trusted_publisher.insert(SIGNER_THUMBPRINT.into()); m.vdd_restart = true; }), &[]);
    assert_eq!((outcome.code(), on_disk(&f).contains(&cert(false)), f.steps().iter().any(|s| matches!(s, Step::AddTrust { .. }))), (3010, true, false));
}

/// A `trust` run's refusals: it stops before any change, naming the cause and `-VirtualDisplay Off`.
#[test]
#[rustfmt::skip]
fn a_trust_run_refuses_before_any_change_naming_the_cause_and_off() {
    let (dll, cat, other) = (at(SRC, r"vdd\MttVDD.dll"), at(SRC, r"vdd\mttvdd.cat"), "A".repeat(40));
    type Make<'a> = &'a dyn Fn(&mut Machine);
    let cases: [(Make, &str); 8] = [
        (&|m| m.adapter(r"ROOT\DISPLAY\0007", "", "", &[r"root\mttvdd"]), r"ROOT\DISPLAY\0007"),
        (&|m| _ = m.packages.insert("oem7.inf".into(), STORE_LOCATION.into()), "oem7.inf"),
        (&|m| m.dir(SETTINGS_DIR, admin_only()), SETTINGS_DIR),
        (&|m| _ = m.entries.remove(&dll), &dll),
        (&|m| m.file(&cat, "00", admin_only()), &cat),
        (&|m| m.catalog.status = Err("CERT_E_UNTRUSTEDROOT".into()), "CERT_E_UNTRUSTEDROOT"),
        (&|m| m.catalog.signer_thumbprint = Some(other.clone()), &other),
        (&|m| m.adapter(r"PCI\VEN_0001&DEV_0002\3", "Example GPU", "examplegpu", &[r"PCI\VEN_0001&DEV_0002"]), "Example GPU"),
    ];
    for (make, name) in cases {
        let r = refused(with(make), &trust(), name);
        assert!(matches!(r, Refusal::Vdd(_)) && r.to_string().contains("-VirtualDisplay Off"), "{r}");
    }
    // The Remote Display Adapter, there while an RDP session is connected, beside the Basic Display Adapter passes.
    let rdp = r"SWD\RemoteDisplayEnum\RdpIdd_IndirectDisplay&SessionId_0002";
    let m = with(|m| m.adapter(rdp, "Microsoft Remote Display Adapter", "IndirectKmd", &["RdpIdd_IndirectDisplay"]));
    assert!(plan_on(m, &trust()).1.is_ok());
    // A `trust` plan without the facts read is refused, not planned on defaults.
    let obs = plan::observe(&mut Fake::new(machine()), SRC).expect("observe");
    assert!(matches!(plan::install(&obs, &trust()), Err(Refusal::Vdd(_))));
}

/// The new service gets its SID type before it starts; a failure there rolls the whole install back, and the
/// cause names the step.
#[test]
#[rustfmt::skip]
fn the_new_service_gets_an_unrestricted_sid_and_a_failure_there_rolls_back() {
    let (mut f, steps) = plan_on(machine(), &opts());
    let run = |f: &mut Fake| plan::run(steps.as_ref().expect("a plan"), f, &mut Manifest::default());
    assert_eq!(run(&mut f), Outcome::Done);
    assert!(f.machine.service_sid && f.machine.service.as_ref().is_some_and(|s| s.running));
    let mut f = Fake::new(machine());
    f.fail(|c| matches!(c, Call::Step(Step::SetServiceSid)), SystemError("ChangeServiceConfig2W(SERVICE_CONFIG_SERVICE_SID_INFO): error 87 (87)".into()));
    let outcome = run(&mut f);
    assert!(matches!(&outcome, Outcome::Failed(c) if c.starts_with("set service jdvd's SID type to unrestricted") && c.contains("error 87")), "{outcome:?}");
    assert_eq!(f.machine, machine());
    assert!(!f.steps().contains(&Step::StartService), "{:?}", f.steps());
}

/// A failure at each new step, or later, undoes the virtual display's steps too (the install's rollback).
#[test]
#[rustfmt::skip]
fn a_failure_at_each_new_step_leaves_the_machine_as_before() {
    let fails: [fn(&Call) -> bool; 6] = [
        ADD_TRUST, |c| matches!(c, Call::Step(Step::CreateVddDir)), |c| matches!(c, Call::Step(Step::WriteVddSettings { .. })),
        |c| matches!(c, Call::Step(Step::CreateVddDevice { .. })), PACKAGE, |c| matches!(c, Call::Step(Step::AddRule { .. })),
    ];
    for hit in fails {
        let (f, outcome) = run_trust(machine(), &[hit]);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert_eq!(f.machine, machine());
    }
    // A certificate that was there before stays.
    let found = with(|m| _ = m.trusted_publisher.insert(SIGNER_THUMBPRINT.into()));
    assert_eq!(run_trust(found.clone(), &[PACKAGE]).0.machine, found);
}

/// #1712: a device that didn't start within the wait fails the step only after its package is recorded, on
/// disk, so the rollback deletes the package and removes the device. When Windows asks for a restart the device
/// starts then: the wait's result doesn't count, and the exit code is 3010.
#[test]
#[rustfmt::skip]
fn a_device_that_did_not_start_fails_the_run_after_its_package_is_recorded() {
    let (stuck, package) = (with(|m| m.vdd_stuck = true), Record::VddPackage("oem0.inf".into()));
    let (f, outcome) = run_trust(stuck.clone(), &[]);
    assert!(matches!(&outcome, Outcome::Failed(cause) if cause.contains("problem code 10")), "{outcome:?}");
    assert!(f.steps().contains(&Step::DeleteVddPackage { name: "oem0.inf".into() }), "{:?}", f.steps());
    assert_eq!(f.machine, stuck);
    // The rollback is stopped at its first step, the device's removal: the package is on disk by then.
    let (f, _) = run_trust(stuck, &[|c| matches!(c, Call::Step(Step::RemoveVddDevice { .. }))]);
    assert!(on_disk(&f).contains(&package), "{:?}", on_disk(&f));
    let (f, outcome) = run_trust(with(|m| (m.vdd_stuck, m.vdd_restart) = (true, true)), &[]);
    assert_eq!((outcome.code(), on_disk(&f).contains(&package)), (3010, true));
}

const DEVICE: fn(&Call) -> bool = |c| matches!(c, Call::Step(Step::CreateVddDevice { .. }));

/// #1742: a registration that fails once the instance ID was read fails the step only after the
/// device is recorded, on disk, so the rollback removes the node Windows made; the cause is the registration's.
#[test]
#[rustfmt::skip]
fn a_failed_registration_fails_the_run_after_its_device_is_recorded() {
    let (unregistered, node) = (with(|m| m.vdd_unregistered = true), r"ROOT\DISPLAY\0000");
    let (f, outcome) = run_trust(unregistered.clone(), &[]);
    assert!(matches!(&outcome, Outcome::Failed(cause) if cause.contains("DIF_REGISTERDEVICE")), "{outcome:?}");
    assert!(f.steps().contains(&Step::RemoveVddDevice { instance_id: node.into() }), "{:?}", f.steps());
    assert_eq!(f.machine, unregistered);
    // The rollback is stopped at its first step, the device's removal: the device is on disk by then.
    let (f, _) = run_trust(unregistered, &[|c| matches!(c, Call::Step(Step::RemoveVddDevice { .. }))]);
    assert!(on_disk(&f).contains(&Record::VddDevice(node.into())), "{:?}", on_disk(&f));
}

/// #1742: when the manifest write that follows a failed registration or start fails too, the cause holds
/// both texts, the step's first.
#[test]
#[rustfmt::skip]
fn a_failed_write_after_a_failed_step_names_both_errors() {
    type Make<'a> = &'a dyn Fn(&mut Machine);
    type Hit = fn(&Call) -> bool;
    let cases: [(Make, Hit, &str); 2] = [(&|m| m.vdd_unregistered = true, DEVICE, "DIF_REGISTERDEVICE"), (&|m| m.vdd_stuck = true, PACKAGE, "problem code 10")];
    for (make, step, shown) in cases {
        let (mut f, steps) = plan_on(with(make), &trust());
        let mut after = false; // the first write after the step fails
        f.fail(move |c| { let hit = after && matches!(c, Call::Step(Step::WriteManifest { .. })); after |= step(c); hit }, SystemError("disk full".into()));
        let outcome = plan::run(&steps.expect("a plan"), &mut f, &mut Manifest::default());
        let Outcome::Failed(cause) = &outcome else { panic!("{outcome:?}") };
        let (first, then) = (cause.find(shown), cause.find("disk full"));
        assert!(first.is_some() && then.is_some() && first < then, "{cause}");
    }
}

/// #1712: the certificate is recorded `added`, on disk, before it is added. An entry that appeared since
/// preflight (`CRYPT_E_EXISTS`) rewrites that record to `found` before the rollback, which leaves the certificate.
#[test]
#[rustfmt::skip]
fn the_certificate_is_recorded_before_the_add_and_found_when_it_appeared() {
    let certs = |f: &Fake| on_disk(f).into_iter().filter(|r| matches!(r, Record::VddCert { .. })).collect::<Vec<_>>();
    let cert = |added| vec![Record::VddCert { thumbprint: SIGNER_THUMBPRINT.into(), added }];
    // The add fails, and then the rollback's first step, the certificate's removal: what is on disk is `added`.
    let (f, _) = run_trust(machine(), &[ADD_TRUST, |c| matches!(c, Call::Step(Step::RemoveTrust { .. }))]);
    assert_eq!(certs(&f), cert(true));
    // The entry appears, and the rollback's first step fails: what is on disk is `found`, once.
    let appears = with(|m| m.trust_appears = true);
    let (f, outcome) = run_trust(appears.clone(), &[|c| matches!(c, Call::Step(Step::DeleteFile { .. }))]);
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
    assert_eq!(certs(&f), cert(false));
    // The whole rollback never removes it: the other party's certificate is the only difference.
    let (f, _) = run_trust(appears, &[]);
    assert!(!f.steps().iter().any(|s| matches!(s, Step::RemoveTrust { .. })), "{:?}", f.steps());
    assert_eq!(f.machine, with(|m| _ = m.trusted_publisher.insert(SIGNER_THUMBPRINT.into())));
}

/// #1712: an instance ID or published name outside the forms `Manifest::parse` accepts fails the run and is never
/// recorded, so the manifest on disk still reads back (the rollback is stopped at its first step to show it).
#[test]
#[rustfmt::skip]
fn a_surprising_instance_id_or_published_name_fails_and_is_not_recorded() {
    type Make<'a> = &'a dyn Fn(&mut Machine);
    let cases: [(Make, &str); 2] = [(&|m| m.device_id = Some(r"ROOT\MONITOR\0000".into()), "MONITOR"), (&|m| m.package_name = Some("oem1.inf.bak".into()), "oem1.inf.bak")];
    for (make, odd) in cases {
        let (f, outcome) = run_trust(with(make), &[|c| matches!(c, Call::Step(Step::RemoveVddDevice { .. } | Step::RemoveVddSettings))]);
        assert!(matches!(&outcome, Outcome::Failed(cause) if cause.contains(odd)), "{outcome:?}");
        assert!(!on_disk(&f).is_empty() && !f.machine.file_text(&at(DIR, "setup-manifest.txt")).unwrap().contains(odd));
    }
}
