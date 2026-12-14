//! The command line of `jdv-setup`.
//!
//! A refusal is a [`UsageError`] naming what is wrong; the caller prints it and exits with [`USAGE_EXIT_CODE`].
//! A flag's value is whatever follows it, so `--jdvd-args "--max-fps 30"` works. [`run_cli`] is the program: it
//! parses, plans, asks and runs through a [`System`], and gives the run's exit code. The virtual display's choice is
//! `--virtual-display trust|off`, else the recorded choice, else the question, else Off.

use std::fmt;

use crate::manifest::{Manifest, Record};
use crate::names::INSTALL_DIR_NAME;
use crate::openh264::{CISCO_NOTICE, PIN};
use crate::plan::{self, MANIFEST_NAME, MIN_BUILD, Options, Outcome};
use crate::system::{InstallationType, Observed, Step, System};
use crate::vdd;

/// The exit code of a usage error.
pub const USAGE_EXIT_CODE: i32 = 2;

/// The virtual display's flag.
const VIRTUAL_DISPLAY: &str = "--virtual-display";

/// The OpenH264 question, Cisco's sentence exactly on a line of its own, the prompt last.
#[rustfmt::skip]
const QUESTION: [&str; 5] = [
    "H.264 (optional): jdvd sends H.264 to browsers that decode it, and VP9 otherwise.",
    "It needs Cisco's OpenH264, fetched from Cisco and checked against its pinned SHA-256; change the answer later with install.ps1 -OpenH264 Yes or No.",
    "Cisco's patent licence notice covers personal use \"OR OTHER USES IN WHICH IT DOES NOT RECEIVE REMUNERATION\" (its words).",
    CISCO_NOTICE,
    "Fetch Cisco's OpenH264? [y/N]",
];

/// Runs `jdv-setup` with the arguments after the program name: 0 done, 3010 restart needed, 1 failed with the cause
/// printed, 2 usage.
pub fn run_cli<I: IntoIterator<Item = String>>(args: I, sys: &mut dyn System) -> i32 {
    let command = match parse(args) {
        Ok(c) => c,
        Err(e) => {
            sys.print(&e.to_string());
            return USAGE_EXIT_CODE;
        }
    };
    dispatch(command, sys).unwrap_or_else(|cause| {
        sys.print(&format!("jdv-setup: {cause}"));
        1
    })
}

fn text(e: impl fmt::Display) -> String {
    e.to_string()
}

/// `%ProgramFiles%\JollyDV\<name>`, the program data directory, and the program files directory.
fn installed(sys: &mut dyn System, name: &str) -> Result<(String, String, String), String> {
    let (pf, pd) = (
        sys.program_files_dir().map_err(text)?,
        sys.program_data_dir().map_err(text)?,
    );
    let path = format!(
        r"{}\{INSTALL_DIR_NAME}\{name}",
        pf.trim_end_matches(['\\', '/'])
    );
    Ok((path, pf, pd))
}

/// The manifest at `path`, parsed against the two parents.
fn read(sys: &mut dyn System, path: &str, pf: &str, pd: &str) -> Result<Manifest, String> {
    let found = sys.read_manifest(path).map_err(text)?;
    let t = found.ok_or_else(|| format!("no manifest at {path}: nothing installed"))?;
    Manifest::parse(&t, pf, pd).map_err(text)
}

/// A `y` or `yes` in any case; anything else, the end of input or a read error is No.
fn answered_yes(sys: &mut dyn System) -> bool {
    let line = sys.read_line().ok().flatten().unwrap_or_default();
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Untested: a build of 26100 or later that isn't Server 2025 (Server Core is refused by preflight).
#[rustfmt::skip]
fn untested(obs: &Observed) -> bool {
    obs.build >= MIN_BUILD && match obs.installation_type {
        InstallationType::Client => true,
        InstallationType::Server => obs.build != MIN_BUILD,
        InstallationType::ServerCore => false,
    }
}

/// The change list, then consent: `--yes`, or a `y` at `Proceed? [y/N]` on a terminal.
fn consent(sys: &mut dyn System, steps: &[Step], yes: bool) -> Result<(), String> {
    for step in steps {
        sys.print(&step.to_string());
    }
    if yes {
        return Ok(());
    }
    if !sys.is_terminal() {
        return Err("no console to ask on and no --yes (install.ps1 -Yes): nothing changed".into());
    }
    sys.print("Proceed? [y/N]");
    match answered_yes(sys) {
        true => Ok(()),
        false => Err("not confirmed: nothing changed".into()),
    }
}

/// Reads the virtual display's facts into `obs` (#1712): only for a `trust`, for recorded items or to ask the
/// question, so never for an Off run. A failure is a warning: the plan then refuses whatever needs them.
#[rustfmt::skip]
fn vdd_facts(sys: &mut dyn System, obs: &mut Observed, source: &str, trust: bool) {
    if let Err(e) = plan::observe_vdd(sys, obs, source, trust) { sys.print(&format!("warning: the virtual display's facts can't be read: {e}")); }
}

/// Prints the outcome and gives its exit code; `vdd`: the run installed the virtual display's driver.
#[rustfmt::skip]
fn report(sys: &mut dyn System, outcome: &Outcome, vdd: bool) -> i32 {
    sys.print(&match outcome {
        Outcome::Done => "done".to_owned(),
        Outcome::Restart if vdd => "done; restart Windows to finish: the virtual display appears after the restart".to_owned(),
        Outcome::Restart => "done; restart Windows to finish".to_owned(),
        Outcome::Failed(cause) => format!("jdv-setup: failed: {cause}"),
    });
    outcome.code()
}

#[rustfmt::skip]
fn dispatch(command: Command, sys: &mut dyn System) -> Result<i32, String> {
    match command {
        Command::Install { source, openh264, virtual_display, remote_address, jdvd_args, self_signed_ok, yes } => {
            let mut obs = plan::observe(sys, &source).map_err(text)?;
            if untested(&obs) {
                sys.print(&format!("untested: Windows build {} that isn't Server 2025; going on", obs.build));
            }
            let mut opts = Options { source, version: env!("CARGO_PKG_VERSION").into(), commit: plan::BUILD_COMMIT.into(), openh264: false, remote_address, jdvd_args, vdd_trust: virtual_display, self_signed_ok };
            let plan = |obs: &Observed, o: &Options| match &obs.manifest { None => plan::install(obs, o), Some(m) => plan::upgrade(obs, m, o) };
            // The choice: the flag, else the recorded one. The facts are read before a plan that can need them (#1712).
            let records = || obs.manifest.iter().flat_map(|m| &m.records);
            let known = virtual_display.or(records().rev().find_map(|r| match r { Record::Vdd { trust, .. } => Some(*trust), _ => None }));
            let items = records().any(|r| matches!(r, Record::Vdd { trust: true, .. } | Record::VddCert { .. } | Record::VddDir(_) | Record::VddFile(_) | Record::VddDevice(_) | Record::VddPackage(_)));
            if known == Some(true) || items { vdd_facts(sys, &mut obs, &opts.source, known == Some(true)); }
            // Preflight refuses before the question is asked.
            plan(&obs, &opts).map_err(|r| format!("refused: {r}"))?;
            let recorded = obs.manifest.iter().flat_map(|m| &m.records).rev().find_map(|r| match r {
                Record::OpenH264 { on, .. } => Some(*on), _ => None,
            });
            let asked = openh264.is_none() && recorded.is_none() && sys.is_terminal();
            if asked {
                QUESTION.iter().for_each(|l| sys.print(l));
            }
            opts.openh264 = openh264.or(recorded).unwrap_or_else(|| asked && answered_yes(sys));
            if !asked && opts.openh264 != recorded.unwrap_or(false) {
                sys.print(CISCO_NOTICE);
            }
            // The virtual display's question, asked only when the facts are read and `plan::other_adapter` finds no
            // adapter. `--yes` never answers it, and no console is Off.
            if known.is_none() && sys.is_terminal() {
                vdd_facts(sys, &mut obs, &opts.source, false);
                let other = obs.vdd.as_ref().map(|v| plan::other_adapter(v).map(|a| if a.name.is_empty() { &a.instance_id } else { &a.name }));
                match other {
                    None => {} // unread: the warning said so, and the choice is Off
                    Some(Some(adapter)) => sys.print(&vdd::not_offered(adapter)),
                    Some(None) => {
                        vdd::QUESTION.iter().for_each(|l| sys.print(l));
                        // On a yes the catalog is checked, before the change list.
                        if answered_yes(sys) { opts.vdd_trust = Some(true); vdd_facts(sys, &mut obs, &opts.source, true); }
                    }
                }
            }
            let steps = plan(&obs, &opts).map_err(|r| format!("refused: {r}"))?;
            if steps.is_empty() {
                sys.print("nothing to change");
                return Ok(0);
            }
            consent(sys, &steps, yes)?;
            let mut manifest = obs.manifest.clone().unwrap_or_default();
            let outcome = plan::run(&steps, sys, &mut manifest);
            if !matches!(outcome, Outcome::Failed(_)) {
                // Who the rule admits, as set by this run: a first install's scope, or the one an upgrade kept.
                let scope = steps.iter().find_map(|s| match s { Step::AddRule { scope, .. } | Step::UpdateRule { scope } => Some(scope), _ => None });
                if let Some(scope) = scope { sys.print(&plan::scope_line(scope)); }
                match sys.firewall_state() {
                    Ok(s) => plan::firewall_lines(&s).iter().for_each(|l| sys.print(l)),
                    Err(e) => sys.print(&format!("warning: the firewall's state can't be read: {e}")),
                }
            }
            Ok(report(sys, &outcome, steps.iter().any(|s| matches!(s, Step::InstallVddPackage { .. }))))
        }
        Command::Uninstall { manifest, purge, yes } => {
            let (_, pf, pd) = installed(sys, MANIFEST_NAME)?;
            let recorded = read(sys, &manifest, &pf, &pd)?;
            let seen = plan::vdd_now(sys, &recorded).unwrap_or_else(|left| { sys.print(&format!("warning: {left}")); None });
            let steps = plan::uninstall(&recorded, purge, &pf, &pd, seen.as_ref()).map_err(text)?;
            consent(sys, &steps, yes)?;
            let outcome = plan::run(&steps, sys, &mut recorded.clone());
            let code = report(sys, &outcome, false);
            plan::clean(&recorded, purge, sys).iter().for_each(|l| sys.print(l));
            // The last line names what an unreadable machine kept, whatever the run came to.
            if let Some(Step::KeepManifest { path }) = steps.last() { sys.print(&format!("jdv-setup: {}", plan::left(&recorded, path))); }
            Ok(code)
        }
        // The copy's path alone, which `uninstall.ps1` runs.
        Command::StageUninstall => {
            let copy = sys.stage_uninstall().map_err(text)?;
            sys.print(&copy);
            Ok(0)
        }
        Command::Openh264Status => {
            let (target, _, _) = installed(sys, "openh264.dll")?;
            let on = sys.file_sha256(&target).map_err(text)?.is_some_and(|h| h.eq_ignore_ascii_case(PIN.sha256));
            sys.print(if on { "on" } else { "off" });
            sys.print(CISCO_NOTICE);
            Ok(0)
        }
        Command::Check => {
            let (path, pf, pd) = installed(sys, MANIFEST_NAME)?;
            let lines = plan::check(&read(sys, &path, &pf, &pd)?, sys);
            lines.iter().for_each(|l| sys.print(l));
            Ok(if lines.iter().all(|l| l.split(' ').nth(2) == Some("PASS")) { 0 } else { 1 })
        }
    }
}

/// A parsed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Install {
        source: String,
        openh264: Option<bool>,
        /// `--virtual-display trust|off`: `Some(true)` is `trust`.
        virtual_display: Option<bool>,
        remote_address: Option<String>,
        jdvd_args: Option<String>,
        /// `--self-signed-ok`, which `install.ps1 -SelfSignedOk` passes.
        self_signed_ok: bool,
        yes: bool,
    },
    Uninstall {
        manifest: String,
        purge: bool,
        yes: bool,
    },
    StageUninstall,
    Openh264Status,
    Check,
}

/// Why the command line was refused, naming the command, flag or value at fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageError(String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "usage error: {}", self.0)
    }
}

impl std::error::Error for UsageError {}

fn err<T>(msg: String) -> Result<T, UsageError> {
    Err(UsageError(msg))
}

/// Parses the arguments after the program name.
pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Command, UsageError> {
    let mut it = args.into_iter();
    let Some(cmd) = it.next() else {
        return err(
            "missing command (install, uninstall, stage-uninstall, openh264 status, check)".into(),
        );
    };
    match cmd.as_str() {
        "install" => {
            let mut f = Flags::parse(
                it,
                &[
                    "--source",
                    "--openh264",
                    VIRTUAL_DISPLAY,
                    "--remote-address",
                    "--jdvd-args",
                ],
                &["--self-signed-ok", "--yes"],
            )?;
            let openh264 = match f.value("--openh264").as_deref() {
                None => None,
                Some("yes") => Some(true),
                Some("no") => Some(false),
                Some(other) => return err(format!("--openh264 takes yes or no, not {other:?}")),
            };
            let virtual_display = match f.value(VIRTUAL_DISPLAY).as_deref() {
                None => None,
                Some("trust") => Some(true),
                Some("off") => Some(false),
                Some(v) => return err(format!("{VIRTUAL_DISPLAY} takes trust or off, not {v:?}")),
            };
            Ok(Command::Install {
                source: f.required("--source")?,
                openh264,
                virtual_display,
                remote_address: f.value("--remote-address"),
                jdvd_args: f.value("--jdvd-args"),
                self_signed_ok: f.has_switch("--self-signed-ok"),
                yes: f.has_switch("--yes"),
            })
        }
        "uninstall" => {
            let mut f = Flags::parse(it, &["--manifest"], &["--purge", "--yes"])?;
            Ok(Command::Uninstall {
                manifest: f.required("--manifest")?,
                purge: f.has_switch("--purge"),
                yes: f.has_switch("--yes"),
            })
        }
        "stage-uninstall" => Flags::parse(it, &[], &[]).map(|_| Command::StageUninstall),
        "check" => Flags::parse(it, &[], &[]).map(|_| Command::Check),
        "openh264" => match it.next().as_deref() {
            Some("status") => Flags::parse(it, &[], &[]).map(|_| Command::Openh264Status),
            Some(other) => err(format!(
                "unknown openh264 subcommand {other:?} (only status)"
            )),
            None => err("openh264 needs a subcommand: status".into()),
        },
        other => err(format!("unknown command {other:?}")),
    }
}

/// The flags of one command, each seen at most once.
struct Flags {
    values: Vec<(&'static str, String)>,
    switches: Vec<&'static str>,
}

impl Flags {
    fn parse(
        it: impl Iterator<Item = String>,
        valued: &[&'static str],
        switches: &[&'static str],
    ) -> Result<Self, UsageError> {
        let mut out = Flags {
            values: Vec::new(),
            switches: Vec::new(),
        };
        let mut it = it;
        while let Some(arg) = it.next() {
            if let Some(&name) = valued.iter().find(|n| **n == arg) {
                if out.values.iter().any(|(n, _)| *n == name) {
                    return err(format!("{name} given more than once"));
                }
                let Some(v) = it.next() else {
                    return err(format!("{name} needs a value"));
                };
                out.values.push((name, v));
            } else if let Some(&name) = switches.iter().find(|n| **n == arg) {
                if out.switches.contains(&name) {
                    return err(format!("{name} given more than once"));
                }
                out.switches.push(name);
            } else if arg.starts_with("--") {
                return err(format!("unknown flag {arg:?}"));
            } else {
                return err(format!("unexpected argument {arg:?}"));
            }
        }
        Ok(out)
    }

    fn value(&mut self, name: &str) -> Option<String> {
        let i = self.values.iter().position(|(n, _)| *n == name)?;
        Some(self.values.remove(i).1)
    }

    fn required(&mut self, name: &str) -> Result<String, UsageError> {
        self.value(name)
            .ok_or_else(|| UsageError(format!("{name} is required")))
    }

    fn has_switch(&self, name: &str) -> bool {
        self.switches.contains(&name)
    }
}
