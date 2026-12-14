use super::*;
use jdv_platform_win::audio_probe;
use jdv_platform_win::probe::{Adapter, Duplication, Grab, Identity, Pointer, Token};
use std::time::Instant;

/// The parent's probe, as SYSTEM in session 0 with the console in session 1: its identity, `SendSAS` and the
/// policy value, each call logged with its time. After a send, the input desktop reads `after` if given, as the
/// `--sas-child` child's does; the attach, also the child's, reads the input desktop.
#[rustfmt::skip]
struct Parent {
    identity: Result<Identity, Failure>, sas: Result<(), Failure>, sent: u32, after: Option<Result<String, Failure>>,
    policy: Option<u32>, write: Result<(), Failure>, delete: Result<(), Failure>, log: Vec<(Instant, String)>,
}

#[rustfmt::skip]
fn parent_probe() -> Parent {
    let token = Ok(Token { sid: "S-1-5-18".into(), name: r"NT AUTHORITY\SYSTEM".into(), integrity_rid: 0x4000 });
    let (thread_desktop, input_desktop) = (Ok(r"Service-0x0-3e7$\Default".into()), Ok("Default".into()));
    let identity = Ok(Identity { session: Ok(0), console: Ok(Some(1)), thread_desktop, input_desktop, token });
    Parent { identity, sas: Ok(()), sent: 0, after: None, policy: None, write: Ok(()), delete: Ok(()), log: Vec::new() }
}

impl Parent {
    fn log(&mut self, call: &str) {
        self.log.push((Instant::now(), call.to_owned()));
    }
    fn calls(&self) -> Vec<&str> {
        self.log.iter().map(|(_, call)| call.as_str()).collect()
    }
}

#[rustfmt::skip] // a table: the parent runs no check but these
impl Probe for Parent {
    fn identity(&mut self) -> Result<Identity, Failure> {
        let mut identity = self.identity.clone();
        if let (Ok(identity), Some(after), 1..) = (&mut identity, &self.after, self.sent) { identity.input_desktop = after.clone(); }
        identity
    }
    fn send_sas(&mut self) -> Result<(), Failure> { self.log("send"); self.sent += 1; self.sas }
    fn sas_policy(&mut self) -> Result<Option<u32>, Failure> { self.log("read"); Ok(self.policy) }
    fn sas_write(&mut self, value: u32) -> Result<(), Failure> {
        self.log(&format!("write {value}"));
        self.write.map(|()| self.policy = Some(value))
    }
    fn sas_delete(&mut self) -> Result<(), Failure> { self.log("delete"); self.delete.map(|()| self.policy = None) }
    fn attach(&mut self) -> Result<String, Failure> { self.identity()?.input_desktop }
    fn adapters(&mut self) -> Result<Vec<Adapter>, Failure> { unreachable!() }
    fn duplicate(&mut self, _: usize, _: usize, _: u32) -> Result<Duplication, Failure> { unreachable!() }
    fn gdi(&mut self, _: u32) -> Result<Grab, Failure> { unreachable!() }
    fn input(&mut self) -> Result<Pointer, Failure> { unreachable!() }
}

/// Answers each `run` with the next of its outcomes, `{nonce}` in its lines replaced by the nonce sent, and logs
/// its arguments.
struct Fake(Vec<Result<Outcome, Failure>>, Vec<String>);

#[rustfmt::skip]
impl Spawner for Fake {
    fn run(&mut self, s: u32, d: &str, args: &[String], n: &str, b: Duration) -> Result<Outcome, Failure> {
        self.1.push(format!("{s} {d} {b:?} {}", args.join(" ")));
        let mut outcome = self.0.remove(0)?;
        outcome.lines.iter_mut().for_each(|l| *l = l.replace("{nonce}", n));
        Ok(outcome)
    }
}

const NONCE: &str = "0123456789abcdef";

/// A child's echo, identity lines and summary.
#[rustfmt::skip]
fn child(session: u32, thread: &str, input: &str) -> Outcome {
    let lines = ["PROBE echo PASS nonce={nonce}".into(), format!("PROBE session PASS id={session} console=1"),
        format!("PROBE thread-desktop PASS {thread}"), format!("PROBE input-desktop PASS {input}"), TOKEN.into(),
        "PROBE summary PASS passed=5 failed=0".into()];
    Outcome { lines: lines.into(), exit: Some(0), ..Outcome::default() }
}

const TOKEN: &str = r"PROBE token PASS user=S-1-5-18 name=NT AUTHORITY\SYSTEM integrity=system";

fn signed_in() -> Result<Outcome, Failure> {
    Ok(child(1, r"WinSta0\Default", "Default"))
}

fn strings(text: &str) -> Vec<String> {
    text.split_whitespace().map(String::from).collect()
}

fn text(probe: &mut Parent, spawner: &mut Fake, argv: &str) -> (String, Summary) {
    let (args, mut out) = (Args::parse(&strings(argv)).unwrap(), Vec::new());
    // Session 0's audio: no service or endpoint answers, but both initialises and the reads do.
    let mix = audio_probe::Format {
        rate: 48_000,
        channels: 2,
        float: true,
    };
    let read = Ok(audio_probe::Read {
        packets: 3,
        ..audio_probe::Read::default()
    });
    let unsupported = audio_probe::FakeAudioProbe::unsupported();
    let mut sound = audio_probe::FakeAudioProbe {
        init: [Ok(mix); 2],
        read,
        ..unsupported
    };
    let summary = parent(probe, &mut sound, spawner, &args, NONCE, &mut out);
    (String::from_utf8(out).unwrap(), summary)
}

/// AUD-8: under `--audio` the parent prints the init lines and the reads in session 0 after its identity, before
/// the relaunch, and forwards `--audio` and `--watch`.
#[rustfmt::skip]
#[test]
fn audio_reads_in_session_0_before_the_relaunch() {
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    let (text, summary) = text(&mut parent_probe(), &mut spawner, "--relaunch console default --audio --watch 30");
    let read = "packets=3 nonsilent=0 frames=0 silent=0 discontinuity=0 max=0.0000 waits=0 timeouts=0 tserror=0 lagus=none";
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[4..9], ["PROBE audio.init PASS rate=48000 channels=2 float=yes",
        "PROBE audio.init-convert PASS rate=48000 channels=2 float=yes", &format!("PROBE audio.read PASS {read}"),
        &format!("PROBE audio.read-events PASS {read}"), "PROBE child.echo PASS nonce=0123456789abcdef"]);
    assert_eq!((summary.passed, summary.failed), (16, 0));
    assert_eq!(spawner.1, [r"1 winsta0\default 120s --frames 120 --audio --watch 30"]);
    let text = self::text(&mut parent_probe(), &mut Fake(vec![signed_in()], Vec::new()), "--relaunch console default").0;
    assert!(!text.contains("audio."), "{text}");
}

#[rustfmt::skip]
fn fails(call: &'static str, err: u32) -> Failure { Failure { call, code: Code::Win32(err) } }

#[rustfmt::skip]
#[test]
fn child_args_round_trip_for_each_option_set() {
    for (args, frames, attach, identity_only, audio, watch) in [
        ("--frames 120", 120, true, false, false, None), ("--frames 7 --no-attach", 7, false, false, false, None),
        ("--identity-only", 120, true, true, false, None), ("--frames 3 --audio", 3, true, false, true, None),
        ("--frames 120 --no-attach --audio --watch 30", 120, false, false, true, Some(30)),
    ] {
        let argv = child_args(4, 18, &strings(args));
        assert_eq!(argv[..3], ["--child", "4", "18"]);
        let child = Args::Child { read: 4, write: 18, frames, attach, identity_only, lock: false, damage: false, display: None, thread_rule: false, wrong_desktop: false, clipboard: false, paste: false, audio, watch, keys: None, sas_child: false, key_repeat: false, rights: None, switch: None };
        assert_eq!(Args::parse(&argv), Ok(child), "{argv:?}");
    }
}

fn relayed(lines: &[String], prefix: &str) -> Vec<String> {
    relay(lines, prefix).iter().map(Line::to_string).collect()
}

#[rustfmt::skip]
#[test]
fn relay_renames_replaces_malformed_lines_and_stops_after_48() {
    let name = "a".repeat(31); // fits `child.`, not `after-sas.`
    let lines = ["PROBE gdi FAIL GetDC unsupported", "garbage", "PROBE x PASS a\tb", &format!("PROBE {name} PASS d")];
    let (lines, malformed) = (lines.map(String::from), "PROBE relay FAIL malformed line");
    let child = ["PROBE child.gdi FAIL GetDC unsupported", malformed, malformed, &format!("PROBE child.{name} PASS d")];
    assert_eq!(relayed(&lines, "child"), child);
    let after = ["PROBE after-sas.gdi FAIL GetDC unsupported", malformed, malformed, malformed];
    assert_eq!(relayed(&lines, "after-sas"), after);
    let many: Vec<String> = (0..50).map(|i| format!("PROBE l{i} PASS {i}")).collect();
    let relayed = |n| relayed(&many[..n], "child");
    assert_eq!((relayed(48).len(), relayed(48)[47].as_str()), (48, "PROBE child.l47 PASS 47"));
    assert_eq!(relayed(49)[47..], ["PROBE child.l47 PASS 47", "PROBE relay FAIL over 48 lines"]);
    assert_eq!(relayed(50).len(), 49);
}

const RELAUNCHED: &str = r"PROBE session PASS id=0 console=1
PROBE thread-desktop PASS Service-0x0-3e7$\Default
PROBE input-desktop PASS Default
PROBE token PASS user=S-1-5-18 name=NT AUTHORITY\SYSTEM integrity=system
PROBE child.echo PASS nonce=0123456789abcdef
PROBE child.session PASS id=1 console=1
PROBE child.thread-desktop PASS WinSta0\Default
PROBE child.input-desktop PASS Default
PROBE child.token PASS user=S-1-5-18 name=NT AUTHORITY\SYSTEM integrity=system
PROBE child.summary PASS passed=5 failed=0
PROBE relaunch PASS session=1 desktop=WinSta0\Default exit=0
PROBE inherit-cross-session PASS nonce=0123456789abcdef
PROBE summary PASS passed=12 failed=0
";

/// Line `relaunch` starts with the verdict and detail given, for each target and child.
#[rustfmt::skip]
#[test]
fn relaunch_passes_only_in_the_target_session_and_desktop_within_the_bound() {
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    let (text, summary) = text(&mut parent_probe(), &mut spawner, "--relaunch console default");
    assert_eq!((text.as_str(), summary.exit_code()), (RELAUNCHED, 0));
    assert_eq!(spawner.1, [r"1 winsta0\default 63s --frames 120"]);
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    self::text(&mut parent_probe(), &mut spawner, "--relaunch console default --lock --no-attach");
    assert_eq!(spawner.1, [r"1 winsta0\default 63s --frames 120 --no-attach --lock"]);
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    self::text(&mut parent_probe(), &mut spawner, "--relaunch console default --damage --frames 9");
    assert_eq!(spawner.1, [r"1 winsta0\default 18.6s --frames 9 --damage"]);
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    self::text(&mut parent_probe(), &mut spawner, "--relaunch console winlogon --thread-rule");
    assert_eq!(spawner.1, [r"1 winsta0\winlogon 63s --frames 120 --thread-rule"]);
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    self::text(&mut parent_probe(), &mut spawner, "--relaunch console default --wrong-desktop --no-attach");
    assert_eq!(spawner.1, [r"1 winsta0\default 63s --frames 120 --no-attach --wrong-desktop"]);
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    self::text(&mut parent_probe(), &mut spawner, "--relaunch console default --clipboard");
    assert_eq!(spawner.1, [r"1 winsta0\default 63s --frames 120 --clipboard"]);
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    self::text(&mut parent_probe(), &mut spawner, "--relaunch console default --paste");
    assert_eq!(spawner.1, [r"1 winsta0\default 63s --frames 120 --paste"]);
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    self::text(&mut parent_probe(), &mut spawner, "--relaunch console winlogon --keys escape,lwin+,capslock?,lwin-");
    assert_eq!(spawner.1, [r"1 winsta0\winlogon 63s --frames 120 --keys escape,lwin+,capslock?,lwin-"]);
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    self::text(&mut parent_probe(), &mut spawner, "--relaunch console default --key-repeat");
    assert_eq!(spawner.1, [r"1 winsta0\default 63s --frames 120 --key-repeat"]);
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    self::text(&mut parent_probe(), &mut spawner, "--relaunch console winlogon --rights read,write,switch --keys a?");
    assert_eq!(spawner.1, [r"1 winsta0\winlogon 63s --frames 120 --keys a? --rights read,write,switch"]);
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    self::text(&mut parent_probe(), &mut spawner, "--relaunch console default --display-mode 1920x1080");
    assert_eq!(spawner.1, [r"1 winsta0\default 63s --frames 120 --display-mode 1920x1080"]);
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    self::text(&mut parent_probe(), &mut spawner, "--relaunch console default --display-layout beside --display-mode 800x600");
    assert_eq!(spawner.1, [r"1 winsta0\default 63s --frames 120 --display-mode 800x600 --display-layout beside"]);
    // Under `--audio` the bound is 120 s whatever `--frames` and `--watch`.
    for (args, forwarded) in [
        ("--audio", r"1 winsta0\default 120s --frames 120 --audio"),
        ("--audio --frames 1", r"1 winsta0\default 120s --frames 1 --audio"),
        ("--frames 1000 --audio", r"1 winsta0\default 120s --frames 1000 --audio"),
        ("--watch 30 --audio --no-attach", r"1 winsta0\default 120s --frames 120 --no-attach --audio --watch 30"),
        ("--audio --watch 1 --frames 9", r"1 winsta0\default 120s --frames 9 --audio --watch 1"),
        ("--frames 1000", r"1 winsta0\default 415s --frames 1000"),
    ] {
        let mut spawner = Fake(vec![signed_in()], Vec::new());
        self::text(&mut parent_probe(), &mut spawner, &format!("--relaunch console default {args}"));
        assert_eq!(spawner.1, [forwarded], "{args}");
    }

    let edit = |f: fn(&mut Outcome)| { let mut c = signed_in().unwrap(); f(&mut c); Ok(c) };
    let unsupported = Unsupported.run(1, "", &[], NONCE, Duration::ZERO);
    let cases: [(&str, Result<Outcome, Failure>, &str); 13] = [
        ("console default", Ok(child(1, r"winsta0\DEFAULT", "Default")), r"PASS session=1 desktop=winsta0\DEFAULT exit=0"),
        ("2 winlogon", Ok(child(2, r"WinSta0\Winlogon", "Winlogon")), r"PASS session=2 desktop=WinSta0\Winlogon exit=0"),
        ("console default", Ok(child(2, r"WinSta0\Default", "Default")), "FAIL session 2 not 1"),
        ("console winlogon", signed_in(), r"FAIL thread-desktop WinSta0\Default not \winlogon"),
        ("console default", Ok(child(1, r"WinSta0\NotDefault", "Default")), "FAIL thread-desktop"),
        ("console default", edit(|c| { c.lines.remove(1); }), "FAIL no session id"),
        ("console default", edit(|c| c.lines[1] = "PROBE session FAIL ProcessIdToSessionId 0x00000005".into()), "FAIL no session id"),
        ("console default", edit(|c| { c.lines.remove(2); }), "FAIL no thread-desktop"),
        ("console default", edit(|c| c.exit = None), "FAIL no exit code"),
        ("console default --frames 1", edit(|c| c.timed_out = true), "FAIL still running at 15.4 s"),
        ("console default --frames 1 --audio", edit(|c| c.timed_out = true), "FAIL still running at 120.0 s"),
        ("console default", Err(fails("CreateProcessAsUserW", 5)), "FAIL CreateProcessAsUserW ERROR_ACCESS_DENIED (0x00000005)"),
        ("3 default", unsupported, "FAIL CreateProcessAsUserW unsupported"),
    ];
    for (target, outcome, expected) in cases {
        let text = self::text(&mut parent_probe(), &mut Fake(vec![outcome], Vec::new()), &format!("--relaunch {target}")).0;
        let line = text.lines().find(|l| l.starts_with("PROBE relaunch ")).unwrap();
        assert!(line.starts_with(&format!("PROBE relaunch {expected}")), "{target}: {line}");
    }
}

#[rustfmt::skip]
#[test]
fn no_console_session_fails_without_starting_a_child() {
    let unread = "WTSGetActiveConsoleSessionId ERROR_INVALID_HANDLE (0x00000006)";
    for (console, why) in [(Ok(None), "no console session"), (Err(fails("WTSGetActiveConsoleSessionId", 6)), unread)] {
        let (mut probe, mut spawner) = (parent_probe(), Fake(Vec::new(), Vec::new()));
        probe.identity.as_mut().unwrap().console = console;
        let (text, summary) = text(&mut probe, &mut spawner, "--relaunch console default --sas");
        assert!(text.contains(&format!("PROBE relaunch FAIL {why}\nPROBE sas FAIL {why}\nPROBE summary FAIL")), "{text}");
        assert!(spawner.1.is_empty() && probe.sent == 0 && summary.exit_code() == 1);
    }
    let (mut probe, mut spawner) = (parent_probe(), Fake(vec![signed_in()], Vec::new()));
    probe.identity.as_mut().unwrap().console = Ok(None);
    text(&mut probe, &mut spawner, "--relaunch 2 winlogon");
    assert_eq!(spawner.1, [r"2 winsta0\winlogon 63s --frames 120"]);
}

#[rustfmt::skip]
#[test]
fn sas_passes_for_default_then_winlogon() {
    let after = Ok(child(1, r"WinSta0\Default", "Winlogon"));
    let (mut probe, mut spawner, start) = (parent_probe(), Fake(vec![signed_in(), after], Vec::new()), Instant::now());
    let (text, summary) = text(&mut probe, &mut spawner, "--relaunch console default --frames 7 --no-attach --sas");
    assert!(start.elapsed() >= SAS_WAIT && probe.sent == 1 && summary.exit_code() == 0);
    assert_eq!(spawner.1, [r"1 winsta0\default 17.8s --frames 7 --no-attach", r"1 winsta0\default 15s --identity-only"]);
    let tail: Vec<&str> = text.lines().skip(11).collect();
    assert_eq!(tail[..4], ["PROBE inherit-cross-session PASS nonce=0123456789abcdef",
        "PROBE after-sas.echo PASS nonce=0123456789abcdef", "PROBE after-sas.session PASS id=1 console=1",
        r"PROBE after-sas.thread-desktop PASS WinSta0\Default"]);
    assert_eq!(tail[7..], ["PROBE sas PASS before=Default after=Winlogon", "PROBE summary PASS passed=19 failed=0"]);
}

#[rustfmt::skip]
#[test]
fn sas_fails_unless_the_input_desktop_moved_to_winlogon() {
    let mut spawner = Fake(vec![signed_in(), signed_in()], Vec::new());
    let text = text(&mut parent_probe(), &mut spawner, "--relaunch console default --sas").0;
    assert!(text.contains("\nPROBE sas FAIL before=Default after=Default\n"), "{text}");

    let (mut probe, mut spawner) = (parent_probe(), Fake(vec![signed_in()], Vec::new()));
    probe.sas = Err(fails("SendSAS", 5));
    let text = self::text(&mut probe, &mut spawner, "--relaunch console default --sas").0;
    assert!(text.contains("\nPROBE sas FAIL SendSAS ERROR_ACCESS_DENIED (0x00000005)\n"), "{text}");
    assert_eq!((spawner.1.len(), probe.sent), (1, 1));
}

/// `--sas-child` is forwarded with the attach or `--no-attach`; `--sas-write` stays with the parent.
#[rustfmt::skip]
#[test]
fn sas_child_is_forwarded_and_sas_write_is_not() {
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    text(&mut parent_probe(), &mut spawner, "--relaunch console winlogon --frames 1 --no-attach --sas-child");
    assert_eq!(spawner.1, [r"1 winsta0\winlogon 15.4s --frames 1 --no-attach --sas-child"]);
    let mut spawner = Fake(vec![signed_in()], Vec::new());
    text(&mut parent_probe(), &mut spawner, "--relaunch console default --sas-child");
    assert_eq!(spawner.1, [r"1 winsta0\default 63s --frames 120 --sas-child"]);
    let after = Ok(child(1, r"WinSta0\Default", "Winlogon"));
    let mut spawner = Fake(vec![signed_in(), after], Vec::new());
    text(&mut parent_probe(), &mut spawner, "--relaunch console default --frames 1 --sas --sas-write");
    assert_eq!(spawner.1, [r"1 winsta0\default 15.4s --frames 1", r"1 winsta0\default 15s --identity-only"]);
}

/// The child's `sas-child`, after the attach or with none and in place of the other checks (the fake's
/// adapters are unreachable), is PASS only for `Default` then `Winlogon`.
#[rustfmt::skip]
#[test]
fn sas_child_passes_for_a_switch_from_default_to_winlogon() {
    let mut probe = Parent { after: Some(Ok("Winlogon".into())), ..parent_probe() };
    let start = Instant::now();
    let (text, summary) = text(&mut probe, &mut Fake(Vec::new(), Vec::new()), "--child 4 8 --sas-child");
    assert!(start.elapsed() >= SAS_WAIT && probe.sent == 1 && summary.exit_code() == 0, "{text}");
    let tail: Vec<&str> = text.lines().skip(4).collect();
    assert_eq!(tail, [r"PROBE attach PASS from=Service-0x0-3e7$\Default to=Default",
        "PROBE sas-child PASS before=Default after=Winlogon", "PROBE summary PASS passed=6 failed=0"]);
    let winlogon = |p: &mut Parent| p.identity.as_mut().unwrap().input_desktop = Ok("Winlogon".into());
    type Edit = fn(&mut Parent);
    let cases: [(Edit, &str); 4] = [
        (|_| {}, "FAIL before=Default after=Default"),
        (|p| p.sas = Err(fails("SendSAS", 5)), "FAIL SendSAS ERROR_ACCESS_DENIED (0x00000005)"),
        (|p| p.after = Some(Err(fails("OpenInputDesktop", 5))), "FAIL OpenInputDesktop ERROR_ACCESS_DENIED (0x00000005)"),
        (winlogon, "FAIL before=Winlogon after=Winlogon"),
    ];
    for (edit, expected) in cases {
        let mut probe = parent_probe();
        edit(&mut probe);
        let text = self::text(&mut probe, &mut Fake(Vec::new(), Vec::new()), "--child 4 8 --no-attach --sas-child").0;
        assert!(!text.contains("PROBE attach "), "{text}");
        assert!(text.contains(&format!("\nPROBE sas-child {expected}\nPROBE summary FAIL")), "{text}");
    }
}

/// With the value absent, `--sas-write` reads it, writes 3, sends, deletes it, and only then waits the
/// 2 s before the second read and the second child.
#[rustfmt::skip]
#[test]
fn sas_write_reads_writes_sends_and_deletes_before_the_wait() {
    let after = Ok(child(1, r"WinSta0\Default", "Winlogon"));
    let (mut probe, mut spawner) = (parent_probe(), Fake(vec![signed_in(), after], Vec::new()));
    let (text, summary) = text(&mut probe, &mut spawner, "--relaunch console default --frames 1 --sas --sas-write");
    assert_eq!(probe.calls(), ["read", "write 3", "send", "delete", "read"]);
    assert!(probe.log[4].0.duration_since(probe.log[3].0) >= SAS_WAIT && summary.exit_code() == 0, "{text}");
    let written = "\nPROBE sas-write PASS found=absent wrote=3 deleted=yes after=absent\nPROBE after-sas.echo ";
    assert!(text.contains(written) && text.contains("\nPROBE sas PASS before=Default after=Winlogon\n"), "{text}");
    assert_eq!(probe.policy, None);
}

/// A failed write sends nothing and FAILs both lines; a failed delete FAILs `sas-write` and the second
/// child still runs; a value found is left as it is, still sent, and FAIL `found=<n>`.
#[rustfmt::skip]
#[test]
fn sas_write_fails_for_a_failed_write_a_failed_delete_or_a_value_found() {
    let denied = |call| Err(fails(call, 5));
    let after = || Ok(child(1, r"WinSta0\Default", "Winlogon"));
    let argv = "--relaunch console default --frames 1 --sas --sas-write";
    let (mut probe, mut spawner) = (Parent { write: denied("RegSetKeyValueW"), ..parent_probe() }, Fake(vec![signed_in()], Vec::new()));
    let text = self::text(&mut probe, &mut spawner, argv).0;
    assert_eq!((probe.calls(), probe.sent, spawner.1.len()), (vec!["read", "write 3"], 0, 1));
    let failed = "RegSetKeyValueW ERROR_ACCESS_DENIED (0x00000005)";
    assert!(text.contains(&format!("\nPROBE sas-write FAIL {failed}\nPROBE sas FAIL {failed}\n")), "{text}");

    let (mut probe, mut spawner) = (Parent { delete: denied("RegDeleteKeyValueW"), ..parent_probe() }, Fake(vec![signed_in(), after()], Vec::new()));
    let text = self::text(&mut probe, &mut spawner, argv).0;
    assert_eq!((probe.calls(), spawner.1.len()), (vec!["read", "write 3", "send", "delete", "read"], 2));
    let written = "\nPROBE sas-write FAIL found=absent wrote=3 deleted=RegDeleteKeyValueW ERROR_ACCESS_DENIED (0x00000005) after=3\n";
    assert!(text.contains(written) && text.contains("\nPROBE sas PASS before=Default after=Winlogon\n"), "{text}");

    let (mut probe, mut spawner) = (Parent { policy: Some(1), ..parent_probe() }, Fake(vec![signed_in(), after()], Vec::new()));
    let text = self::text(&mut probe, &mut spawner, argv).0;
    assert_eq!((probe.calls(), probe.policy, spawner.1.len()), (vec!["read", "send", "read"], Some(1), 2));
    let written = "\nPROBE sas-write FAIL found=1 wrote=no deleted=no after=1\n";
    assert!(text.contains(written) && text.contains("\nPROBE sas PASS before=Default after=Winlogon\n"), "{text}");
}

/// A signed-in child that printed `extra` before its summary.
fn with(extra: &[&str]) -> Result<Outcome, Failure> {
    let mut child = signed_in()?;
    let summary = child.lines.pop().unwrap();
    child
        .lines
        .extend(extra.iter().map(|&l| l.to_owned()).chain([summary]));
    Ok(child)
}

const READY: &str = "PROBE switch.ready PASS output=0.0";

/// `--switch` is forwarded; under `cad` the parent sends `SendSAS` once, at the child's `switch.ready`,
/// and prints `switch-sas`; with no ready line it calls nothing; `lock` sends nothing and prints no `switch-sas`.
#[rustfmt::skip]
#[test]
fn switch_is_forwarded_and_cad_sends_the_sas_once_at_the_ready_line() {
    let (mut probe, mut spawner) = (parent_probe(), Fake(vec![with(&[READY])], Vec::new()));
    let text = text(&mut probe, &mut spawner, "--relaunch console default --frames 1 --switch lock").0;
    assert_eq!((spawner.1.as_slice(), probe.sent), ([r"1 winsta0\default 15.4s --frames 1 --switch lock".to_owned()].as_slice(), 0));
    assert!(text.contains("\nPROBE child.switch.ready PASS output=0.0\n") && !text.contains("switch-sas"), "{text}");

    let lines = [READY, READY, "PROBE switch.cad PASS lost-after=900ms"];
    let (mut probe, mut spawner) = (parent_probe(), Fake(vec![with(&lines)], Vec::new()));
    let (text, summary) = self::text(&mut probe, &mut spawner, "--relaunch console default --switch cad");
    assert_eq!((spawner.1.as_slice(), probe.sent), ([r"1 winsta0\default 63s --frames 120 --switch cad".to_owned()].as_slice(), 1));
    let sent = "\nPROBE inherit-cross-session PASS nonce=0123456789abcdef\nPROBE switch-sas PASS sent\nPROBE summary PASS";
    assert!(text.contains(sent) && summary.exit_code() == 0, "{text}");

    let not_run = "\nPROBE switch-sas FAIL not-run no switch.ready\n";
    for child in [signed_in(), with(&["PROBE switch.ready FAIL DuplicateOutput unsupported"]), Err(fails("CreateProcessAsUserW", 5))] {
        let mut probe = parent_probe();
        let text = self::text(&mut probe, &mut Fake(vec![child], Vec::new()), "--relaunch console default --switch cad").0;
        assert!(text.contains(not_run) && probe.sent == 0, "{text}");
    }
    let mut probe = Parent { sas: Err(fails("SendSAS", 5)), ..parent_probe() };
    let text = self::text(&mut probe, &mut Fake(vec![with(&[READY])], Vec::new()), "--relaunch console default --switch cad").0;
    assert!(text.contains("\nPROBE switch-sas FAIL SendSAS ERROR_ACCESS_DENIED (0x00000005)\n") && probe.sent == 1, "{text}");
}

/// The provided `run_with` hands each line on in order; `SendSAS` goes only at the first `switch.ready`
/// PASS, never before it and never again.
#[rustfmt::skip]
#[test]
fn the_sas_goes_only_after_the_first_ready_line() {
    let mut handed = Vec::new();
    let outcome = Fake(vec![with(&[READY])], Vec::new()).run_with(1, "", &[], NONCE, Duration::ZERO, &mut |l| handed.push(l.to_owned()));
    assert_eq!(outcome.unwrap().lines, handed);
    let (mut probe, mut sent) = (parent_probe(), None);
    let lines = ["PROBE echo PASS nonce=x", "PROBE switch.ready FAIL AcquireNextFrame unsupported",
        "PROBE child.switch.ready PASS output=0.0", "garbage", READY, READY, "PROBE switch.cad PASS"];
    let counts: Vec<u32> = lines.iter().map(|line| { on_ready(&mut probe, &mut sent, line); probe.sent }).collect();
    assert_eq!((counts, sent), (vec![0, 0, 0, 0, 1, 1, 1], Some(Ok(()))));
}

/// Line `inherit-cross-session` starts with the verdict and detail given, for each child (PA-01).
#[rustfmt::skip]
#[test]
fn inherit_cross_session_passes_only_for_the_nonce_echoed() {
    let edit = |f: fn(&mut Outcome)| { let mut c = signed_in().unwrap(); f(&mut c); Ok(c) };
    let cases: [(Result<Outcome, Failure>, &str); 7] = [
        (signed_in(), "PASS nonce=0123456789abcdef"),
        (Ok(child(1, r"WinSta0\Winlogon", "Winlogon")), "PASS nonce=0123456789abcdef"),
        (edit(|c| c.lines[0] = "PROBE echo PASS nonce=fedcba9876543210".into()),
            "FAIL sent nonce=0123456789abcdef echoed nonce=fedcba9876543210"),
        (edit(|c| c.lines[0] = "PROBE echo FAIL no nonce within 5 s".into()), "FAIL echo no nonce within 5 s"),
        (edit(|c| { c.lines.remove(0); }), "FAIL no echo"),
        (edit(|c| c.nonce_unsent = Some(Failure { call: "WriteFile", code: Code::Win32(232) })), "FAIL WriteFile 0x000000E8"),
        (Err(fails("CreateProcessAsUserW", 5)), "FAIL CreateProcessAsUserW ERROR_ACCESS_DENIED (0x00000005)"),
    ];
    for (outcome, expected) in cases {
        let text = self::text(&mut parent_probe(), &mut Fake(vec![outcome], Vec::new()), "--relaunch console default").0;
        let line = text.lines().find(|l| l.starts_with("PROBE inherit-cross-session ")).unwrap();
        assert_eq!(line, format!("PROBE inherit-cross-session {expected}"));
    }
}

#[rustfmt::skip]
#[test]
fn echo_gives_the_line_read_or_why_none_was() {
    let shown = |read: Result<&[u8], &str>| echo(read.map(<[u8]>::to_vec).map_err(str::to_owned)).to_string();
    assert_eq!(shown(Ok(b"0123456789abcdef\n")), "PROBE echo PASS nonce=0123456789abcdef");
    assert_eq!(shown(Ok(b"a\tb\xff\n")), "PROBE echo PASS nonce=a b?");
    assert_eq!(shown(Ok(b"")), "PROBE echo FAIL pipe closed before a nonce");
    assert_eq!(shown(Ok(b"0123")), "PROBE echo FAIL no newline after the nonce");
    assert_eq!(shown(Err("no nonce within 5 s")), "PROBE echo FAIL no nonce within 5 s");
}
