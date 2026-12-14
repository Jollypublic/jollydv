use super::*;
use jdv_platform_win::audio_probe::{SERVICES, Service};
use jdv_platform_win::desktop::Rights;
use jdv_platform_win::display_plan::{Layout, Mode};
use jdv_platform_win::probe::{Displayed, Frame, Keyed, Meta, Token};

const POINTER_ONLY: Frame = Frame {
    accumulated: 0,
    present: 0,
};

#[rustfmt::skip]
fn hr(call: &'static str, bits: u32) -> Failure { Failure { call, code: Code::Hresult(bits.cast_signed()) } }

/// `width` by 1 pixels, the first `lit` white and the rest black.
#[rustfmt::skip]
fn row(width: u32, lit: usize) -> Image {
    let bytes = [vec![255; lit * 4], vec![0; (width as usize - lit) * 4]].concat();
    Image { width, height: 1, stride: bytes.len(), bytes }
}

/// An adapter of outputs attached or not as `attached` says, each with three modes.
#[rustfmt::skip]
fn adapter(attached: &[bool]) -> Adapter {
    let modes = vec![(800, 600), (1920, 1080), (1024, 768)];
    let (name, current) = (r"\\.\DISPLAY1".to_owned(), (1024, 768));
    let output = |&attached| Output { name: name.clone(), attached, current, modes: modes.clone() };
    let outputs = Ok(attached.iter().map(output).collect());
    Adapter { description: "Basic".into(), vendor: 0x1414, device: 0x8C, software: false, outputs }
}

/// Answers each check with its field and logs each call.
struct Fake {
    identity: Result<Identity, Failure>,
    adapters: Result<Vec<Adapter>, Failure>,
    duplicate: Result<Duplication, Failure>,
    devices: Result<Vec<Device>, Failure>,
    gdi: Result<Grab, Failure>,
    input: Result<Pointer, Failure>,
    policy: Result<Option<u32>, Failure>,
    locked: Result<Locked, Failure>,
    damage: Result<Damage, Failure>,
    displayed: Result<Displayed, Failure>,
    /// PA-12: what the thread with a device saw, then the one with a window.
    follow: [Result<Followed, Failure>; 2],
    unattached: Result<Unattached, Failure>,
    /// The clipboard: what a write returns, the text held, the listener's count once started, the last close.
    write: Result<(), Failure>,
    board: Option<String>,
    heard: Option<u32>,
    closed: Close,
    contended: Contended,
    holder: Result<Option<String>, Failure>,
    /// `--paste`: each paste's answer, by target and close.
    paste: fn(Target, Close) -> Result<Pasted, Failure>,
    /// `--keys`: the layout read, and the event (from 0) that `SendInput` refuses.
    layout: Option<u32>,
    refused: Option<usize>,
    /// `--key-repeat`'s answer.
    repeated: Result<Repeated, Failure>,
    /// `--switch`'s answer; `ready` is called with its output when it is one.
    switched: Result<Switched, Failure>,
    calls: Vec<String>,
}

/// A held `a` that repeated, a second key-down seen as already down, and the five keys released in 20 ms.
const REPEATED: Repeated = Repeated {
    foreground: true,
    downs: 31,
    first: Some(Duration::from_millis(500)),
    previous: Some(true),
    down_before: 5,
    none_after: Some(Duration::from_millis(20)),
};

/// A paste that found its window, sent six events and read its text back.
const ARRIVED: Pasted = Pasted {
    found: true,
    sent: 6,
    arrived: Arrived::Yes,
};

/// A signed-in console with one adapter of one attached output, on which every check passes.
#[rustfmt::skip]
fn fake() -> Fake {
    let token = Ok(Token { sid: "S-1-5-18".into(), name: r"NT AUTHORITY\SYSTEM".into(), integrity_rid: 0x4000 });
    let (thread_desktop, input_desktop) = (Ok(r"WinSta0\Default".into()), Ok("Default".into()));
    let identity = Ok(Identity { session: Ok(1), console: Ok(Some(1)), thread_desktop, input_desktop, token });
    let (frames, copied, ms) = (vec![POINTER_ONLY, Frame { accumulated: 1, present: 9 }], Some((2, row(2, 1))), vec![16, 100, 5]);
    let duplicate = Ok(Duplication { acquired: 2, updates: 1, timeouts: 1, lost: 0, sysmem: false, frames, copied, ms });
    let (gdi, read) = (Ok(Grab { image: row(4, 4), ms: vec![9; 30] }), (530, 394));
    let input = Ok(Pointer { sent: 1, target: (529, 395), read });
    let (adapters, policy, calls) = (Ok(vec![adapter(&[true])]), Ok(Some(3)), Vec::new());
    let lost = Err(hr("DuplicateOutput", 0x8007_0057));
    let devices = Ok(vec![Device { variant: "unknown", level: Ok(0xB000), duplicated: Ok(()) },
        Device { variant: "hardware", level: Ok(0xB100), duplicated: lost },
        Device { variant: "warp", level: Err(hr("D3D11CreateDevice", 0x887A_0004)), duplicated: Err(hr("D3D11CreateDevice", 0x887A_0004)) }]);
    let locked = Ok(Locked { before: Ok(1), refused: None, desktop: Ok("Winlogon".into()), ms: 230, flags: Ok(0) });
    let mut damage = Damage { cursor: Some(Ok(0)), ..Damage::default() };
    let meta = |dirty, dirty_area| Meta { update: true, dirty, dirty_area, pointer: dirty == 0, screen: 1000, ..Meta::default() };
    [meta(2, 30), meta(0, 0), meta(1, 1000)].iter().for_each(|m| damage.count(m));
    let damage = Ok(damage);
    let (name, mode) = (Some(r"\\.\DISPLAY2".to_owned()), Some(Mode { width: 1920, height: 1080 }));
    let displayed = Ok(Displayed { decision: Decision::Nothing, name, mode, others: 0 });
    let (on_default, busy) = (Ok(r"WinSta0\Default".to_owned()), Failure { call: "SetThreadDesktop", code: Code::Win32(170) });
    let follow = [Ok(Followed { from: on_default.clone(), to: Ok("Winlogon".into()), now: Ok(r"WinSta0\Winlogon".into()) }),
        Ok(Followed { from: on_default.clone(), to: Err(busy), now: on_default })];
    // PA-23: the count shows the loss, access denied, and nothing moved.
    let unattached = Ok(Unattached { sent: 0, error: 5, target: (417, 311), cursor: Ok(((400, 300), (400, 300))), window: Ok(false) });
    let (write, board, heard, closed) = (Ok(()), None, None, Close::Plain);
    let (lost, recovered) = (Some(Duration::from_millis(1500)), Duration::from_millis(820));
    let switched = Ok(Switched { output: (0, 0), ready: Frame { accumulated: 1, present: 9 }, lost,
        desktop: Some("Default".into()), recovered, attempts: 3, copied: Ok(row(4, 4)) });
    Fake { identity, adapters, duplicate, devices, gdi, input, policy, locked, damage, displayed, follow, unattached, switched,
        write, board, heard, closed, paste: |_, _| Ok(ARRIVED), layout: Some(0x0409_0409), refused: None, repeated: Ok(REPEATED), calls,
        contended: Contended { opens: vec![Some(900), Some(30), Some(25_000)], contender: 40 }, holder: Ok(Some("LockApp.exe".into())) }
}

#[rustfmt::skip]
impl Fake {
    fn log(&mut self, call: &str) -> &Self { self.calls.push(call.into()); self }
}

#[rustfmt::skip] // a table: one check, one answer
impl Probe for Fake {
    fn identity(&mut self) -> Result<Identity, Failure> { self.log("identity").identity.clone() }
    fn attach(&mut self) -> Result<String, Failure> { self.log("attach"); Ok("Default".into()) }
    fn attach_with(&mut self, rights: Rights) -> Result<String, Failure> {
        self.log(&format!("attach_with {:#x}", rights.0)); Ok("Default".into())
    }
    fn adapters(&mut self) -> Result<Vec<Adapter>, Failure> { self.log("adapters").adapters.clone() }
    fn duplicate(&mut self, a: usize, o: usize, n: u32) -> Result<Duplication, Failure> {
        self.log(&format!("duplicate {a} {o} {n}")).duplicate.clone()
    }
    fn devices(&mut self, a: usize, o: usize) -> Result<Vec<Device>, Failure> {
        self.log(&format!("devices {a} {o}")).devices.clone()
    }
    fn gdi(&mut self, n: u32) -> Result<Grab, Failure> { self.log(&format!("gdi {n}")).gdi.clone() }
    fn input(&mut self) -> Result<Pointer, Failure> { self.log("input").input }
    fn sas_policy(&mut self) -> Result<Option<u32>, Failure> { self.log("sas_policy").policy }
    fn send_sas(&mut self) -> Result<(), Failure> { unreachable!("run never sends the SAS") }
    fn damage(&mut self, a: usize, o: usize, n: u32) -> Result<Damage, Failure> { self.log(&format!("damage {a} {o} {n}")).damage.clone() }
    fn lock(&mut self, wait: Duration) -> Result<Locked, Failure> { self.log(&format!("lock {wait:?}")).locked.clone() }
    fn input_unattached(&mut self) -> Result<Unattached, Failure> { self.log("input_unattached").unattached }
    fn follow(&mut self, holder: Holder) -> Result<Followed, Failure> {
        self.log(&format!("follow {holder:?}")).follow[usize::from(holder == Holder::Window)].clone()
    }
    fn set_display(&mut self, want: Mode, layout: Layout) -> Result<Displayed, Failure> {
        self.log(&format!("set_display {want} {layout:?}")).displayed.clone()
    }
    fn clip_write(&mut self, on: On, text: &str, close: Close) -> Result<(), Failure> {
        self.log(&format!("clip_write {on:?} {close:?}")).write?;
        self.heard = self.heard.map(|n| n + 1);
        (self.board, self.closed) = (Some(text.into()), close);
        Ok(())
    }
    fn clip_read(&mut self, on: On, close: Close) -> Result<Option<String>, Failure> {
        self.log(&format!("clip_read {on:?} {close:?}"));
        self.closed = close;
        Ok(self.board.clone())
    }
    fn clip_heard(&mut self) -> Result<u32, Failure> { self.log("clip_heard"); Ok(*self.heard.get_or_insert(0)) }
    fn clip_contention(&mut self, n: u32, bound: Duration) -> Result<Contended, Failure> {
        Ok(self.log(&format!("clip_contention {n} {bound:?}")).contended.clone())
    }
    fn clip_token_self(&mut self) -> Result<Whose, Failure> { self.clip_token() }
    fn clip_holder(&mut self, on: On) -> Result<Option<String>, Failure> { self.log(&format!("clip_holder {on:?}")).holder.clone() }
    fn clip_token(&mut self) -> Result<Whose, Failure> {
        use Close::{Anonymous, Plain, User};
        Ok(match self.closed { Plain => Whose::System, Anonymous => Whose::Anonymous, User => Whose::User })
    }
    fn paste(&mut self, target: Target, text: &str, close: Close) -> Result<Pasted, Failure> {
        (self.log(&format!("paste {target:?} {close:?} {text}")).paste)(target, close)
    }
    /// Every event inserted but `refused`; each read toggled off, and down for `lshift` only.
    fn keys(&mut self, steps: &[Step]) -> Result<Keyed, Failure> {
        let (layout, refused) = (self.layout, self.refused);
        self.log(&format!("keys {steps:?}"));
        let events = steps.iter().filter(|s| !matches!(s, Step::Read(_))).enumerate();
        let events = events.map(|(n, _)| if refused == Some(n) { Err(w32("SendInput", 5)) } else { Ok(()) }).collect();
        let read = |s: &Step| match *s { Step::Read(key) => Some(Ok(KeyState { down: key == Key::Lshift, toggled: Some(false) })), _ => None };
        Ok(Keyed { layout, events, reads: steps.iter().filter_map(read).collect(), desktop: Ok("Winlogon".into()) })
    }
    fn key_repeat(&mut self, hold: Duration) -> Result<Repeated, Failure> { self.log(&format!("key_repeat {hold:?}")).repeated }
    fn switch(&mut self, kind: Switch, n: u32, ready: &mut dyn FnMut((usize, usize))) -> Result<Switched, Failure> {
        if let Ok(s) = &self.log(&format!("switch {kind:?} {n}")).switched { ready(s.output); }
        self.switched.clone()
    }
}

fn text(probe: &mut dyn Probe, argv: &str) -> (String, Summary) {
    text_with(probe, &mut sound(), argv)
}

fn text_with(probe: &mut dyn Probe, sound: &mut Sound, argv: &str) -> (String, Summary) {
    let argv: Vec<String> = argv.split_whitespace().map(String::from).collect();
    let mut out = Vec::new();
    let summary = run(probe, sound, &Args::parse(&argv).unwrap(), &mut out);
    (String::from_utf8(out).unwrap(), summary)
}

/// The audio fake, each call logged.
struct Sound(audio_probe::FakeAudioProbe, Vec<String>);

#[rustfmt::skip] // a table: one call, its log and the fake's answer
impl AudioProbe for Sound {
    fn services(&mut self) -> Result<[Service; 2], Failure> { self.1.push("services".into()); self.0.services() }
    fn default_render(&mut self) -> Result<String, Failure> { self.1.push("default_render".into()); self.0.default_render() }
    fn render_count(&mut self) -> Result<u32, Failure> { self.1.push("render_count".into()); self.0.render_count() }
    fn loopback_init(&mut self, convert: bool) -> Result<audio_probe::Format, Failure> {
        self.1.push(format!("init {convert}"));
        self.0.loopback_init(convert)
    }
    fn loopback_read(&mut self, convert: bool, events: bool, ms: u32) -> Result<audio_probe::Read, Failure> {
        self.1.push(format!("read {convert} {events} {ms}"));
        self.0.loopback_read(convert, events, ms)
    }
}

const MIX: audio_probe::Format = audio_probe::Format {
    rate: 44_100,
    channels: 6,
    float: false,
};

/// Both services running, one endpoint, both initialises and every read succeeding with a tone.
#[rustfmt::skip]
fn sound() -> Sound {
    let service = |name| Service { name, state: 4, start: 2 };
    let read = audio_probe::Read { packets: 1000, non_silent: 990, frames: 480_000, silent: 10, max_abs: 0.5,
        lag_us: Some((900, 4000)), ..audio_probe::Read::default() };
    Sound(audio_probe::FakeAudioProbe { services: Ok(SERVICES.map(service)), default_render: Ok("Speakers".into()),
        render_count: Ok(1), init: [Ok(MIX); 2], read: Ok(read) }, Vec::new())
}

const HEARD: &str = "packets=1000 nonsilent=990 frames=480000 silent=10 discontinuity=0 max=0.5000 waits=0 timeouts=0 \
    tserror=0 lagus=900,4000";

fn names(text: &str) -> Vec<&str> {
    text.lines().map(|l| l.split(' ').nth(1).unwrap()).collect()
}

/// `--audio` prints the identity, then its lines alone, in order, with the reads' arguments.
#[rustfmt::skip]
#[test]
fn audio_runs_alone_after_the_identity_in_order() {
    let (mut fake, mut sound) = (fake(), sound());
    let (text, summary) = text_with(&mut fake, &mut sound, "--audio");
    let identity: String = PASSED.split_inclusive('\n').take(4).collect();
    let expected = format!("{identity}PROBE audio.services PASS Audiosrv state=4 start=2 AudioEndpointBuilder state=4 start=2
PROBE audio.endpoint PASS name=\"Speakers\" render=1
PROBE audio.init PASS rate=44100 channels=6 float=no
PROBE audio.init-convert PASS rate=44100 channels=6 float=no
PROBE audio.read PASS {HEARD}
PROBE audio.read-events PASS {HEARD}
PROBE summary PASS passed=10 failed=0
");
    assert_eq!((text, summary.exit_code()), (expected, 0));
    assert_eq!(fake.calls, ["identity"]);
    assert_eq!(sound.1, ["services", "default_render", "render_count", "init false", "init true",
        "read true false 10000", "read true true 10000"]);
}

/// Each audio line's failure is the call and its code, and every later line still runs.
#[rustfmt::skip]
#[test]
fn each_audio_line_fails_with_the_call_and_goes_on() {
    type Edge = (&'static str, fn(&mut audio_probe::FakeAudioProbe), String);
    let edges: [Edge; 8] = [
        ("audio.services", |f| f.services = Err(w32("OpenServiceW", 1060)), "FAIL OpenServiceW 0x00000424".into()),
        ("audio.endpoint", |f| f.default_render = Err(hr("GetDefaultAudioEndpoint", 0x8007_0490)),
            "FAIL name=GetDefaultAudioEndpoint 0x80070490 render=1".into()),
        ("audio.endpoint", |f| f.render_count = Err(hr("EnumAudioEndpoints", 0x8007_0005)),
            "FAIL name=\"Speakers\" render=EnumAudioEndpoints E_ACCESSDENIED (0x80070005)".into()),
        ("audio.init", |f| f.init[0] = Err(hr("Activate", 0x8007_0005)), "FAIL Activate E_ACCESSDENIED (0x80070005)".into()),
        ("audio.init-convert", |f| f.init[1] = Err(hr("Initialize", 0x8889_0008)), "FAIL Initialize 0x88890008".into()),
        ("audio.read", |f| f.read = Err(hr("GetBuffer", 0x8889_0004)), "FAIL GetBuffer 0x88890004".into()),
        ("audio.read-events", |f| f.read = Err(w32("WaitForSingleObject", 6)), "FAIL WaitForSingleObject ERROR_INVALID_HANDLE".into()),
        ("audio.read", |f| f.read = Ok(audio_probe::Read { waits: 5, timeouts: 5, timestamp_error: 2, discontinuity: 1, max_abs: 1.0, ..audio_probe::Read::default() }),
            "PASS packets=0 nonsilent=0 frames=0 silent=0 discontinuity=1 max=1.0000 waits=5 timeouts=5 tserror=2 lagus=none".into()),
    ];
    for (name, edit, expected) in edges {
        let mut sound = sound();
        edit(&mut sound.0);
        let text = text_with(&mut fake(), &mut sound, "--audio").0;
        assert_eq!(text.lines().count(), 11, "{text}");
        let line = text.lines().find(|l| l.split(' ').nth(1) == Some(name)).unwrap();
        assert!(line.starts_with(&format!("PROBE {name} {expected}")), "{line}");
    }
}

/// AUD-3: a failed converted initialise reads the mix format instead, under its own names, watch included.
#[rustfmt::skip]
#[test]
fn a_failed_conversion_reads_unconverted_under_the_native_names() {
    let mut sound = sound();
    sound.0.init[1] = Err(Failure { call: "Initialize", code: Code::Hresult(0x8889_0008_u32.cast_signed()) });
    let text = text_with(&mut fake(), &mut sound, "--audio --watch 2").0;
    assert_eq!(names(&text)[4..], ["audio.services", "audio.endpoint", "audio.init", "audio.init-convert",
        "audio.read-native", "audio.read-native-events", "audio.watch.1", "audio.watch.2", "summary"]);
    assert!(text.contains(&format!("PROBE audio.read-native-events PASS {HEARD}\n")), "{text}");
    assert_eq!(sound.1[5..], ["read false false 10000", "read false true 10000", "read false false 1000", "read false false 1000"]);
}

/// AUD-5: `--watch 30` is thirty 1 s reads, numbered from 1, after the others.
#[test]
fn watch_30_gives_thirty_lines() {
    let mut sound = sound();
    let text = text_with(&mut fake(), &mut sound, "--audio --watch 30").0;
    let watched: Vec<String> = (1..=30).map(|n| format!("audio.watch.{n}")).collect();
    assert_eq!(names(&text)[10..40], watched);
    assert!(text.contains(&format!(
        "PROBE audio.watch.30 PASS {HEARD}\nPROBE summary "
    )));
    let reads = sound.1.iter().filter(|c| *c == "read true false 1000");
    assert_eq!(reads.count(), 30);
}

/// AUD-8: in session 0, the init lines and the reads only; no AUD-1 and no watch.
#[test]
fn session_0_prints_the_init_lines_and_the_reads_only() {
    let (mut sound, mut out) = (sound(), Vec::new());
    let mut report = Report::new(&mut out);
    audio(&mut sound, true, Some(30), &mut report);
    report.finish();
    let text = String::from_utf8(out).unwrap();
    let shown = [
        "audio.init",
        "audio.init-convert",
        "audio.read",
        "audio.read-events",
    ];
    assert_eq!(names(&text), [&shown[..], &["summary"]].concat());
    assert_eq!(sound.1[0], "init false");
    assert_eq!(sound.1.len(), 4);
}

/// The child's worst case, its `echo` first and the native names, is relayed whole within the relay's 48.
#[rustfmt::skip]
#[test]
fn the_childs_worst_case_fits_the_relay() {
    let mut sound = sound();
    sound.0.init[1] = Err(Failure { call: "Initialize", code: Code::Unsupported });
    let mut out = Vec::new();
    let mut report = Report::new(&mut out);
    report.print(&Line::new("echo", Verdict::Pass, "nonce=0123456789abcdef").unwrap());
    let args = Args::parse(&["--child", "4", "8", "--audio", "--watch", "30"].map(String::from)).unwrap();
    run_with(&mut fake(), &mut sound, &args, report);
    let lines: Vec<String> = String::from_utf8(out).unwrap().lines().map(String::from).collect();
    let relayed = crate::relaunch::relay(&lines, "child");
    assert!(lines.len() <= 48 && relayed.len() == lines.len(), "{}", lines.len());
    assert!(relayed.iter().all(|l| l.name.starts_with("child.") && !l.detail.ends_with("...")));
    assert_eq!(relayed[40].to_string(), format!("PROBE child.audio.watch.30 PASS {HEARD}"));
}

const PASSED: &str = r#"PROBE session PASS id=1 console=1
PROBE thread-desktop PASS WinSta0\Default
PROBE input-desktop PASS Default
PROBE token PASS user=S-1-5-18 name=NT AUTHORITY\SYSTEM integrity=system
PROBE attach PASS from=WinSta0\Default to=Default
PROBE adapters PASS count=1
PROBE adapter.0 PASS "Basic" vendor=0x1414 device=0x008C outputs=1 software=no
PROBE output.0.0 PASS name=\\.\DISPLAY1 attached=yes current=1024x768 modes=3 max=1920x1080 1080p=yes
PROBE dxgi.0.0.acquire.1 PASS accumulated=0 present=0 update=no
PROBE dxgi.0.0.acquire.2 PASS accumulated=1 present=9 update=yes copied
PROBE dxgi.0.0 PASS acquired=2 updates=1 timeouts=1 lost=0 copied=2 size=2x1 sysmem=no nonblack=0.50 hash=4ebaad864bc6f2e1 p50ms=16
PROBE d3d.0.0 PASS unknown=11.0:ok hardware=11.1:0x80070057 warp=0x887A0004:-
PROBE gdi PASS size=4x1 nonblack=1.00 hash=d6607508f5a1e855 p50ms=9
PROBE input PASS sent=1 target=529,395 read=530,394
PROBE sas-policy PASS SoftwareSASGeneration=3
PROBE summary PASS passed=15 failed=0
"#;

#[test]
fn one_adapter_of_one_output_in_order_and_the_options() {
    let mut fake = fake();
    let (text, summary) = text(&mut fake, "");
    assert_eq!((text.as_str(), summary.exit_code()), (PASSED, 0));
    let calls =
        "identity, attach, adapters, duplicate 0 0 120, devices 0 0, gdi 30, input, sas_policy";
    assert_eq!(fake.calls.join(", "), calls);

    let mut fake = self::fake();
    let (text, _) = self::text(&mut fake, "--child 4 8 --no-attach --frames 7");
    let unattached = PASSED.replace("PROBE attach PASS from=WinSta0\\Default to=Default\n", "");
    assert_eq!(text, unattached.replace("passed=15", "passed=14"));
    let calls = fake.calls.join(", ");
    assert!(calls.starts_with("identity, adapters, duplicate 0 0 7,"));

    let mut fake = self::fake();
    let identity: String = PASSED.split_inclusive('\n').take(4).collect();
    let only = format!("{identity}PROBE summary PASS passed=4 failed=0\n");
    assert_eq!(self::text(&mut fake, "--child 4 8 --identity-only").0, only);
    assert_eq!(fake.calls, ["identity"]);
}

#[test]
fn at_most_4_adapters_of_4_outputs_and_4_duplications_within_48_lines() {
    let mut fake = fake();
    fake.adapters = Ok(vec![adapter(&[false, true, false, true, true]); 5]);
    fake.duplicate.as_mut().unwrap().frames = vec![POINTER_ONLY; 3];
    let (text, summary) = text(&mut fake, "");
    let names: Vec<&str> = text.lines().map(|l| l.split(' ').nth(1).unwrap()).collect();
    let count = |prefix| names.iter().filter(|n| n.starts_with(prefix)).count();
    let dxgi = ["dxgi.0.1", "dxgi.0.3", "dxgi.1.1", "dxgi.1.3"];
    let duplicated: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| n.starts_with("dxgi.") && !n.contains("acquire"))
        .collect();
    assert_eq!(
        [
            count("adapter."),
            count("output."),
            count("dxgi.0.1.acquire.")
        ],
        [4, 16, 3]
    );
    assert_eq!((&duplicated[..], summary.passed), (&dxgi[..], 46));
    assert!(text.contains(" count=5\n") && text.contains(" outputs=5 "));
    // PA-08's line for the first attached output only.
    let devices = fake.calls.iter().filter(|c| c.starts_with("devices"));
    assert_eq!((count("d3d."), devices.count()), (1, 1));
    assert!(text.contains("\nPROBE d3d.0.1 PASS "));
    assert!(fake.calls.contains(&"duplicate 1 3 120".into()));
    // Under the relay's 48 with one to spare: a child prints its `echo` first (PA-01).
    assert!(names.len() < 48 && names.iter().all(|n| n.len() <= 24));
}

/// Line `name` starts with the verdict and detail given, after each edit of `fake()`.
#[rustfmt::skip]
#[test]
fn each_rule_at_its_edges() {
    type Edge = (&'static str, fn(&mut Fake), &'static str);
    let cases: [Edge; 22] = [
        ("session", |f| f.identity.as_mut().unwrap().console = Ok(None), "PASS id=1 console=none"),
        ("input-desktop", |f| f.identity.as_mut().unwrap().input_desktop = Err(hr("OpenInputDesktop", 0x8007_0005)),
            "FAIL OpenInputDesktop E_ACCESSDENIED (0x80070005)"),
        ("output.0", |f| f.adapters.as_mut().unwrap()[0].outputs = Err(hr("EnumOutputs", 0x887A_0022)),
            "FAIL EnumOutputs DXGI_ERROR_NOT_CURRENTLY_AVAILABLE (0x887A0022)"),
        ("dxgi.0.0", |f| f.duplicate = Ok(Duplication { acquired: 0, frames: vec![], copied: None, ..f.duplicate.clone().unwrap() }), "FAIL acquired=0"),
        ("dxgi.0.0", |f| f.duplicate.as_mut().unwrap().copied = Some((2, row(100, 0))), "FAIL acquired=2"),
        ("dxgi.0.0", |f| f.duplicate.as_mut().unwrap().copied = Some((2, row(100, 1))), "PASS"),
        ("dxgi.0.0", |f| f.duplicate = Ok(Duplication { updates: 0, copied: None, ..f.duplicate.clone().unwrap() }),
            "FAIL no-update acquired=2 updates=0 timeouts=1 lost=0 copied=none size=0x0"),
        ("dxgi.0.0.acquire.1", |_| {}, "PASS accumulated=0 present=0 update=no"),
        ("dxgi.0.0", |f| f.duplicate.as_mut().unwrap().lost = 1, "PASS"),
        ("dxgi.0.0", |f| f.duplicate.as_mut().unwrap().lost = 2, "FAIL"),
        ("d3d.0.0", |f| f.devices.as_mut().unwrap()[0].level = Ok(0xA100), "FAIL unknown=10.1:ok hardware=11.1:0x80070057 warp="),
        ("d3d.0.0", |f| f.devices.as_mut().unwrap()[0].duplicated = Err(hr("DuplicateOutput", 0x8007_0005)),
            "FAIL unknown=11.0:0x80070005 hardware=11.1:0x80070057 warp=0x887A0004:-"),
        ("d3d.0.0", |f| { let d = f.devices.as_mut().unwrap(); d[0].duplicated = Err(hr("x", 5)); d[2] = Device { variant: "warp", level: Ok(0xB000), duplicated: Ok(()) }; },
            "PASS unknown=11.0:0x00000005 hardware=11.1:0x80070057 warp=11.0:ok"),
        ("d3d.0.0", |f| f.devices = Err(hr("EnumOutputs", 0x887A_0022)), "FAIL EnumOutputs DXGI_ERROR_NOT_CURRENTLY_AVAILABLE"),
        ("gdi", |f| f.gdi = Err(hr("BitBlt", 0x8007_0057)), "FAIL BitBlt E_INVALIDARG"),
        ("gdi", |f| f.gdi.as_mut().unwrap().image = row(100, 0), "FAIL size=100x1 nonblack=0.00"),
        ("gdi", |f| f.gdi.as_mut().unwrap().image = row(100, 1), "PASS size=100x1 nonblack=0.01"),
        ("input", |f| f.input.as_mut().unwrap().read = (528, 396), "PASS"),
        ("input", |f| f.input.as_mut().unwrap().read = (531, 395), "FAIL"),
        ("input", |f| f.input.as_mut().unwrap().sent = 0, "FAIL sent=0"),
        ("sas-policy", |f| f.policy = Ok(Some(2)), "FAIL SoftwareSASGeneration=2"),
        ("sas-policy", |f| f.policy = Ok(None), "FAIL SoftwareSASGeneration=absent"),
    ];
    for (name, edit, expected) in cases {
        let mut fake = fake();
        edit(&mut fake);
        let text = text(&mut fake, "").0;
        let line = text.lines().find(|l| l.split(' ').nth(1) == Some(name)).unwrap();
        assert!(line.starts_with(&format!("PROBE {name} {expected}")), "{line}");
    }
}

/// `display` follows `attach` and precedes `adapters`, and only when asked for.
#[rustfmt::skip]
#[test]
fn display_comes_after_the_attach_before_the_enumeration_and_judges_the_decision() {
    let mut fake = fake();
    let (text, summary) = text(&mut fake, "--display-mode 1920x1080 --display-layout beside");
    let names: Vec<&str> = text.lines().map(|l| l.split(' ').nth(1).unwrap()).collect();
    assert_eq!(names[4..7], ["attach", "display", "adapters"]);
    let shown = r"PROBE display PASS decision=nothing virtual=\\.\DISPLAY2 mode=1920x1080 others=0";
    assert_eq!(text.lines().nth(5), Some(shown));
    assert_eq!(summary.passed, 16);
    assert_eq!(fake.calls[..3], ["identity", "attach", "set_display 1920x1080 Beside"]);
    let mut fake = self::fake();
    assert!(!self::text(&mut fake, "").0.contains("PROBE display "));
    assert!(!fake.calls.iter().any(|c| c.starts_with("set_display")));

    let key = jdv_platform_win::display_plan::Key { adapter: 1, target: 2 };
    let apply = Decision::Apply { target: key, mode: Mode { width: 1920, height: 1080 }, deactivate: vec![key], beside: None, kept: 0 };
    let failed = Failure { call: "display::apply", code: Code::Win32(1610) };
    let cases = [
        (Ok(Decision::Nothing), "PASS decision=nothing"), (Ok(apply), "PASS decision=applied"),
        (Ok(Decision::NoVirtual), "FAIL decision=no-virtual"), (Ok(Decision::Ambiguous), "FAIL decision=ambiguous"),
        (Ok(Decision::NoMode), "FAIL decision=no-mode"), (Err(failed), "FAIL display::apply ERROR_BAD_CONFIGURATION"),
    ];
    for (decision, expected) in cases {
        let mut fake = self::fake();
        fake.displayed = decision.map(|decision| Displayed { decision, ..fake.displayed.clone().unwrap() });
        let text = self::text(&mut fake, "--display-mode 1920x1080").0;
        let line = text.lines().find(|l| l.starts_with("PROBE display ")).unwrap();
        assert!(line.starts_with(&format!("PROBE display {expected}")), "{line}");
    }
}

/// The worst case, with the display line, stays within 64 lines.
#[test]
fn the_64_line_budget_holds_with_the_display_line() {
    let mut fake = fake();
    fake.adapters = Ok(vec![adapter(&[false, true, false, true, true]); 5]);
    fake.duplicate.as_mut().unwrap().frames = vec![POINTER_ONLY; 3];
    let text = text(&mut fake, "--display-mode 1920x1080").0;
    assert!(text.lines().count() < 64 && text.len() < 16_000);
}

#[test]
fn the_unsupported_probe_fails_every_check_it_runs() {
    let (text, summary) = text(&mut Unsupported, "");
    let fails = |l: &str| l.contains(" FAIL ") && l.ends_with(" unsupported");
    assert!(text.lines().take(9).all(fails) && text.lines().count() == 10);
    assert!(text.contains("\nPROBE adapters FAIL CreateDXGIFactory1 unsupported\nPROBE gdi "));
    assert_eq!((summary.failed, summary.exit_code()), (9, 1));
}

/// PA-37: `--lock` runs the identity, the attach and the lock check only.
#[rustfmt::skip]
#[test]
fn lock_runs_alone_after_the_attach_and_passes_only_when_locked() {
    let mut fake = fake();
    let text = text(&mut fake, "--child 4 8 --lock").0;
    let lines: Vec<&str> = text.lines().skip(4).collect();
    assert_eq!(lines, ["PROBE attach PASS from=WinSta0\\Default to=Default",
        "PROBE lock PASS returned=nonzero input-desktop=Winlogon after=230ms session=locked flags-before=unlocked",
        "PROBE summary PASS passed=6 failed=0"]);
    assert_eq!(fake.calls, ["identity", "attach", "lock 5s"]);
    type Edge = (fn(&mut Locked), &'static str);
    let edges: [Edge; 7] = [
        (|l| l.refused = Some(Failure { call: "LockWorkStation", code: Code::Win32(5) }),
            "FAIL returned=LockWorkStation ERROR_ACCESS_DENIED (0x00000005) input-desktop=Winlogon"),
        (|l| { l.desktop = Ok("Default".into()); l.ms = 5004; },
            "FAIL returned=nonzero input-desktop=Default after=5004ms session=locked"),
        (|l| l.flags = Ok(1), "FAIL returned=nonzero input-desktop=Winlogon after=230ms session=unlocked"),
        (|l| l.flags = Ok(-1), "FAIL returned=nonzero input-desktop=Winlogon after=230ms session=unknown"),
        (|l| l.flags = Err(Failure { call: "WTSQuerySessionInformationW", code: Code::Unsupported }),
            "FAIL returned=nonzero input-desktop=Winlogon after=230ms session=WTSQuerySessionInformationW unsupported"),
        // Both signs, but after the 5 s PA-37 allows.
        (|l| l.ms = 5001, "FAIL returned=nonzero input-desktop=Winlogon after=5001ms session=locked"),
        (|l| l.before = Ok(0), "PASS returned=nonzero input-desktop=Winlogon after=230ms session=locked flags-before=locked"),
    ];
    for (edit, expected) in edges {
        let mut fake = self::fake();
        edit(fake.locked.as_mut().unwrap());
        let text = self::text(&mut fake, "--child 4 8 --lock").0;
        let line = text.lines().find(|l| l.starts_with("PROBE lock ")).unwrap();
        assert!(line.starts_with(&format!("PROBE lock {expected}")), "{line}");
    }
}

/// PA-10: `--damage` runs the identity, the attach, the enumeration and the damage check on the first attached
/// output only.
#[rustfmt::skip]
#[test]
fn damage_runs_on_the_first_attached_output_and_passes_for_partial_dirt() {
    let mut fake = fake();
    fake.adapters = Ok(vec![adapter(&[false, true, true])]);
    let text = text(&mut fake, "--child 4 8 --damage --frames 9").0;
    let line = text.lines().find(|l| l.starts_with("PROBE damage")).unwrap();
    assert_eq!(line, "PROBE damage.0.1 PASS acquired=3 updates=3 dirty=3 moves=0 partial=1 full=1 largest=1.000 \
        coalesced=0 pointer=1 shape=0 cursor=0x0");
    assert_eq!(fake.calls, ["identity", "attach", "adapters", "damage 0 1 9"]);
    assert!(text.ends_with("PROBE summary PASS passed=11 failed=0\n"), "{text}");

    let mut fake = self::fake();
    let mut none = Damage { cursor: Some(Err(Failure { call: "GetCursorInfo", code: Code::Win32(5) })), ..Damage::default() };
    none.count(&Meta { dirty: 1, dirty_area: 1000, screen: 1000, ..Meta::default() });
    fake.damage = Ok(none);
    let text = self::text(&mut fake, "--child 4 8 --damage").0;
    assert!(text.contains("PROBE damage.0.0 FAIL acquired=1 updates=0 dirty=1 moves=0 partial=0 full=1 largest=1.000 \
        coalesced=0 pointer=0 shape=0 cursor=GetCursorInfo ERROR_ACCESS_DENIED (0x00000005)\n"), "{text}");
    fake = self::fake();
    fake.adapters = Ok(vec![adapter(&[false])]);
    assert!(self::text(&mut fake, "--child 4 8 --damage").0.contains("PROBE damage FAIL no attached output\n"));
}

/// PA-12: `--thread-rule` runs the identity, the enumeration and its two lines, and never the attach; the
/// thread with a device passes when it attached, the one with a window when `SetThreadDesktop` refused it and it
/// stayed where it was.
#[rustfmt::skip]
#[test]
fn thread_rule_attaches_nothing_itself_and_judges_each_holder_by_its_own_rule() {
    // The logon screen: the child is on Default and Winlogon is the input desktop.
    fn logon() -> Fake { let mut f = fake(); f.identity.as_mut().unwrap().input_desktop = Ok("Winlogon".into()); f }
    let mut fake = logon();
    let text = text(&mut fake, "--child 4 8 --thread-rule").0;
    let lines: Vec<&str> = text.lines().skip(4).collect();
    assert_eq!(lines[..3], PASSED.lines().skip(5).take(3).collect::<Vec<_>>());
    assert_eq!(lines[3..], [r"PROBE thread-rule.device PASS from=WinSta0\Default to=Winlogon now=WinSta0\Winlogon",
        r"PROBE thread-rule.window PASS SetThreadDesktop ERROR_BUSY (0x000000AA) from=WinSta0\Default now=WinSta0\Default",
        "PROBE summary PASS passed=9 failed=0"]);
    assert_eq!(fake.calls, ["identity", "adapters", "follow Device { adapter: 0, output: 0 }", "follow Window"]);
    type Edge = (&'static str, fn(&mut Fake), &'static str);
    let edges: [Edge; 11] = [
        // Error 170 on the thread that made the device: WebRTC's observation, for this driver.
        ("device", |f| f.follow[0] = f.follow[1].clone(), r"FAIL SetThreadDesktop ERROR_BUSY (0x000000AA) from=WinSta0\Default now=WinSta0\Default"),
        ("device", |f| f.follow[0] = Err(hr("D3D11CreateDevice", 0x887A_0004)), "FAIL D3D11CreateDevice DXGI_ERROR_UNSUPPORTED (0x887A0004)"),
        ("device", |f| f.adapters = Ok(vec![adapter(&[false])]), "FAIL no attached output"),
        // The attach succeeded, but a read of the thread's desktop failed: any other failed call is FAIL.
        ("device", |f| f.follow[0].as_mut().unwrap().from = Err(Failure { call: "GetThreadDesktop", code: Code::Win32(6) }),
            r"FAIL from=GetThreadDesktop ERROR_INVALID_HANDLE (0x00000006) to=Winlogon now=WinSta0\Winlogon"),
        ("device", |f| f.follow[0].as_mut().unwrap().now = Err(Failure { call: "GetUserObjectInformationW", code: Code::Win32(5) }),
            r"FAIL from=WinSta0\Default to=Winlogon now=GetUserObjectInformationW ERROR_ACCESS_DENIED (0x00000005)"),
        ("window", |f| f.follow[1] = f.follow[0].clone(), r"FAIL from=WinSta0\Default to=Winlogon now=WinSta0\Winlogon"),
        ("window", |f| f.follow[1].as_mut().unwrap().to = Err(Failure { call: "OpenInputDesktop", code: Code::Win32(5) }),
            r"FAIL OpenInputDesktop ERROR_ACCESS_DENIED (0x00000005) from=WinSta0\Default"),
        ("window", |f| f.follow[1] = Err(Failure { call: "CreateWindowExW", code: Code::Win32(5) }), "FAIL CreateWindowExW ERROR_ACCESS_DENIED"),
        ("window", |f| f.follow[1].as_mut().unwrap().now = Err(Failure { call: "GetThreadDesktop", code: Code::Win32(6) }),
            r"FAIL SetThreadDesktop ERROR_BUSY (0x000000AA) from=WinSta0\Default now=GetThreadDesktop ERROR_INVALID_HANDLE (0x00000006)"),
        // Refused, but the thread is somewhere else afterwards: not "a failure leaves the thread where it was".
        ("window", |f| f.follow[1].as_mut().unwrap().now = Ok(r"WinSta0\Winlogon".into()),
            r"FAIL SetThreadDesktop ERROR_BUSY (0x000000AA) from=WinSta0\Default now=WinSta0\Winlogon"),
        // A name that wasn't read doesn't stop the check.
        ("window", |f| f.identity.as_mut().unwrap().input_desktop = Err(Failure { call: "OpenInputDesktop", code: Code::Win32(5) }), "PASS SetThreadDesktop ERROR_BUSY"),
    ];
    for (name, edit, expected) in edges {
        let mut fake = logon();
        edit(&mut fake);
        let text = self::text(&mut fake, "--child 4 8 --thread-rule").0;
        let line = text.lines().find(|l| l.starts_with(&format!("PROBE thread-rule.{name} "))).unwrap();
        assert!(line.starts_with(&format!("PROBE thread-rule.{name} {expected}")), "{line}");
    }
    // On the input desktop already, in any case of its name: both lines say so, and no thread is made.
    for thread in [r"WinSta0\Default", r"winsta0\DEFAULT"] {
        let mut fake = self::fake();
        fake.identity.as_mut().unwrap().thread_desktop = Ok(thread.into());
        let text = self::text(&mut fake, "--child 4 8 --thread-rule").0;
        let not_run = |name| format!("PROBE thread-rule.{name} FAIL not-run thread is on the input desktop\n");
        assert!(text.contains(&(not_run("device") + &not_run("window"))), "{text}");
        assert_eq!(fake.calls, ["identity", "adapters"]);
    }
}

/// PA-23's wrong-desktop half: `--wrong-desktop` runs the identity and its one line; the pointer alone says
/// whether the event was delivered, and a full count with nothing delivered is the FAIL it looks for.
#[rustfmt::skip]
#[test]
fn wrong_desktop_runs_alone_and_only_the_pointer_witnesses_delivery() {
    fn logon() -> Fake { let mut f = fake(); f.identity.as_mut().unwrap().input_desktop = Ok("Winlogon".into()); f }
    let mut fake = logon();
    let text = text(&mut fake, "--child 4 8 --no-attach --wrong-desktop").0;
    let lines: Vec<&str> = text.lines().skip(4).collect();
    assert_eq!(lines, ["PROBE input-wrong-desktop PASS sent=0 GetLastError ERROR_ACCESS_DENIED (0x00000005) delivered=no \
        target=417,311 cursor=400,300->400,300 window=none", "PROBE summary PASS passed=5 failed=0"]);
    assert_eq!(fake.calls, ["identity", "input_unattached"]);
    // A full count from here on, with no error.
    fn full(f: &mut Fake) -> &mut Unattached { let u = f.unattached.as_mut().unwrap(); (u.sent, u.error) = (1, 0); u }
    type Edge = (fn(&mut Fake), &'static str);
    let edges: [Edge; 9] = [
        // The case PA-23 looks for.
        (|f| { full(f); }, "FAIL sent=1 GetLastError 0x00000000 delivered=no target=417,311 cursor=400,300->400,300 window=none"),
        (|f| full(f).cursor = Ok(((400, 300), (418, 310))), "PASS sent=1 GetLastError 0x00000000 delivered=yes target=417,311 cursor=400,300->418,310"),
        (|f| full(f).cursor = Ok(((400, 300), (419, 311))), "FAIL sent=1 GetLastError 0x00000000 delivered=no"),
        // The window is on the wrong desktop: what it saw is printed and can't make the event delivered.
        (|f| full(f).window = Ok(true), "FAIL sent=1 GetLastError 0x00000000 delivered=no target=417,311 cursor=400,300->400,300 window=seen"),
        (|f| full(f).cursor = Err(Failure { call: "GetCursorPos", code: Code::Win32(5) }),
            "FAIL sent=1 GetLastError 0x00000000 delivered=unknown target=417,311 cursor=GetCursorPos ERROR_ACCESS_DENIED (0x00000005) window=none"),
        // Already at the target before the send: the pointer can't witness anything.
        (|f| full(f).cursor = Ok(((416, 312), (417, 311))), "FAIL sent=1 GetLastError 0x00000000 delivered=unknown"),
        (|f| f.unattached.as_mut().unwrap().cursor = Err(Failure { call: "OpenInputDesktop", code: Code::Win32(5) }), "PASS sent=0 GetLastError ERROR_ACCESS_DENIED (0x00000005) delivered=unknown"),
        (|f| full(f).window = Err(Failure { call: "CreateWindowExW", code: Code::Win32(5) }),
            "FAIL sent=1 GetLastError 0x00000000 delivered=no target=417,311 cursor=400,300->400,300 window=CreateWindowExW ERROR_ACCESS_DENIED (0x00000005)"),
        (|f| f.unattached = Err(Failure { call: "GetSystemMetrics", code: Code::Unsupported }), "FAIL GetSystemMetrics unsupported"),
    ];
    for (edit, expected) in edges {
        let mut fake = logon();
        edit(&mut fake);
        let text = self::text(&mut fake, "--child 4 8 --no-attach --wrong-desktop").0;
        let line = text.lines().nth(4).unwrap();
        assert!(line.starts_with(&format!("PROBE input-wrong-desktop {expected}")) && !line.ends_with("..."), "{line}");
    }
    // On the input desktop it isn't the wrong desktop: nothing is sent.
    let mut fake = self::fake();
    let text = self::text(&mut fake, "--child 4 8 --no-attach --wrong-desktop").0;
    assert!(text.contains("PROBE input-wrong-desktop FAIL not-run thread is on the input desktop\n"), "{text}");
    assert_eq!(fake.calls, ["identity"]);
}

/// A `clip-token` line with no SYSTEM read, as the verdicts don't depend on it.
fn tok(judged: bool, closed: Result<(), Failure>, whose: Result<Whose, Failure>) -> (bool, String) {
    let (pass, detail) = token(
        judged,
        closed,
        whose,
        Err(w32("GetClipboardAccessToken", 5)),
    );
    (
        pass,
        detail.replace(
            " self=GetClipboardAccessToken ERROR_ACCESS_DENIED (0x00000005)",
            "",
        ),
    )
}

#[rustfmt::skip]
fn w32(call: &'static str, code: u32) -> Failure { Failure { call, code: Code::Win32(code) } }

fn clipboard_text(fake: &mut Fake) -> String {
    let mut out = Vec::new();
    let mut report = Report::new(&mut out);
    clipboard(fake, &mut report, "s");
    report.finish();
    String::from_utf8(out).unwrap()
}

const CLIPBOARD: &str = "PROBE clip-found PASS no-text
PROBE clip-desktops.default-winlogon PASS wrote=jdv-probe-clip-s-1 read=jdv-probe-clip-s-1
PROBE clip-desktops.winlogon-default PASS wrote=jdv-probe-clip-s-2 read=jdv-probe-clip-s-2
PROBE clip-listen PASS default=1 winlogon=1
PROBE clip-contention PASS opens=3 failed=0 p50us=900 maxus=25000 over20ms=1 contender=40
PROBE clip-token.plain PASS close=ok yields=system self=system
PROBE clip-token.anonymous PASS close=ok yields=anonymous self=anonymous
PROBE clip-token.user PASS close=ok yields=user self=user
PROBE clip-token.read PASS close=ok yields=system self=system
PROBE clip-left PASS text=jdv-probe-clip-s-5
PROBE summary PASS passed=10 failed=0
";

#[rustfmt::skip]
#[test]
fn the_clipboards_lines_in_order_on_their_desktops_with_no_attach() {
    let mut fake = fake();
    assert_eq!(clipboard_text(&mut fake), CLIPBOARD);
    let calls = "clip_read Winlogon Plain, clip_heard, clip_write Default Plain, clip_read Winlogon Plain, clip_heard, \
        clip_write Winlogon Plain, clip_read Default Plain, clip_heard, clip_contention 20 1s, clip_write Default Plain, \
        clip_write Default Anonymous, clip_write Default User, clip_read Default Plain, clip_read Default Plain";
    assert_eq!(fake.calls.join(", "), calls.split_whitespace().collect::<Vec<_>>().join(" "));
    let mut fake = self::fake();
    let names = |text: &str| text.lines().map(|l| l.split(' ').nth(1).unwrap().to_owned()).collect::<Vec<_>>();
    let names = names(&text(&mut fake, "--child 4 8 --clipboard").0);
    assert_eq!(names[..4], ["session", "thread-desktop", "input-desktop", "token"]);
    assert_eq!(names[4..], CLIPBOARD.lines().map(|l| l.split(' ').nth(1).unwrap()).collect::<Vec<_>>());
    assert!(!fake.calls.contains(&"attach".to_owned()));
}

#[rustfmt::skip]
#[test]
fn a_failed_write_fails_its_lines_and_nothing_is_heard() {
    let (mut fake, denied) = (fake(), w32("OpenClipboard", 5));
    fake.write = Err(denied);
    let text = clipboard_text(&mut fake);
    assert!(text.contains(&format!("PROBE clip-desktops.default-winlogon FAIL {denied}\n")), "{text}");
    assert!(text.contains("PROBE clip-listen FAIL default=0 winlogon=0\n"), "{text}");
    assert!(text.contains(&format!("PROBE clip-token.user FAIL close={denied} yields=system self=system\n")), "{text}");
    let holder = "PROBE clip-holder PASS after=clip-desktops.default-winlogon window=LockApp.exe\n";
    assert!(text.contains(&format!("{holder}PROBE clip-desktops.default-winlogon FAIL")), "{text}");
    assert_eq!(text.matches("PROBE clip-holder PASS").count(), 5, "{text}");
    let at: Vec<&String> = fake.calls.iter().filter(|c| c.starts_with("clip_holder")).collect();
    assert_eq!(at[..2], ["clip_holder Default", "clip_holder Winlogon"], "the refused write's desktop");
}

#[rustfmt::skip]
#[test]
fn a_ran_out_open_reads_the_holder_and_a_failed_read_is_never_none() {
    let mut fake = fake();
    (fake.contended.opens[1], fake.holder) = (None, Ok(None));
    let text = clipboard_text(&mut fake);
    assert!(text.contains("PROBE clip-holder PASS after=clip-contention window=none\nPROBE clip-contention FAIL"), "{text}");
    assert_eq!(text.matches("clip-holder").count(), 1, "{text}");
    let failed = w32("GetOpenClipboardWindow", 5);
    (fake, fake.holder) = (self::fake(), Err(failed));
    fake.contended.opens[0] = None;
    let text = clipboard_text(&mut fake);
    assert!(text.contains(&format!("PROBE clip-holder FAIL {failed}\nPROBE clip-contention FAIL")), "{text}");
}

#[rustfmt::skip]
#[test]
fn each_clipboard_verdict() {
    let (shown, refused) = (|(p, d): (bool, String)| format!("{p} {d}"), w32("GetClipboardAccessToken", 5));
    assert_eq!(shown(shared("a", Some("b".into()))), "false wrote=a read=b");
    assert_eq!(shown(shared("a", None)), "false wrote=a read=no-text");
    assert_eq!(listened(&[Ok(0), Err(refused), Ok(2)]), Err(refused));
    assert_eq!(listened(&[Ok(3), Ok(3), Ok(5)]).map(shown), Ok("false default=0 winlogon=2".into()));
    let lone = Contended { opens: vec![Some(10)], contender: 0 };
    assert_eq!(shown(contention(&lone)), "false opens=1 failed=0 p50us=10 maxus=10 over20ms=0 contender=0");
    let ran_out = Contended { opens: vec![None, Some(10)], contender: 9 };
    assert_eq!(shown(contention(&ran_out)), "false opens=2 failed=1 p50us=10 maxus=10 over20ms=1 contender=9");
    assert_eq!(shown(tok(true, Ok(()), Ok(Whose::System))), "false close=ok yields=system");
    assert_eq!(shown(tok(false, Ok(()), Ok(Whose::System))), "true close=ok yields=system");
    let none = "true close=ok yields=none GetClipboardAccessToken ERROR_ACCESS_DENIED (0x00000005)";
    assert_eq!(shown(tok(true, Ok(()), Ok(Whose::Refused(refused)))), none);
    assert_eq!(shown(tok(true, Ok(()), Ok(Whose::Other))), "true close=ok yields=other");
    let (nobody, no_token) = (w32("WTSQueryUserToken", 1008), "WTSQueryUserToken ERROR_NO_TOKEN (0x000003F0)");
    assert_eq!(shown(tok(true, Err(nobody), Err(nobody))), format!("false close={no_token} yields={no_token}"));
    let missing = "false close=ok yields=GetProcAddress 0x0000007F";
    assert_eq!(shown(tok(false, Ok(()), Err(w32("GetProcAddress", 127)))), missing);
}

/// `--paste`'s lines for `fake`, each text with the stamp `s`.
fn paste_text(fake: &mut Fake) -> String {
    let mut out = Vec::new();
    let mut report = Report::new(&mut out);
    let identity = fake.identity.clone();
    paste(fake, &identity, &mut report, "s");
    report.finish();
    String::from_utf8(out).unwrap()
}

fn on_winlogon() -> Fake {
    let mut fake = fake();
    fake.identity.as_mut().unwrap().thread_desktop = Ok(r"WinSta0\Winlogon".into());
    fake
}

/// Notepad and the classic consoles under the three closes, Terminal under `anonymous`, in order, a new
/// text each paste; the logon box alone, once, when the child is on `Winlogon`; the attach first, nothing else.
#[rustfmt::skip]
#[test]
fn paste_takes_each_target_in_order_under_its_closes_after_the_attach() {
    let mut fake = fake();
    assert_eq!(paste_text(&mut fake), "PROBE paste.notepad PASS found=yes sent=18 chars=19 anonymous=yes plain=yes user=yes
PROBE paste.terminal PASS found=yes sent=6 chars=19 anonymous=yes
PROBE paste.conhost-cmd PASS found=yes sent=18 chars=19 anonymous=yes plain=yes user=yes
PROBE paste.conhost-vt PASS found=yes sent=18 chars=19 anonymous=yes plain=yes user=yes
PROBE summary PASS passed=4 failed=0
");
    let pastes = ["Notepad Anonymous", "Notepad Plain", "Notepad User", "Terminal Anonymous", "ConhostCmd Anonymous",
        "ConhostCmd Plain", "ConhostCmd User", "ConhostVt Anonymous", "ConhostVt Plain", "ConhostVt User"];
    let calls: Vec<String> = (1..).zip(pastes).map(|(n, p)| format!("paste {p} jdv-probe-clip-s-{n:02}")).collect();
    assert_eq!(fake.calls, calls);

    let mut fake = on_winlogon();
    let logon = "PROBE paste.logon PASS found=focus sent=6 chars=19 anonymous=yes\nPROBE summary PASS passed=1 failed=0\n";
    assert_eq!(paste_text(&mut fake), logon);
    assert_eq!(fake.calls, ["paste Logon Anonymous jdv-probe-clip-s-01"]);

    let mut fake = self::fake();
    let text = text(&mut fake, "--child 4 8 --paste").0;
    let names: Vec<&str> = text.lines().map(|l| l.split(' ').nth(1).unwrap()).collect();
    assert_eq!(names[4..], ["attach", "paste.notepad", "paste.terminal", "paste.conhost-cmd", "paste.conhost-vt", "summary"]);
    assert_eq!(fake.calls[..2], ["identity", "attach"]);
    assert!(fake.calls[2..].iter().all(|c| c.starts_with("paste ")) && fake.calls.len() == 12);
    // The stamp is the run's nonce: 16 hex digits.
    assert_eq!(fake.calls[2].len(), "paste Notepad Anonymous jdv-probe-clip--01".len() + 16, "{}", fake.calls[2]);
    let mut fake = self::fake();
    let text = self::text(&mut fake, "--child 4 8 --no-attach --paste").0;
    assert!(!text.contains("PROBE attach ") && !fake.calls.contains(&"attach".to_owned()), "{text}");
}

/// Each `arrived` value and its verdict, one close of three `no`, a failed paste, and a target not found.
#[rustfmt::skip]
#[test]
fn each_paste_verdict() {
    let shown = |(p, d): (bool, String)| format!("{p} {d}");
    let one = |arrived| shown(pasted(Target::Terminal, 34, &[(Close::Anonymous, Ok(Pasted { arrived, ..ARRIVED }))]));
    assert_eq!(one(Arrived::Yes), "true found=yes sent=6 chars=34 anonymous=yes");
    assert_eq!(one(Arrived::No), "false found=yes sent=6 chars=34 anonymous=no");
    assert_eq!(one(Arrived::Unknown(None)), "false found=yes sent=6 chars=34 anonymous=unknown");
    let unread = Arrived::Unknown(Some(w32("ReadConsoleOutputCharacterW", 6)));
    assert_eq!(one(unread), "false found=yes sent=6 chars=34 anonymous=unknown ReadConsoleOutputCharacterW \
        ERROR_INVALID_HANDLE (0x00000006)");

    type Edge = (fn(&mut Fake), &'static str);
    let edges: [Edge; 4] = [
        (|f| f.paste = |t, c| Ok(Pasted { arrived: if (t, c) == (Target::ConhostCmd, Close::Plain) { Arrived::No } else { Arrived::Yes }, ..ARRIVED }),
            "PROBE paste.conhost-cmd FAIL found=yes sent=18 chars=19 anonymous=yes plain=no user=yes\n"),
        (|f| f.paste = |t, c| if (t, c) == (Target::Notepad, Close::User) { Err(w32("WTSQueryUserToken", 1008)) } else { Ok(ARRIVED) },
            "PROBE paste.notepad FAIL found=yes sent=12 chars=19 anonymous=yes plain=yes user=WTSQueryUserToken ERROR_NO_TOKEN (0x000003F0)\n"),
        (|f| f.paste = |t, _| Ok(Pasted { found: t != Target::ConhostVt, sent: 0, ..ARRIVED }),
            "PROBE paste.conhost-vt FAIL found=no sent=0 chars=19\nPROBE summary FAIL passed=3 failed=1\n"),
        (|f| f.paste = |_, _| Err(Failure { call: "FindWindowExW", code: Code::Unsupported }),
            "PROBE paste.terminal FAIL found=no sent=0 chars=19 anonymous=FindWindowExW unsupported\n"),
    ];
    for (edit, expected) in edges {
        let mut fake = fake();
        edit(&mut fake);
        let text = paste_text(&mut fake);
        assert!(text.contains(expected), "{text}");
    }
    // A target not found is pasted once, and the next target is still taken.
    let mut fake = fake();
    fake.paste = |t, _| Ok(Pasted { found: t != Target::Notepad, ..ARRIVED });
    paste_text(&mut fake);
    assert_eq!(fake.calls[..2], ["paste Notepad Anonymous jdv-probe-clip-s-01", "paste Terminal Anonymous jdv-probe-clip-s-02"]);
    let mut fake = on_winlogon();
    fake.paste = |_, _| Ok(Pasted { found: false, sent: 0, arrived: Arrived::Unknown(None) });
    assert!(paste_text(&mut fake).starts_with("PROBE paste.logon FAIL found=none sent=0 chars=19\n"));
}

/// `keys` and one `key.<i>.<key>` per read come after `input` and before `sas-policy`, the steps sent
/// in SEQ's order, and `toggled` only on a lock key.
#[rustfmt::skip]
#[test]
fn keys_come_after_input_with_one_line_per_read() {
    let mut fake = fake();
    let text = text(&mut fake, "--child 4 8 --keys escape,lshift+,lshift?,capslock?,lshift-").0;
    let tail: Vec<&str> = text.lines().skip(13).collect();
    assert_eq!(tail, ["PROBE input PASS sent=1 target=529,395 read=530,394",
        "PROBE keys PASS sent=4/4 desktop=Winlogon layout=04090409",
        "PROBE key.3.lshift PASS down=yes", "PROBE key.4.capslock PASS down=no toggled=no",
        "PROBE sas-policy PASS SoftwareSASGeneration=3", "PROBE summary PASS passed=18 failed=0"], "{text}");
    let steps = "keys [Down(Escape), Up(Escape), Down(Lshift), Read(Lshift), Read(Capslock), Up(Lshift)]";
    assert_eq!(fake.calls[fake.calls.len() - 3..], ["input", steps, "sas_policy"]);
    let mut fake = self::fake();
    assert!(!self::text(&mut fake, "").0.contains("PROBE key"));
    assert!(!fake.calls.iter().any(|c| c.starts_with("keys")));
}

/// `keys` FAILs naming the first event refused, as its place in SEQ and its form, and a missing layout is `none`.
#[rustfmt::skip]
#[test]
fn keys_fail_naming_the_first_refused_event_and_a_missing_layout_is_none() {
    let line = |fake: &mut Fake| {
        let text = text(fake, "--child 4 8 --keys a?,escape,lwin+").0;
        text.lines().find(|l| l.starts_with("PROBE keys ")).unwrap().to_owned()
    };
    let mut fake = fake();
    fake.refused = Some(1);
    assert_eq!(line(&mut fake), "PROBE keys FAIL sent=2/3 desktop=Winlogon layout=04090409 refused=2.escape- \
        SendInput ERROR_ACCESS_DENIED (0x00000005)");
    (fake, fake.layout) = (self::fake(), None);
    assert_eq!(line(&mut fake), "PROBE keys PASS sent=3/3 desktop=Winlogon layout=none");
    let text = self::text(&mut Unsupported, "--child 4 8 --keys a?");
    assert!(text.0.contains("\nPROBE input FAIL SendInput unsupported\nPROBE keys FAIL SendInput unsupported\nPROBE sas-policy "));
}

/// A read's line: `down`, and `toggled` for the three lock keys only, `unknown` when it wasn't read.
#[rustfmt::skip]
#[test]
fn toggled_shows_on_a_lock_key_only() {
    let shown = |key, down, toggled| pressed(key, KeyState { down, toggled }).1;
    assert_eq!([shown(Key::Lshift, true, Some(true)), shown(Key::A, false, None)], ["down=yes", "down=no"]);
    assert_eq!([shown(Key::Capslock, false, Some(true)), shown(Key::VkCapslock, true, Some(false)),
        shown(Key::VkNumlock, false, None)], ["down=no toggled=yes", "down=yes toggled=no", "down=no toggled=unknown"]);
}

/// The child's worst case under `--keys`: 4 adapters of 4 attached outputs and 8 reads, its `echo` first, is
/// relayed whole within the relay's 48 lines, the duplication run on the first attached output only.
#[rustfmt::skip]
#[test]
fn the_childs_worst_case_with_keys_fits_the_relay() {
    let mut fake = fake();
    fake.adapters = Ok(vec![adapter(&[true; 5]); 5]);
    fake.duplicate.as_mut().unwrap().frames = vec![POINTER_ONLY; 3];
    let seq = format!("{},{}", ["vk-numlock?"; 8].join(","), ["vk-capslock"; 8].join(","));
    let args = Args::parse(&["--child", "4", "8", "--keys", &seq].map(String::from)).unwrap();
    let mut out = Vec::new();
    let mut report = Report::new(&mut out);
    report.print(&Line::new("echo", Verdict::Pass, "nonce=0123456789abcdef").unwrap());
    run_with(&mut fake, &mut sound(), &args, report);
    let lines: Vec<String> = String::from_utf8(out).unwrap().lines().map(String::from).collect();
    let relayed = crate::relaunch::relay(&lines, "child");
    assert!(lines.len() <= 48 && relayed.len() == lines.len(), "{}", lines.len());
    assert!(relayed.iter().all(|l| l.name.starts_with("child.") && !l.detail.ends_with("...")));
    assert_eq!(relayed[lines.len() - 3].to_string(), "PROBE child.key.8.vk-numlock PASS down=no toggled=no");
    let duplicated = fake.calls.iter().filter(|c| c.starts_with("duplicate "));
    assert_eq!(duplicated.collect::<Vec<_>>(), ["duplicate 0 0 120"]);
}

/// The three `--key-repeat` lines a run prints with `repeated` as the fake's answer.
fn repeat_lines(repeated: Result<Repeated, Failure>) -> Vec<String> {
    let mut fake = Fake { repeated, ..fake() };
    let text = text(&mut fake, "--child 4 8 --key-repeat").0;
    text.lines()
        .filter(|l| l.starts_with("PROBE key-"))
        .map(String::from)
        .collect()
}

/// `--key-repeat` runs after the attach in place of the other checks, holding PA-43's 2 s, and passes
/// for more than one key-down.
#[rustfmt::skip]
#[test]
fn key_repeat_runs_alone_after_the_attach_and_passes_for_a_repeat() {
    let mut fake = fake();
    let text = text(&mut fake, "--child 4 8 --key-repeat").0;
    let tail: Vec<&str> = text.lines().skip(4).collect();
    assert_eq!(tail, [r"PROBE attach PASS from=WinSta0\Default to=Default",
        "PROBE key-repeat PASS downs=31 held=2000ms first=500ms", "PROBE key-repeat.again PASS previous=down",
        "PROBE key-release PASS down-before=5/5 none-after=20ms", "PROBE summary PASS passed=8 failed=0"], "{text}");
    assert_eq!(fake.calls, ["identity", "attach", "key_repeat 2s"]);
}

/// One key-down is FAIL and none `not-delivered`; each `previous`; `over`; a failed call on all three lines.
#[rustfmt::skip]
#[test]
fn each_key_repeat_verdict() {
    let once = Repeated { downs: 1, first: None, ..REPEATED };
    assert_eq!(repeat_lines(Ok(once))[0], "PROBE key-repeat FAIL downs=1 held=2000ms first=none");
    let none = Repeated { downs: 0, first: None, previous: None, ..REPEATED };
    assert_eq!(repeat_lines(Ok(none))[..2], ["PROBE key-repeat FAIL not-delivered downs=0 held=2000ms first=none",
        "PROBE key-repeat.again FAIL previous=none"]);
    let up = Repeated { previous: Some(false), ..REPEATED };
    assert_eq!(repeat_lines(Ok(up))[1], "PROBE key-repeat.again PASS previous=up");
    let over = Repeated { down_before: 3, none_after: None, ..REPEATED };
    assert_eq!(repeat_lines(Ok(over))[2], "PROBE key-release PASS down-before=3/5 none-after=over");
    let failed = "FAIL SetForegroundWindow ERROR_ACCESS_DENIED (0x00000005)";
    assert_eq!(repeat_lines(Err(w32("SetForegroundWindow", 5))), [format!("PROBE key-repeat {failed}"),
        format!("PROBE key-repeat.again {failed}"), format!("PROBE key-release {failed}")]);
    let unsupported = self::text(&mut Unsupported, "--child 4 8 --key-repeat").0;
    assert!(unsupported.contains("\nPROBE key-repeat FAIL CreateWindowExW unsupported\n"), "{unsupported}");
}

/// A test window that isn't the foreground one after the click FAILs all three lines `not-run not foreground`.
#[rustfmt::skip]
#[test]
fn a_window_not_in_the_foreground_fails_all_three_lines_not_run() {
    let behind = Repeated { foreground: false, downs: 0, first: None, previous: None, down_before: 0, none_after: None };
    assert_eq!(repeat_lines(Ok(behind)), ["PROBE key-repeat FAIL not-run not foreground",
        "PROBE key-repeat.again FAIL not-run not foreground", "PROBE key-release FAIL not-run not foreground"]);
}

/// With `--rights`, the attach opens the input desktop with exactly those rights and its detail ends
/// `rights=<LIST>`, and the later checks run on that thread as before; without it no line changes (above).
#[rustfmt::skip]
#[test]
fn rights_attach_with_exactly_those_and_the_detail_ends_with_them() {
    let mut fake = fake();
    let (text, summary) = self::text(&mut fake, "--child 4 8 --rights read,write,switch");
    let attach = "PROBE attach PASS from=WinSta0\\Default to=Default";
    assert_eq!((text, summary.exit_code()), (PASSED.replace(attach, &format!("{attach} rights=read,write,switch")), 0));
    let calls = "identity, attach_with 0x181, adapters, duplicate 0 0 120, devices 0 0, gdi 30, input, sas_policy";
    assert_eq!(fake.calls.join(", "), calls);

    let mut fake = self::fake();
    let text = self::text(&mut fake, "--child 4 8 --rights all --keys a?").0;
    assert!(text.contains(&format!("\n{attach} rights=all\n")), "{text}");
    assert_eq!(fake.calls[1], "attach_with 0x10000000");
    assert!(fake.calls.iter().any(|c| c.starts_with("keys ")) && !fake.calls.contains(&"attach".to_owned()));

    let mut fake = self::fake();
    let text = self::text(&mut fake, "--child 4 8 --rights hook --key-repeat").0;
    assert!(text.contains(&format!("\n{attach} rights=hook\n")), "{text}");
    assert_eq!(fake.calls, ["identity", "attach_with 0x8", "key_repeat 2s"]);
}

/// A refused attach with chosen rights is a FAIL naming the call, its detail still ending `rights=<LIST>`.
#[test]
fn a_refused_attach_with_rights_names_the_call_and_the_rights() {
    let text = self::text(&mut Unsupported, "--child 4 8 --rights read,enumerate").0;
    let refused = "\nPROBE attach FAIL OpenInputDesktop unsupported rights=read,enumerate\n";
    assert!(text.contains(refused), "{text}");
}

/// Keeps what was written and, at each flush, the text written by then.
struct Flushes(Vec<u8>, Vec<String>);

impl Write for Flushes {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.1.push(String::from_utf8_lossy(&self.0).into_owned());
        Ok(())
    }
}

/// `--switch` runs after the attach and the enumeration's lines in place of the other checks, prints
/// `switch.ready` from the callback, flushed at once, then `switch.<kind>`, PASS for a non-black copy.
#[rustfmt::skip]
#[test]
fn switch_runs_after_the_enumeration_and_flushes_the_ready_line() {
    let mut fake = fake();
    let (text, summary) = text(&mut fake, "--child 4 8 --frames 5 --switch lock");
    assert_eq!(names(&text)[4..], ["attach", "adapters", "adapter.0", "output.0.0", "switch.ready", "switch.lock", "summary"]);
    let tail: Vec<&str> = text.lines().skip(8).collect();
    assert_eq!(tail, ["PROBE switch.ready PASS output=0.0",
        "PROBE switch.lock PASS lost-after=1500ms desktop=Default recovered=820ms attempts=3 nonblack=1.00 lit=4 luma=255 size=4x1",
        "PROBE summary PASS passed=10 failed=0"]);
    assert_eq!((fake.calls.join(", "), summary.exit_code()), ("identity, attach, adapters, switch Lock 5".to_owned(), 0));

    let mut out = Flushes(Vec::new(), Vec::new());
    let args = Args::parse(&["--child", "4", "8", "--switch", "cad"].map(String::from)).unwrap();
    run(&mut self::fake(), &mut sound(), &args, &mut out);
    assert_eq!(out.1.len(), 1);
    assert!(out.1[0].ends_with("PROBE switch.ready PASS output=0.0\n"), "{}", out.1[0]);
}

/// The `switch.<kind>` line a run prints with `edit` made to the fake's answer, and whether `switch.ready` was.
fn switch_line(edit: impl FnOnce(&mut Result<Switched, Failure>)) -> (String, bool) {
    let mut fake = fake();
    edit(&mut fake.switched);
    let text = text(&mut fake, "--child 4 8 --switch cad").0;
    let line = text.lines().find(|l| l.starts_with("PROBE switch.cad "));
    (
        line.unwrap().to_owned(),
        text.contains("PROBE switch.ready "),
    )
}

/// No `ACCESS_LOST` is `no-switch`; a black copy at `RECOVER` is `black`; the last attempt's failure is named
/// before the detail; a failed call before the ready frame prints no `switch.ready`.
#[rustfmt::skip]
#[test]
fn each_switch_verdict() {
    let detail = "lost-after=1500ms desktop=Default recovered=820ms attempts=3";
    assert_eq!(switch_line(|s| s.as_mut().unwrap().lost = None), ("PROBE switch.cad FAIL no-switch".to_owned(), true));
    let black = format!("PROBE switch.cad FAIL black {detail} nonblack=0.00 lit=0 luma=0 size=4x1");
    assert_eq!(switch_line(|s| s.as_mut().unwrap().copied = Ok(row(4, 0))), (black, true));
    let lost = hr("AcquireNextFrame", 0x887A_0026);
    let failed = format!("PROBE switch.cad FAIL {lost} {detail} nonblack=none");
    assert_eq!(switch_line(|s| s.as_mut().unwrap().copied = Err(lost)), (failed, true));
    let denied = hr("DuplicateOutput", 0x8007_0005);
    assert_eq!(switch_line(|s| *s = Err(denied)), (format!("PROBE switch.cad FAIL {denied}"), false));
    let unsupported = self::text(&mut Unsupported, "--child 4 8 --switch lock").0;
    assert!(unsupported.contains("\nPROBE switch.lock FAIL DuplicateOutput unsupported\nPROBE summary FAIL"), "{unsupported}");
}

/// PA-06: after a `cad FAIL black ... nonblack=0.00` at 1920x1080, the line also shows the lit pixels, the
/// brightest luma and the size, so a near-black screen reads apart from a black frame. 3 dim pixels of 2,000 are
/// still `black` under the rule below. A pixel at 8 is unlit but counts for the luma; the padding after each
/// row is read for neither.
#[rustfmt::skip]
#[test]
fn a_near_black_copy_shows_its_lit_pixels_luma_and_size() {
    let detail = "lost-after=1500ms desktop=Default recovered=820ms attempts=3";
    let mut bytes = vec![0u8; 2 * 4004];
    for at in [0, 4, 8] { bytes[at..at + 3].copy_from_slice(&[40, 40, 40]); } // three grey pixels, row 0
    bytes[4004..4007].copy_from_slice(&[8, 8, 8]); // unlit, row 1
    bytes[4000..4004].copy_from_slice(&[255; 4]); // row 0's padding
    let dim = Image { width: 1000, height: 2, stride: 4004, bytes };
    assert_eq!(dim.nonblack(), 3.0 / 2000.0);
    let line = format!("PROBE switch.cad FAIL black {detail} nonblack=0.00 lit=3 luma=40 size=1000x2");
    assert_eq!(switch_line(|s| s.as_mut().unwrap().copied = Ok(dim)), (line, true));
    let red = Image { width: 2, height: 1, stride: 8, bytes: vec![0, 0, 255, 0, 0, 0, 9, 0] }; // BT.601: 76, then 2
    let line = format!("PROBE switch.cad PASS {detail} nonblack=1.00 lit=2 luma=76 size=2x1");
    assert_eq!(switch_line(|s| s.as_mut().unwrap().copied = Ok(red)), (line, true));
}

/// `width` by `height` pixels, the first `lit` of them grey at `level` and the rest black, rows unpadded.
fn lit_image(width: u32, height: u32, lit: usize, level: u8) -> Image {
    let mut bytes = vec![0u8; width as usize * height as usize * 4];
    for pixel in bytes.as_chunks_mut::<4>().0.iter_mut().take(lit) {
        *pixel = [level, level, level, 255];
    }
    Image {
        width,
        height,
        stride: width as usize * 4,
        bytes,
    }
}

/// PA-06's rule: PASS when `nonblack` is at least 1 %, or when at least 1,000
/// pixels are lit and the brightest has a luma of at least 128. A Ctrl+Alt+Del screen on the Basic Display
/// Adapter (6,411 lit of 480,000, luma 255) passes either way; the same 6,411 of 1920x1080's 2,073,600 (0.31 %)
/// passes only by the second arm; 999 lit, or a luma of 127, is still `black`, and so is a black frame.
#[rustfmt::skip]
#[test]
fn a_near_black_screen_with_text_passes_by_lit_and_luma() {
    let detail = "lost-after=1500ms desktop=Default recovered=820ms attempts=3";
    let line = |image: Image| switch_line(|s| s.as_mut().unwrap().copied = Ok(image)).0;
    assert_eq!(line(lit_image(800, 600, 6411, 255)),
        format!("PROBE switch.cad PASS {detail} nonblack=0.01 lit=6411 luma=255 size=800x600"));
    assert_eq!(line(lit_image(1920, 1080, 6411, 255)),
        format!("PROBE switch.cad PASS {detail} nonblack=0.00 lit=6411 luma=255 size=1920x1080"));
    assert_eq!(line(lit_image(1920, 1080, 1000, 128)),
        format!("PROBE switch.cad PASS {detail} nonblack=0.00 lit=1000 luma=128 size=1920x1080"));
    assert_eq!(line(lit_image(1920, 1080, 999, 255)),
        format!("PROBE switch.cad FAIL black {detail} nonblack=0.00 lit=999 luma=255 size=1920x1080"));
    assert_eq!(line(lit_image(1920, 1080, 6411, 127)),
        format!("PROBE switch.cad FAIL black {detail} nonblack=0.00 lit=6411 luma=127 size=1920x1080"));
    assert_eq!(line(lit_image(1920, 1080, 0, 0)),
        format!("PROBE switch.cad FAIL black {detail} nonblack=0.00 lit=0 luma=0 size=1920x1080"));
}
