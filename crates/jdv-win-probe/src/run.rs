//! The probe's checks in order, from the identity to `sas`, each judged and printed as a `PROBE` line, then the
//! summary. They run over a [`Probe`]: `probe::Win32Probe` on Windows, in the tests a fake or
//! [`Unsupported`]. Under `--audio`, the audio lines run instead, over an [`AudioProbe`] ([`audio`]).

use crate::Args;
use crate::keys::Keys;
use crate::report::{Line, Summary, Verdict};
use jdv_platform_win::audio_probe::{self, AudioProbe, Format};
use jdv_platform_win::display_plan::Decision;
use jdv_platform_win::probe::{Adapter, Code, Device, Duplication, Failure, Frame, Grab, Identity};
use jdv_platform_win::probe::{Arrived, Pasted, Target};
use jdv_platform_win::probe::{Close, Contended, On, Whose};
use jdv_platform_win::probe::{Damage, Followed, Holder, Locked, shows_lock};
use jdv_platform_win::probe::{
    Image, Output, Pointer, Probe, Unattached, integrity_name, level_name,
};
use jdv_platform_win::probe::{Key, KeyState, Repeated, Step, Switch, Switched};
use std::io::Write;
use std::time::{Duration, Instant};

/// The most adapters, outputs of each and duplicated outputs a run reports.
const MOST: usize = 4;
/// GDI grabs of the virtual screen.
const GRABS: u32 = 30;
/// How long PA-37's lock check waits for `Winlogon` after `LockWorkStation`.
const LOCK_WAIT: Duration = Duration::from_secs(5);
/// The least share of non-black pixels in an image that isn't black.
const NONBLACK: f64 = 0.01;
/// `D3D_FEATURE_LEVEL_11_0`, the least level PA-08 passes.
const LEVEL_11_0: u32 = 0xB000;
/// How long the clipboard's listener is given to hear each write (PA-49).
const SETTLE: Duration = Duration::from_millis(500);
/// PA-49's timed opens, each bounded at [`OPEN_BOUND`].
const OPENS: u32 = 20;
const OPEN_BOUND: Duration = Duration::from_secs(1);
/// The clipboard retry's 5 tries 5 ms apart (`clipboard_text`) give up after 20 ms of waits, in microseconds.
const BUDGET_US: u32 = 20_000;
/// What a check that needs a thread off the input desktop prints when its thread is on it.
const NOT_RUN: &str = "not-run thread is on the input desktop";
/// How long `--key-repeat` holds `a` down (PA-43's 2 s).
const HOLD: Duration = Duration::from_secs(2);
/// What `--key-repeat`'s three lines print when the test window isn't the foreground one.
const NOT_FOREGROUND: &str = "not-run not foreground";
/// An `audio.read*` line's read (AUD-4, AUD-6) and an `audio.watch.<n>` line's (AUD-5), in milliseconds.
const READ_MS: u32 = 10_000;
const WATCH_MS: u32 = 1_000;
/// How often a watch read starts (AUD-5); a millisecond in the tests, whose fake answers at once.
const TICK: Duration = if cfg!(test) {
    Duration::from_millis(1)
} else {
    Duration::from_secs(1)
};

/// Prints lines to `out` as they come, so a parent relays what a stuck child got to, and counts them.
pub struct Report<'a> {
    out: &'a mut dyn Write,
    summary: Summary,
}

impl<'a> Report<'a> {
    /// A report to `out` with no line yet.
    pub fn new(out: &'a mut dyn Write) -> Self {
        let summary = Summary::default();
        Report { out, summary }
    }

    /// Prints `line` and counts it. A failed write is dropped.
    pub fn print(&mut self, line: &Line) {
        self.summary.add(line);
        let _ = writeln!(self.out, "{line}");
    }

    /// Flushes the lines printed so far, so a parent reads them now (for `switch.ready`). A failure is dropped.
    pub fn flush(&mut self) {
        let _ = self.out.flush();
    }

    /// Prints check `name`: PASS or FAIL as judged, or FAIL naming the failed call.
    pub fn judge(&mut self, name: &str, judged: Result<(bool, String), Failure>) {
        let (pass, detail) = judged.unwrap_or_else(|failure| (false, failure.to_string()));
        let verdict = if pass { Verdict::Pass } else { Verdict::Fail };
        self.print(&Line::new(name, verdict, &detail).expect("a valid name"));
    }

    /// Prints a value read as a PASS, or the failed call as a FAIL.
    pub fn value(&mut self, name: &str, value: Result<String, Failure>) {
        self.judge(name, value.map(|detail| (true, detail)));
    }

    /// Prints the summary of the lines before it and gives it.
    pub fn finish(self) -> Summary {
        let _ = writeln!(self.out, "{}", self.summary.line());
        self.summary
    }
}

/// Runs the checks with `args`' options, printing their lines and the summary to `out`; the relaunch is `relaunch`'s.
/// `sound` answers `--audio`'s lines.
pub fn run(
    probe: &mut dyn Probe,
    sound: &mut dyn AudioProbe,
    args: &Args,
    out: &mut dyn Write,
) -> Summary {
    run_with(probe, sound, args, Report::new(out))
}

/// [`run`], after the lines `report` holds already: a child's `echo` (PA-01), which its summary counts.
#[rustfmt::skip]
pub fn run_with(probe: &mut dyn Probe, sound: &mut dyn AudioProbe, args: &Args, mut report: Report<'_>) -> Summary {
    let (Args::Probe { frames, attach, lock, damage, display, thread_rule, wrong_desktop, clipboard, paste, audio, watch, keys, sas_child, key_repeat, rights, switch, .. }
        | Args::Child { frames, attach, lock, damage, display, thread_rule, wrong_desktop, clipboard, paste, audio, watch, keys, sas_child, key_repeat, rights, switch, .. }) = *args;
    let only = matches!(args, Args::Child { identity_only, .. } if *identity_only);
    let identity = identity(probe, &mut report);
    if only {
        return report.finish();
    }
    if audio {
        // In place of the attach and the other checks.
        self::audio(sound, false, watch, &mut report);
        return report.finish();
    }
    if clipboard {
        // On threads of its own, so in place of the attach.
        self::clipboard(probe, &mut report, &crate::nonce());
        return report.finish();
    }
    if thread_rule {
        // PA-12: in place of the attach, since each of its lines attaches a thread of its own.
        self::thread_rule(probe, &identity, &mut report);
        return report.finish();
    }
    if wrong_desktop {
        // PA-23's wrong-desktop half: the parser asked for `--no-attach`, so the thread is where it started.
        let judged = match on_input(&identity) {
            true => Ok((false, NOT_RUN.to_owned())),
            false => probe.input_unattached().map(|seen| unattached(&seen)),
        };
        report.judge("input-wrong-desktop", judged);
        return report.finish();
    }
    if attach {
        let from = identity.as_ref().ok().and_then(|i| i.thread_desktop.clone().ok());
        let from = from.unwrap_or_else(|| "unknown".to_owned());
        // `--rights` opens the input desktop with exactly those rights, and the detail ends with them.
        let (to, chosen) = match rights {
            Some(list) => (probe.attach_with(list.rights()), format!(" rights={list}")),
            None => (probe.attach(), String::new()),
        };
        let shown = match to {
            Ok(to) => (true, format!("from={from} to={to}{chosen}")),
            Err(failure) => (false, format!("{failure}{chosen}")),
        };
        report.judge("attach", Ok(shown));
    }
    if sas_child {
        // After the attach, or with none, in place of the other checks.
        crate::relaunch::sas_child(probe, &mut report);
        return report.finish();
    }
    if key_repeat {
        // After the attach the parser asked for, in place of the other checks.
        self::key_repeat(probe, &mut report);
        return report.finish();
    }
    if let Some(kind) = switch {
        // After the attach and the enumeration's lines, in place of the other checks.
        outputs(probe, &mut report);
        self::switch(probe, kind, frames, &mut report);
        return report.finish();
    }
    if paste {
        // After the attach, in place of the other checks.
        self::paste(probe, &identity, &mut report, &crate::nonce());
        return report.finish();
    }
    if let Some((want, layout)) = display {
        // The display step: after the attach, before the enumeration the later lines show.
        let shown = probe.set_display(want, layout).map(|d| {
            let pass = matches!(d.decision, Decision::Nothing | Decision::Apply { .. });
            (pass, d.to_string())
        });
        report.judge("display", shown);
    }
    if lock {
        report.judge("lock", probe.lock(LOCK_WAIT).map(|l| locked(&l)));
        return report.finish();
    }
    if damage {
        // PA-10 on the first attached output, after the enumeration that finds it.
        match outputs(probe, &mut report).first() {
            Some(&(a, o)) => report.judge(
                &format!("damage.{a}.{o}"),
                probe.damage(a, o, frames).map(|d| damaged(&d)),
            ),
            None => report.judge("damage", Ok((false, "no attached output".to_owned()))),
        }
        return report.finish();
    }
    let attached = outputs(probe, &mut report);
    // Under `--keys`, the first attached output only, so the child's worst case fits the relay's 48 lines.
    for &(a, o) in attached.iter().take(if keys.is_some() { 1 } else { MOST }) {
        let duplicated = probe.duplicate(a, o, frames);
        if let Ok(d) = &duplicated {
            let copied = d.copied.as_ref().map(|&(n, _)| n);
            for (n, frame) in (1..).zip(&d.frames) {
                let name = format!("dxgi.{a}.{o}.acquire.{n}");
                report.value(&name, Ok(acquire(frame, copied == Some(n))));
            }
        }
        report.judge(&format!("dxgi.{a}.{o}"), duplicated.map(|d| dxgi(&d)));
    }
    // PA-08 for the first attached output only, after its duplication, so the duplication run is as it was.
    if let Some(&(a, o)) = attached.first() {
        report.judge(
            &format!("d3d.{a}.{o}"),
            probe.devices(a, o).map(|d| d3d(&d)),
        );
    }
    report.judge("gdi", probe.gdi(GRABS).map(|g| gdi(&g)));
    report.judge("input", probe.input().map(input));
    if let Some(keys) = &keys {
        self::keys(probe, keys, &mut report);
    }
    report.judge("sas-policy", probe.sas_policy().map(sas_policy));
    report.finish()
}

/// `--keys`' lines: `keys`, `sent=<n>/<m> desktop=<name> layout=<8 hex>|none`,
/// PASS when every event was inserted, else FAIL naming the first refused, `refused=<i>.<key>+|-` and its failure;
/// then one `key.<i>.<key>` per read, `i` its place in SEQ from 1.
#[rustfmt::skip]
fn keys(probe: &mut dyn Probe, keys: &Keys, report: &mut Report<'_>) {
    let steps = keys.steps();
    let keyed = match probe.keys(&steps.iter().map(|&(_, step)| step).collect::<Vec<Step>>()) {
        Ok(keyed) => keyed,
        Err(failure) => return report.judge("keys", Err(failure)),
    };
    let events: Vec<String> = steps.iter().filter_map(|&(i, step)| match step {
        Step::Down(key) => Some(format!("{i}.{}+", key.name())),
        Step::Up(key) => Some(format!("{i}.{}-", key.name())),
        Step::Read(_) => None,
    }).collect();
    let sent = keyed.events.iter().filter(|event| event.is_ok()).count();
    let mut refused = events.iter().zip(&keyed.events).filter_map(|(name, event)| Some((name, event.as_ref().err()?)));
    let refused = refused.next().map(|(name, failure)| format!(" refused={name} {failure}"));
    let desktop = keyed.desktop.unwrap_or_else(|failure| failure.to_string());
    let layout = keyed.layout.map_or_else(|| "none".to_owned(), |layout| format!("{layout:08X}"));
    let pass = refused.is_none() && sent == events.len();
    let detail = format!("sent={sent}/{} desktop={desktop} layout={layout}{}", events.len(), refused.unwrap_or_default());
    report.judge("keys", Ok((pass, detail)));
    let mut reads = keyed.reads.into_iter();
    for (i, key) in keys.reads() {
        let judged = reads.next().map_or_else(|| Ok((false, "not-run".to_owned())), |read| read.map(|s| pressed(key, s)));
        report.judge(&format!("key.{i}.{}", key.name()), judged);
    }
}

/// `--key-repeat`'s three lines: `key-repeat`, `key-repeat.again` and
/// `key-release`, each FAIL with the failed call, or `not-run not foreground` when the test window wasn't the
/// foreground one.
fn key_repeat(probe: &mut dyn Probe, report: &mut Report<'_>) {
    let judged: [Result<(bool, String), Failure>; 3] = match probe.key_repeat(HOLD) {
        Err(failure) => [(); 3].map(|()| Err(failure)),
        Ok(r) if !r.foreground => [(); 3].map(|()| Ok((false, NOT_FOREGROUND.to_owned()))),
        Ok(r) => repeated(&r).map(Ok),
    };
    for (name, judged) in ["key-repeat", "key-repeat.again", "key-release"]
        .into_iter()
        .zip(judged)
    {
        report.judge(name, judged);
    }
}

/// `key-repeat` passes for more than one key-down, one being FAIL and none FAIL `not-delivered`; `key-repeat.again`
/// when its message arrived; `key-release` is recorded.
fn repeated(r: &Repeated) -> [(bool, String); 3] {
    let ms = |d: Option<Duration>, none: &str| {
        d.map_or_else(|| none.to_owned(), |d| format!("{}ms", d.as_millis()))
    };
    let held = format!(
        "downs={} held={}ms first={}",
        r.downs,
        HOLD.as_millis(),
        ms(r.first, "none")
    );
    let repeat = match r.downs {
        0 => (false, format!("not-delivered {held}")),
        n => (n > 1, held),
    };
    let previous = match r.previous {
        Some(true) => "down",
        Some(false) => "up",
        None => "none",
    };
    let release = format!(
        "down-before={}/5 none-after={}",
        r.down_before,
        ms(r.none_after, "over")
    );
    [
        repeat,
        (r.previous.is_some(), format!("previous={previous}")),
        (true, release),
    ]
}

/// `--switch`'s lines: `switch.ready` `output=<a>.<o>` from the probe's callback
/// at the ready frame, flushed at once so that the parent of a `cad` run reads it before the switch, then
/// `switch.<kind>`.
fn switch(probe: &mut dyn Probe, kind: Switch, frames: u32, report: &mut Report<'_>) {
    let mut ready = |(a, o): (usize, usize)| {
        report.value("switch.ready", Ok(format!("output={a}.{o}")));
        report.flush();
    };
    let judged = probe.switch(kind, frames, &mut ready);
    report.judge(
        &format!("switch.{}", kind.name()),
        judged.map(|s| switched(&s)),
    );
}

/// `switch.<kind>`: `lost-after=<ms> desktop=<name> recovered=<ms> attempts=<n> nonblack=<0.00>`, and with a copy
/// [`Image::lit_luma`]'s `lit=<n> luma=<0-255>` and `size=<w>x<h>`. PASS when an `ACCESS_LOST` arrived and the copy
/// after it isn't black by [`Image::shows`]: `nonblack` at least 1 %, or at least 1,000
/// pixels lit with a luma of at least 128; else FAIL `no-switch`, or `black` or the last attempt's failure before the
/// detail.
fn switched(s: &Switched) -> (bool, String) {
    let Some(lost) = s.lost else {
        return (false, "no-switch".to_owned());
    };
    let shown = match &s.copied {
        Ok(i) => {
            let (lit, luma) = i.lit_luma();
            format!(
                "{:.2} lit={lit} luma={luma} size={}x{}",
                i.nonblack(),
                i.width,
                i.height
            )
        }
        Err(_) => "none".to_owned(),
    };
    let desktop = s.desktop.as_deref().unwrap_or("none");
    let (lost, recovered) = (lost.as_millis(), s.recovered.as_millis());
    let detail = format!(
        "lost-after={lost}ms desktop={desktop} recovered={recovered}ms attempts={} nonblack={shown}",
        s.attempts
    );
    match &s.copied {
        Err(failure) => (false, format!("{failure} {detail}")),
        Ok(image) if image.shows() => (true, detail),
        Ok(_) => (false, format!("black {detail}")),
    }
}

/// A `key.<i>.<key>` line, recorded: `down=yes|no`, and for the three lock keys only ` toggled=yes|no|unknown`.
fn pressed(key: Key, state: KeyState) -> (bool, String) {
    let toggled = match (key.locks(), state.toggled) {
        (false, _) => "",
        (true, Some(true)) => " toggled=yes",
        (true, Some(false)) => " toggled=no",
        (true, None) => " toggled=unknown",
    };
    (true, format!("down={}{toggled}", yes(state.down)))
}

/// Prints the four identity lines and gives the identity read.
pub fn identity(probe: &mut dyn Probe, report: &mut Report<'_>) -> Result<Identity, Failure> {
    let identity = probe.identity();
    let id = identity.as_ref().map_err(|&failure| failure);
    let console = |c: Option<u32>| c.map_or_else(|| "none".to_owned(), |c| c.to_string());
    let session = id.and_then(|i| Ok((i.session?, console(i.console?))));
    let session = session.map(|(id, c)| format!("id={id} console={c}"));
    report.value("session", session);
    report.value("thread-desktop", id.and_then(|i| i.thread_desktop.clone()));
    report.value("input-desktop", id.and_then(|i| i.input_desktop.clone()));
    let token = id.and_then(|i| i.token.clone()).map(|t| {
        let integrity = integrity_name(t.integrity_rid);
        format!("user={} name={} integrity={integrity}", t.sid, t.name)
    });
    report.value("token", token);
    identity
}

/// The audio lines (AUD-1 to AUD-8), each PASS with what was read or FAIL with the failed call, and the check
/// goes on: `audio.services` and `audio.endpoint` (AUD-1); `audio.init` and `audio.init-convert`, the mix format
/// (AUD-2, AUD-3); the 10 s reads `audio.read` (polled) and `audio.read-events` (event-driven) on the converted
/// stream or, if its initialise failed, `audio.read-native` and `audio.read-native-events` in the mix format (AUD-3,
/// AUD-4, AUD-6, AUD-7); then `audio.watch.<n>` for `watch` seconds, a 1 s polled read once a second (AUD-5). In
/// `session0`, the parent before its relaunch, only the init lines and the reads run (AUD-8).
#[rustfmt::skip]
pub fn audio(probe: &mut dyn AudioProbe, session0: bool, watch: Option<u32>, report: &mut Report<'_>) {
    if !session0 {
        let services = probe.services().map(|all| {
            all.map(|s| format!("{} state={} start={}", s.name, s.state, s.start)).join(" ")
        });
        report.value("audio.services", services);
        let (name, count) = (probe.default_render(), probe.render_count());
        let shown = |r: Result<String, Failure>| r.unwrap_or_else(|f| f.to_string());
        let pass = name.is_ok() && count.is_ok();
        let detail = format!("name={} render={}", shown(name.map(|n| format!("\"{n}\""))), shown(count.map(|c| c.to_string())));
        report.judge("audio.endpoint", Ok((pass, detail)));
    }
    let mix = |f: Format| format!("rate={} channels={} float={}", f.rate, f.channels, yes(f.float));
    report.value("audio.init", probe.loopback_init(false).map(mix));
    let converted = probe.loopback_init(true);
    let convert = converted.is_ok();
    report.value("audio.init-convert", converted.map(mix));
    let names = if convert { ["audio.read", "audio.read-events"] } else { ["audio.read-native", "audio.read-native-events"] };
    for (name, events) in names.into_iter().zip([false, true]) {
        report.value(name, probe.loopback_read(convert, events, READ_MS).map(|r| heard(&r)));
    }
    let start = Instant::now();
    for n in 1..=watch.filter(|_| !session0).unwrap_or(0) {
        std::thread::sleep((start + TICK * (n - 1)).saturating_duration_since(Instant::now()));
        report.value(&format!("audio.watch.{n}"), probe.loopback_read(convert, false, WATCH_MS).map(|r| heard(&r)));
    }
}

/// An audio read's detail, every [`audio_probe::Read`] field: `max` the largest absolute sample, `tserror` the packets
/// flagged `TIMESTAMP_ERROR`, `lagus` the median and the largest lag in microseconds or `none` (AUD-7).
#[rustfmt::skip]
fn heard(r: &audio_probe::Read) -> String {
    let lag = r.lag_us.map_or_else(|| "none".to_owned(), |(median, most)| format!("{median},{most}"));
    let counts = format!("packets={} nonsilent={} frames={} silent={} discontinuity={}",
        r.packets, r.non_silent, r.frames, r.silent, r.discontinuity);
    format!("{counts} max={:.4} waits={} timeouts={} tserror={} lagus={lag}", r.max_abs, r.waits, r.timeouts, r.timestamp_error)
}

/// Prints the enumeration's lines for at most 4 adapters of at most 4 outputs, and gives the attached ones among them.
fn outputs(probe: &mut dyn Probe, report: &mut Report<'_>) -> Vec<(usize, usize)> {
    let adapters = probe.adapters();
    let count = adapters.as_ref().map(|all| format!("count={}", all.len()));
    report.value("adapters", count.map_err(|&failure| failure));
    let mut attached = Vec::new();
    for (a, adapter) in adapters.iter().flatten().take(MOST).enumerate() {
        report.value(&format!("adapter.{a}"), Ok(describe(adapter)));
        if let Err(failure) = adapter.outputs {
            report.value(&format!("output.{a}"), Err(failure));
        }
        for (o, output) in adapter.outputs.iter().flatten().take(MOST).enumerate() {
            report.value(&format!("output.{a}.{o}"), Ok(modes(output)));
            if output.attached {
                attached.push((a, o));
            }
        }
    }
    attached
}

/// Whether the probe's thread is on the input desktop: its `station\desktop` ends with that desktop's name, in any
/// case. A name that wasn't read says nothing, so the check that asks runs.
fn on_input(identity: &Result<Identity, Failure>) -> bool {
    let names = identity.as_ref().ok().and_then(|i| {
        let (thread, input) = (i.thread_desktop.as_ref(), i.input_desktop.as_ref());
        thread.ok().zip(input.ok())
    });
    names.is_some_and(|(thread, input)| {
        let desktop = thread.rsplit('\\').next();
        desktop.is_some_and(|d| d.eq_ignore_ascii_case(input))
    })
}

/// PA-12: the enumeration's lines, then `thread-rule.device` for the first attached output and `thread-rule.window`.
fn thread_rule(
    probe: &mut dyn Probe,
    identity: &Result<Identity, Failure>,
    report: &mut Report<'_>,
) {
    let first = outputs(probe, report).first().copied();
    let device = first.map(|(adapter, output)| Holder::Device { adapter, output });
    let lines = [
        ("thread-rule.device", device),
        ("thread-rule.window", Some(Holder::Window)),
    ];
    for (name, holder) in lines {
        let judged = match holder {
            _ if on_input(identity) => Ok((false, NOT_RUN.to_owned())),
            None => Ok((false, "no attached output".to_owned())),
            Some(holder) => probe.follow(holder).map(|f| followed(holder, &f)),
        };
        report.judge(name, judged);
    }
}

/// A `thread-rule` line: `from=<station\desktop> to=<input desktop> now=<station\desktop>` when the attach succeeded,
/// else the failed call, then `from` and `now`. The thread that holds a device passes when it attached and both of
/// its desktop reads succeeded. The one that owns a window passes when `SetThreadDesktop` refused it, which is
/// Microsoft's rule and prints its `GetLastError`, and left it where it was. Any other failed call fails either
/// line, a failed read of the thread's desktop among them: it shows in `from=` or `now=`.
fn followed(holder: Holder, seen: &Followed) -> (bool, String) {
    let name = |desktop: &Result<String, Failure>| match desktop {
        Ok(name) => name.clone(),
        Err(failure) => failure.to_string(),
    };
    let (from, now, window) = (name(&seen.from), name(&seen.now), holder == Holder::Window);
    match &seen.to {
        Ok(to) => {
            let read = seen.from.is_ok() && seen.now.is_ok();
            (!window && read, format!("from={from} to={to} now={now}"))
        }
        Err(failure) => {
            let stayed = seen.from.is_ok() && seen.now == seen.from;
            let refused = window && failure.call == "SetThreadDesktop" && stayed;
            (refused, format!("{failure} from={from} now={now}"))
        }
    }
}

/// `--clipboard`'s lines, each text `jdv-probe-clip-<stamp>-<n>`.
#[rustfmt::skip]
fn clipboard(probe: &mut dyn Probe, report: &mut Report<'_>, stamp: &str) {
    let mut n = 0;
    let mut text = || { n += 1; format!("jdv-probe-clip-{stamp}-{n}") };
    let read = probe.clip_read(On::Winlogon, Close::Plain);
    held(probe, report, On::Winlogon, "clip-found", refused(&read));
    report.judge("clip-found", read.map(found));
    let mut heard = vec![probe.clip_heard()];
    for (from, to) in [(On::Default, On::Winlogon), (On::Winlogon, On::Default)] {
        let wrote = text();
        let written = probe.clip_write(from, &wrote, Close::Plain);
        let at = if written.is_err() { from } else { to }; // the refused call's desktop
        let read = written.and_then(|()| probe.clip_read(to, Close::Plain));
        let desk = |on| if on == On::Default { "default" } else { "winlogon" };
        let name = format!("clip-desktops.{}-{}", desk(from), desk(to));
        held(probe, report, at, &name, refused(&read));
        report.judge(&name, read.map(|read| shared(&wrote, read)));
        std::thread::sleep(SETTLE);
        heard.push(probe.clip_heard());
    }
    report.judge("clip-listen", listened(&heard));
    let contended = probe.clip_contention(OPENS, OPEN_BOUND);
    let ran_out = contended.as_ref().is_ok_and(|c| c.opens.contains(&None));
    held(probe, report, On::Default, "clip-contention", ran_out);
    report.judge("clip-contention", contended.map(|c| contention(&c)));
    for (name, close) in [("plain", Close::Plain), ("anonymous", Close::Anonymous), ("user", Close::User)] {
        let closed = probe.clip_write(On::Default, &text(), close);
        let name = format!("clip-token.{name}");
        held(probe, report, On::Default, &name, refused(&closed));
        let judged = token(close != Close::Plain, closed, probe.clip_token(), probe.clip_token_self());
        report.judge(&name, Ok(judged));
    }
    let closed = probe.clip_read(On::Default, Close::Plain).map(drop);
    held(probe, report, On::Default, "clip-token.read", refused(&closed));
    report.judge("clip-token.read", Ok(token(false, closed, probe.clip_token(), probe.clip_token_self())));
    let read = probe.clip_read(On::Default, Close::Plain);
    held(probe, report, On::Default, "clip-left", refused(&read));
    report.judge("clip-left", read.map(found));
}

/// Whether a clipboard call failed at its open, which `OpenClipboard` refuses while another window holds it.
fn refused<T>(result: &Result<T, Failure>) -> bool {
    matches!(result, Err(f) if f.call == "OpenClipboard")
}

/// On a refused open, `clip-holder` before the line, read on the refused call's desktop `on`:
/// `after=<line> window=<holder's image>|none`, or FAIL with the read's failure (never `none` for a failed read).
fn held(probe: &mut dyn Probe, report: &mut Report<'_>, on: On, after: &str, refused: bool) {
    if refused {
        let holder = probe
            .clip_holder(on)
            .map(|h| h.unwrap_or_else(|| "none".to_owned()));
        report.value(
            "clip-holder",
            holder.map(|h| format!("after={after} window={h}")),
        );
    }
}

/// `clip-found` and `clip-left`: what the clipboard held, PASS when it could be read.
fn found(read: Option<String>) -> (bool, String) {
    let shown = read.map_or_else(|| "no-text".to_owned(), |t| format!("text={t}"));
    (true, shown)
}

/// `clip-desktops.<from>-<to>` (PA-47): PASS when the other desktop's read gave the text written.
#[rustfmt::skip]
#[expect(clippy::needless_pass_by_value, reason = "a map's argument")]
fn shared(wrote: &str, read: Option<String>) -> (bool, String) {
    (read.as_deref() == Some(wrote), format!("wrote={wrote} read={}", read.as_deref().unwrap_or("no-text")))
}

/// `clip-listen` (PA-49): the updates heard after the Default write and after the Winlogon one, from the counts read
/// before and after each; PASS when the first is at least 1. The first failed count fails it.
#[rustfmt::skip]
fn listened(heard: &[Result<u32, Failure>]) -> Result<(bool, String), Failure> {
    let counts = heard.iter().copied().collect::<Result<Vec<u32>, Failure>>()?;
    let (default, winlogon) = (counts[1].saturating_sub(counts[0]), counts[2].saturating_sub(counts[1]));
    Ok((default >= 1, format!("default={default} winlogon={winlogon}")))
}

/// `clip-contention` (PA-49): PASS when the contender opened at least once and every timed open succeeded;
/// `over20ms` counts the opens that `BUDGET_US` would have given up on, a failed one among them.
#[rustfmt::skip]
fn contention(c: &Contended) -> (bool, String) {
    let us: Vec<u32> = c.opens.iter().flatten().copied().collect();
    let failed = c.opens.len() - us.len();
    let over = failed + us.iter().filter(|&&us| us > BUDGET_US).count();
    let (p50, max) = (p50(&us), us.iter().copied().max().unwrap_or(0));
    let detail = format!("opens={} failed={failed} p50us={p50} maxus={max}", c.opens.len());
    (c.contender >= 1 && failed == 0, format!("{detail} over20ms={over} contender={}", c.contender))
}

/// A `clip-token` line (PA-98): `close=ok|<failure> yields=<whose> self=<whose>`, `self` the SYSTEM thread's read
/// printed only. PASS when the close and the user's call ran, and, if `judged`, the token isn't SYSTEM's;
/// otherwise the value is recorded.
#[rustfmt::skip]
fn token(judged: bool, closed: Result<(), Failure>, whose: Result<Whose, Failure>, own: Result<Whose, Failure>) -> (bool, String) {
    let close = closed.map_or_else(|f| f.to_string(), |()| "ok".to_owned());
    let pass = closed.is_ok() && whose.is_ok() && !(judged && whose == Ok(Whose::System));
    (pass, format!("close={close} yields={} self={}", shown(whose), shown(own)))
}

/// Whose token a `GetClipboardAccessToken` read gave, as a `clip-token` line prints it.
fn shown(whose: Result<Whose, Failure>) -> String {
    match whose {
        Ok(Whose::System) => "system".to_owned(),
        Ok(Whose::Anonymous) => "anonymous".to_owned(),
        Ok(Whose::User) => "user".to_owned(),
        Ok(Whose::Other) => "other".to_owned(),
        Ok(Whose::Refused(f)) => format!("none {f}"),
        Err(f) => f.to_string(),
    }
}

/// `--paste`'s targets and the closes each is pasted under, in order: the
/// logon box alone when the child was relaunched on `Winlogon`, else Notepad and the classic consoles under every
/// close and Terminal under the product's, `anonymous`.
#[rustfmt::skip]
fn targets(identity: &Result<Identity, Failure>) -> Vec<(Target, &'static [Close])> {
    const EVERY: &[Close] = &[Close::Anonymous, Close::Plain, Close::User];
    const PRODUCTS: &[Close] = &[Close::Anonymous];
    let thread = identity.as_ref().ok().and_then(|i| i.thread_desktop.as_ref().ok());
    let desktop = thread.and_then(|t| t.rsplit('\\').next());
    if desktop.is_some_and(|d| d.eq_ignore_ascii_case("winlogon")) {
        return vec![(Target::Logon, PRODUCTS)];
    }
    vec![(Target::Notepad, EVERY), (Target::Terminal, PRODUCTS), (Target::ConhostCmd, EVERY), (Target::ConhostVt, EVERY)]
}

/// `--paste`'s lines: one `paste.<target>` line per target, each paste a new text
/// `jdv-probe-clip-<stamp>-<nn>`, `nn` counting the run's pastes from 01 so that every text has one length. A target
/// whose window isn't found isn't pasted again.
#[rustfmt::skip]
fn paste(probe: &mut dyn Probe, identity: &Result<Identity, Failure>, report: &mut Report<'_>, stamp: &str) {
    let mut n = 0;
    for (target, closes) in targets(identity) {
        let mut chars = 0;
        let mut pastes = Vec::new();
        for &close in closes {
            n += 1;
            let text = format!("jdv-probe-clip-{stamp}-{n:02}");
            chars = text.chars().count();
            let answer = probe.paste(target, &text, close);
            let lost = matches!(answer, Ok(Pasted { found: false, .. }));
            pastes.push((close, answer));
            if lost {
                break;
            }
        }
        report.judge(&format!("paste.{}", target.name()), Ok(pasted(target, chars, &pastes)));
    }
}

/// A `paste.<target>` line: `found=yes|no` (`focus|none` for the logon box) `sent=<n>` (`SendInput`'s count over
/// its pastes) `chars=<n>` (a text's length), then `<close>=yes|no|unknown` for each close pasted, a failed
/// read-back's call after its `unknown`, or the close's failed call in place of the value. PASS only when the window
/// was found and every close pasted is `yes`.
#[rustfmt::skip]
fn pasted(target: Target, chars: usize, pastes: &[(Close, Result<Pasted, Failure>)]) -> (bool, String) {
    let answered: Vec<&Pasted> = pastes.iter().filter_map(|(_, p)| p.as_ref().ok()).collect();
    let found = !answered.is_empty() && answered.iter().all(|p| p.found);
    let sent: u32 = answered.iter().map(|p| p.sent).sum();
    let shown = match (target, found) {
        (Target::Logon, true) => "focus",
        (Target::Logon, false) => "none",
        (_, found) => yes(found),
    };
    let mut detail = format!("found={shown} sent={sent} chars={chars}");
    let mut pass = found;
    for (close, answer) in pastes {
        let value = match answer {
            Ok(Pasted { found: false, .. }) => continue,
            Ok(Pasted { arrived: Arrived::Yes, .. }) => "yes".to_owned(),
            Ok(Pasted { arrived: Arrived::No, .. }) => "no".to_owned(),
            Ok(Pasted { arrived: Arrived::Unknown(None), .. }) => "unknown".to_owned(),
            Ok(Pasted { arrived: Arrived::Unknown(Some(f)), .. }) => format!("unknown {f}"),
            Err(f) => f.to_string(),
        };
        pass &= value == "yes";
        detail += &format!(" {}={value}", close_name(*close));
    }
    (pass, detail)
}

fn close_name(close: Close) -> &'static str {
    match close {
        Close::Plain => "plain",
        Close::Anonymous => "anonymous",
        Close::User => "user",
    }
}

/// `adapter.<a>`'s detail; `outputs` counts every output listed, 0 when `EnumOutputs` failed.
fn describe(adapter: &Adapter) -> String {
    let (name, vendor, device) = (&adapter.description, adapter.vendor, adapter.device);
    let outputs = adapter.outputs.as_ref().map_or(0, Vec::len);
    let software = yes(adapter.software);
    let ids = format!("vendor=0x{vendor:04X} device=0x{device:04X}");
    format!("\"{name}\" {ids} outputs={outputs} software={software}")
}

/// `output.<a>.<o>`'s detail: `max` is the largest mode by area, `1080p` a mode of at least 1920 by 1080.
fn modes(output: &Output) -> String {
    let (name, attached, current) = (&output.name, yes(output.attached), size(output.current));
    let (modes, count) = (&output.modes, output.modes.len());
    let area = |&(w, h): &(u32, u32)| (u64::from(w) * u64::from(h), w);
    let max = size(modes.iter().copied().max_by_key(area).unwrap_or((0, 0)));
    let full_hd = yes(modes.iter().any(|&(w, h)| w >= 1920 && h >= 1080));
    let list = format!("modes={count} max={max} 1080p={full_hd}");
    format!("name={name} attached={attached} current={current} {list}")
}

/// `dxgi.<a>.<o>.acquire.<n>`: one recorded frame's values, and whether it is the one copied.
fn acquire(frame: &Frame, copied: bool) -> String {
    let (accumulated, present, update) =
        (frame.accumulated, frame.present, yes(frame.updates_image()));
    let copied = if copied { " copied" } else { "" };
    format!("accumulated={accumulated} present={present} update={update}{copied}")
}

/// `dxgi.<a>.<o>`: PASS only if a frame came, `ACCESS_LOST` at most once and the first frame with an
/// update isn't black. Frames came but none had an update is its own FAIL, `no-update`.
fn dxgi(d: &Duplication) -> (bool, String) {
    let image = d.copied.as_ref().map(|(_, image)| image);
    let lit = image.is_some_and(|i| i.nonblack() >= NONBLACK);
    let (size, pixels) = picture(image);
    let (acquired, updates, timeouts, lost) = (d.acquired, d.updates, d.timeouts, d.lost);
    let copied = d
        .copied
        .as_ref()
        .map_or_else(|| "none".to_owned(), |(n, _)| n.to_string());
    let reason = if acquired >= 1 && image.is_none() {
        "no-update "
    } else {
        ""
    };
    let counts =
        format!("{reason}acquired={acquired} updates={updates} timeouts={timeouts} lost={lost}");
    let rest = format!("sysmem={} {pixels} p50ms={}", yes(d.sysmem), p50(&d.ms));
    let pass = acquired >= 1 && lost <= 1 && lit;
    (pass, format!("{counts} copied={copied} {size} {rest}"))
}

/// `d3d.<a>.<o>` (PA-08): `<variant>=<level>:<duplication>` for each device, the level as `11.0` and the duplication
/// as `ok`, or either as its failure's code (`-` for a duplication with no device). PASS when a device at 11.0 or
/// above duplicated the output.
fn d3d(devices: &[Device]) -> (bool, String) {
    let code = |f: &Failure| match f.code {
        Code::Hresult(bits) => format!("0x{:08X}", bits.cast_unsigned()),
        Code::Win32(bits) => format!("0x{bits:08X}"),
        Code::Unsupported => "unsupported".to_owned(),
    };
    let shown = |d: &Device| {
        let level = d.level.map_or_else(|f| code(&f), level_name);
        let dup = match (d.level, d.duplicated) {
            (Err(_), _) => "-".to_owned(),
            (Ok(_), Ok(())) => "ok".to_owned(),
            (Ok(_), Err(f)) => code(&f),
        };
        format!("{}={level}:{dup}", d.variant)
    };
    let passed = |d: &Device| d.level.is_ok_and(|l| l >= LEVEL_11_0) && d.duplicated.is_ok();
    let detail: Vec<String> = devices.iter().map(shown).collect();
    (devices.iter().any(passed), detail.join(" "))
}

/// `damage.<a>.<o>` (PA-10): PASS when a frame's dirty rectangles were some and covered less than the output.
#[rustfmt::skip]
fn damaged(d: &Damage) -> (bool, String) {
    let cursor = match d.cursor {
        Some(Ok(flags)) => format!("0x{flags:X}"),
        Some(Err(f)) => f.to_string(),
        None => "unread".to_owned(),
    };
    let (dirty, moves, partial, full, largest) = (d.dirty, d.moves, d.partial, d.full, f64::from(d.largest) / 1000.0);
    let rects = format!("dirty={dirty} moves={moves} partial={partial} full={full} largest={largest:.3}");
    let pointer = format!("coalesced={} pointer={} shape={} cursor={cursor}", d.coalesced, d.pointer, d.shape);
    (d.partial > 0, format!("acquired={} updates={} {rects} {pointer}", d.acquired, d.updates))
}

/// `lock` (PA-37): PASS only if `LockWorkStation` returned nonzero and, within [`LOCK_WAIT`], one read showed both the
/// input desktop `Winlogon` and the session's flags locked; detail `returned=nonzero|<failure> input-desktop=<name>
/// after=<n>ms session=<flags> flags-before=<flags>`, each `<flags>` `locked|unlocked|unknown|<n>|<failure>`.
fn locked(l: &Locked) -> (bool, String) {
    let returned = l
        .refused
        .map_or_else(|| "nonzero".to_owned(), |f| f.to_string());
    let desktop = l.desktop.clone().unwrap_or_else(|f| f.to_string());
    let flags = |flags: Result<i32, Failure>| match flags {
        Ok(0) => "locked".to_owned(),
        Ok(1) => "unlocked".to_owned(),
        // WTS_SESSIONSTATE_UNKNOWN, 0xFFFFFFFF.
        Ok(-1) => "unknown".to_owned(),
        Ok(n) => n.to_string(),
        Err(f) => f.to_string(),
    };
    let in_time = u128::from(l.ms) <= LOCK_WAIT.as_millis();
    let pass = l.refused.is_none() && in_time && shows_lock(&(l.desktop.clone(), l.flags));
    let detail = format!(
        "returned={returned} input-desktop={desktop} after={}ms session={} flags-before={}",
        l.ms,
        flags(l.flags),
        flags(l.before)
    );
    (pass, detail)
}

/// `gdi`: PASS only if the last grab isn't black; a failed grab is the `Err` that judges it.
fn gdi(grab: &Grab) -> (bool, String) {
    let (size, pixels) = picture(Some(&grab.image));
    let detail = format!("{size} {pixels} p50ms={}", p50(&grab.ms));
    (grab.image.nonblack() >= NONBLACK, detail)
}

/// `input`: PASS only if one event was sent and the point read is within 1 px of the target on each axis.
fn input(p: Pointer) -> (bool, String) {
    let ((tx, ty), (rx, ry), sent) = (p.target, p.read, p.sent);
    let pass = sent == 1 && tx.abs_diff(rx) <= 1 && ty.abs_diff(ry) <= 1;
    (pass, format!("sent={sent} target={tx},{ty} read={rx},{ry}"))
}

/// `input-wrong-desktop` (PA-23's wrong-desktop half): `sent=<n> GetLastError <NAME> (0x<8 hex>)
/// delivered=yes|no|unknown target=<x>,<y> cursor=<x>,<y>-><x>,<y>|<failure> window=seen|none|<failure>`. The pointer,
/// read on the input desktop, is the only witness of delivery: `yes` when it ended within 1 px of the target, `no`
/// when it ended elsewhere, `unknown` when it couldn't be read or was within 1 px before the send. The window is on
/// the sending thread's desktop, so it is printed and never judged. PASS when the count showed the loss (0) or the
/// event was delivered; a full count with `delivered=no` is the case PA-23 looks for.
fn unattached(seen: &Unattached) -> (bool, String) {
    let (sent, (tx, ty)) = (seen.sent, seen.target);
    let at = |read| {
        Pointer {
            sent,
            target: seen.target,
            read,
        }
        .reached()
    };
    let delivered = match seen.cursor {
        Ok((before, after)) if !at(before) && at(after) => "yes",
        Ok((before, _)) if !at(before) => "no",
        _ => "unknown",
    };
    let error = Failure {
        call: "GetLastError",
        code: Code::Win32(seen.error),
    };
    let cursor = match seen.cursor {
        Ok(((bx, by), (ax, ay))) => format!("{bx},{by}->{ax},{ay}"),
        Err(failure) => failure.to_string(),
    };
    let window = match seen.window {
        Ok(true) => "seen".to_owned(),
        Ok(false) => "none".to_owned(),
        Err(failure) => failure.to_string(),
    };
    let witnesses = format!("target={tx},{ty} cursor={cursor} window={window}");
    let pass = sent == 0 || delivered == "yes";
    (
        pass,
        format!("sent={sent} {error} delivered={delivered} {witnesses}"),
    )
}

/// `sas-policy`: PASS when services may generate the sequence, 1 or 3.
fn sas_policy(value: Option<u32>) -> (bool, String) {
    let shown = value.map_or_else(|| "absent".to_owned(), |v| v.to_string());
    let pass = matches!(value, Some(1 | 3));
    (pass, format!("SoftwareSASGeneration={shown}"))
}

/// `size=<w>x<h>` and `nonblack=<0.00> hash=<16 hex>` of an image; no image is `0x0`, 0 and a zero hash.
fn picture(image: Option<&Image>) -> (String, String) {
    let dims = size(image.map_or((0, 0), |i| (i.width, i.height)));
    let (nonblack, hash) = image.map_or((0.0, 0), |i| (i.nonblack(), i.fnv1a64()));
    let pixels = format!("nonblack={nonblack:.2} hash={hash:016x}");
    (format!("size={dims}"), pixels)
}

/// The median of `ms`, the upper of the middle two for an even count; 0 for none.
fn p50(ms: &[u32]) -> u32 {
    let mut sorted = ms.to_vec();
    sorted.sort_unstable();
    sorted.get(sorted.len() / 2).copied().unwrap_or(0)
}

fn size((w, h): (u32, u32)) -> String {
    format!("{w}x{h}")
}

fn yes(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}

/// The probe without its Win32 calls: every check fails as unsupported, naming the first call it would make.
#[cfg_attr(
    all(windows, not(test)),
    expect(dead_code, reason = "main runs probe::Win32Probe")
)]
pub struct Unsupported;

#[rustfmt::skip]
#[cfg_attr(all(windows, not(test)), expect(dead_code, reason = "main runs probe::Win32Probe"))]
fn unsupported<T>(call: &'static str) -> Result<T, Failure> { Err(Failure { call, code: Code::Unsupported }) }

#[rustfmt::skip] // a table: one check, one call
impl Probe for Unsupported {
    fn identity(&mut self) -> Result<Identity, Failure> { unsupported("ProcessIdToSessionId") }
    fn attach(&mut self) -> Result<String, Failure> { unsupported("OpenInputDesktop") }
    fn adapters(&mut self) -> Result<Vec<Adapter>, Failure> { unsupported("CreateDXGIFactory1") }
    fn duplicate(&mut self, _: usize, _: usize, _: u32) -> Result<Duplication, Failure> { unsupported("D3D11CreateDevice") }
    fn gdi(&mut self, _: u32) -> Result<Grab, Failure> { unsupported("GetDC") }
    fn input(&mut self) -> Result<Pointer, Failure> { unsupported("SendInput") }
    fn sas_policy(&mut self) -> Result<Option<u32>, Failure> { unsupported("RegGetValueW") }
    fn send_sas(&mut self) -> Result<(), Failure> { unsupported("SendSAS") }
}

#[cfg(test)]
mod tests;
