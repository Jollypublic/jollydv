//! The probe: what a SYSTEM process on a Windows host can see and do, printed as
//! `PROBE` lines (`report`).
//!
//! The arguments, the line grammar (`report`), the checks (`run`) and the relaunch (`relaunch`).
//! Off Windows a valid command prints a `platform` FAIL and the summary and exits 2; on
//! Windows it runs the checks or the relaunch with `probe::Win32Probe` and the Win32 spawner.
#![forbid(unsafe_code)]

mod keys;
mod relaunch;
mod report;
mod rights;
mod run;

use jdv_platform_win::display_plan::{Layout, Mode};
use jdv_platform_win::probe::Switch;
use keys::Keys;
use report::{Line, Summary, Verdict};
use rights::RightsList;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Write};
use std::process::ExitCode;

/// `--frames` when it isn't given.
const DEFAULT_FRAMES: u32 = 120;

/// Why a valid command fails for now.
const PLATFORM: &str = "not Windows";

/// The session `--relaunch` targets: the console's, whichever it is then, or a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Session {
    Console,
    Id(u32),
}

/// The desktop `--relaunch` targets: `winsta0\default` or `winsta0\winlogon`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Desktop {
    Default,
    Winlogon,
}

/// The command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Args {
    /// `[--relaunch SESSION DESKTOP] [--frames N] [--no-attach] [--sas | --lock | --damage | --thread-rule |
    /// --wrong-desktop | --clipboard | --paste]`; each of the seven needs `relaunch`, `--wrong-desktop` `--no-attach`.
    /// `display` is `[--display-mode WxH [--display-layout only|beside]]`. `audio` is
    /// `[--audio [--watch N]]`, N in seconds; `--audio` excludes the five, `--display-mode` and
    /// the child's `--identity-only`. `--keys SEQ` needs `relaunch` and the attach, and excludes every
    /// other check's flag. `--sas-child` needs `relaunch` and excludes the same; `--sas-write` needs `--sas`
    /// and stays with the parent. `--key-repeat` needs `relaunch` and the attach, and excludes the same.
    /// `--rights LIST`, an option of the attach, needs `relaunch` and the attach, and excludes `--thread-rule`,
    /// `--wrong-desktop`, `--clipboard`, `--paste` and `--audio`. `--switch lock|cad` needs `relaunch` and the
    /// attach, and excludes every other check's flag.
    Probe {
        relaunch: Option<(Session, Desktop)>,
        sas: bool,
        frames: u32,
        attach: bool,
        lock: bool,
        damage: bool,
        display: Option<(Mode, Layout)>,
        thread_rule: bool,
        wrong_desktop: bool,
        clipboard: bool,
        paste: bool,
        audio: bool,
        watch: Option<u32>,
        keys: Option<Keys>,
        sas_child: bool,
        sas_write: bool,
        key_repeat: bool,
        rights: Option<RightsList>,
        switch: Option<Switch>,
    },
    /// `--child READ WRITE [--frames N] [--no-attach] [--identity-only] [--lock | --damage]`, with its pipes'
    /// handles; `lock` runs PA-37's lock check after the attach instead of the others, `damage` PA-10's; `identity-only`
    /// excludes `lock`. `--thread-rule` runs PA-12's check instead of the attach and the others, and
    /// `--wrong-desktop`, with `--no-attach`, PA-23's wrong-desktop half; `--clipboard`, the clipboard's lines;
    /// `--paste`, the paste's. `audio`, `watch`, `keys`, `sas_child`, `key_repeat`, `rights` and `switch` are the
    /// parent's, forwarded.
    Child {
        read: usize,
        write: usize,
        frames: u32,
        attach: bool,
        identity_only: bool,
        lock: bool,
        damage: bool,
        display: Option<(Mode, Layout)>,
        thread_rule: bool,
        wrong_desktop: bool,
        clipboard: bool,
        paste: bool,
        audio: bool,
        watch: Option<u32>,
        keys: Option<Keys>,
        sas_child: bool,
        key_repeat: bool,
        rights: Option<RightsList>,
        switch: Option<Switch>,
    },
}

impl Args {
    /// Parses the arguments after the program name, or gives the usage error's message.
    fn parse(args: &[String]) -> Result<Args, String> {
        let child = args.first().is_some_and(|a| a == "--child");
        let mut it = args.iter().map(String::as_str).skip(usize::from(child));
        let mut handle = || it.next()?.parse::<usize>().ok();
        let handles = child.then(|| handle().zip(handle()));
        let (mut relaunch, mut sas, mut frames, mut attach, mut identity_only) =
            (None, false, DEFAULT_FRAMES, true, false);
        let (mut lock, mut damage, mut thread_rule, mut wrong_desktop, mut clipboard, mut paste) =
            (false, false, false, false, false, false);
        let (mut mode, mut layout, mut audio, mut watch) = (None, None, false, None);
        let (mut keys, mut sas_child, mut sas_write, mut key_repeat) = (None, false, false, false);
        let (mut rights, mut switch) = (None, None);
        while let Some(opt) = it.next() {
            let mut value = || it.next().ok_or(format!("{opt} needs a value"));
            match opt {
                "--relaunch" if !child => {
                    let session = match value()? {
                        "console" => Session::Console,
                        v => Session::Id(v.parse().map_err(|_| format!("bad SESSION {v}"))?),
                    };
                    let desktop = match value()? {
                        "default" => Desktop::Default,
                        "winlogon" => Desktop::Winlogon,
                        v => return Err(format!("bad DESKTOP {v}")),
                    };
                    relaunch = Some((session, desktop));
                }
                "--frames" => match value()?.parse::<u32>() {
                    Ok(n @ 1..=1000) => frames = n,
                    _ => return Err("--frames wants 1 to 1000".to_owned()),
                },
                "--no-attach" => attach = false,
                "--sas" if !child => sas = true,
                "--identity-only" if child => identity_only = true,
                "--lock" => lock = true,
                "--damage" => damage = true,
                "--thread-rule" => thread_rule = true,
                "--wrong-desktop" => wrong_desktop = true,
                "--clipboard" => clipboard = true,
                "--paste" => paste = true,
                "--sas-child" => sas_child = true,
                "--sas-write" if !child => sas_write = true,
                "--key-repeat" => key_repeat = true,
                "--keys" => keys = Some(Keys::parse(value()?)?),
                "--rights" => rights = Some(RightsList::parse(value()?)?),
                "--switch" => {
                    let v = value()?;
                    switch = Some(Switch::parse(v).ok_or(format!("bad --switch {v}"))?);
                }
                "--audio" => audio = true,
                "--watch" => match value()?.parse::<u32>() {
                    Ok(n @ 1..=30) => watch = Some(n),
                    _ => return Err("--watch wants 1 to 30".to_owned()),
                },
                "--display-mode" => {
                    let v = value()?;
                    mode = Some(Mode::parse(v).ok_or(format!("bad --display-mode {v}"))?);
                }
                "--display-layout" => {
                    layout = Some(match value()? {
                        "only" => Layout::Only,
                        "beside" => Layout::Beside,
                        v => return Err(format!("bad --display-layout {v}")),
                    });
                }
                _ => return Err(format!("unexpected {opt}")),
            }
        }
        if layout.is_some() && mode.is_none() {
            return Err("--display-layout needs --display-mode".to_owned());
        }
        if watch.is_some() && !audio {
            return Err("--watch needs --audio".to_owned());
        }
        // The keys run after the enumeration, duplication, GDI and input lines, with the attach, and `sas-child`,
        // `key-repeat` and `switch` in place of the checks, so these would be dropped unsaid.
        #[rustfmt::skip]
        let others = [(sas, "--sas"), (lock, "--lock"), (damage, "--damage"), (thread_rule, "--thread-rule"),
            (wrong_desktop, "--wrong-desktop"), (clipboard, "--clipboard"), (paste, "--paste"), (audio, "--audio"),
            (mode.is_some(), "--display-mode"), (identity_only, "--identity-only"), (keys.is_some(), "--keys"),
            (sas_child, "--sas-child"), (key_repeat, "--key-repeat"), (switch.is_some(), "--switch")];
        let checks = [
            (keys.is_some(), "--keys"),
            (sas_child, "--sas-child"),
            (key_repeat, "--key-repeat"),
            (switch.is_some(), "--switch"),
        ];
        for (check, name) in checks {
            let mut excluded = others
                .into_iter()
                .filter(|&(given, flag)| check && given && flag != name);
            if let Some((_, flag)) = excluded.next() {
                return Err(format!("{name} excludes {flag}"));
            }
        }
        if keys.is_some() && !attach {
            return Err("--keys needs the attach".to_owned());
        }
        if key_repeat && !attach {
            return Err("--key-repeat needs the attach".to_owned());
        }
        if switch.is_some() && !attach {
            return Err("--switch needs the attach".to_owned());
        }
        // `--rights` is the attach's option, so these, which run without it or on threads of their own, would drop it.
        #[rustfmt::skip]
        let unattached = [(thread_rule, "--thread-rule"), (wrong_desktop, "--wrong-desktop"), (clipboard, "--clipboard"),
            (paste, "--paste"), (audio, "--audio")];
        if let Some((_, flag)) = unattached
            .into_iter()
            .find(|&(given, _)| rights.is_some() && given)
        {
            return Err(format!("--rights excludes {flag}"));
        }
        if rights.is_some() && !attach {
            return Err("--rights needs the attach".to_owned());
        }
        // The audio checks run in place of these, so each would be dropped unsaid.
        let excluded = [
            (sas, "--sas"),
            (lock, "--lock"),
            (damage, "--damage"),
            (thread_rule, "--thread-rule"),
            (wrong_desktop, "--wrong-desktop"),
            (mode.is_some(), "--display-mode"),
            (identity_only, "--identity-only"),
        ];
        if let Some((_, flag)) = excluded.into_iter().find(|&(given, _)| audio && given) {
            return Err(format!("--audio excludes {flag}"));
        }
        if wrong_desktop && mode.is_some() {
            // The wrong-desktop half runs in place of the display step, so the mode would be dropped unsaid.
            return Err("--wrong-desktop excludes --display-mode".to_owned());
        }
        if thread_rule && mode.is_some() {
            // PA-12's check runs in place of the attach and the display step, so the mode would be dropped unsaid.
            return Err("--thread-rule excludes --display-mode".to_owned());
        }
        if clipboard && mode.is_some() {
            return Err("--clipboard excludes --display-mode".to_owned());
        }
        if paste && mode.is_some() {
            return Err("--paste excludes --display-mode".to_owned());
        }
        let display = mode.map(|mode| (mode, layout.unwrap_or(Layout::Only)));
        if wrong_desktop && attach {
            return Err("--wrong-desktop needs --no-attach".to_owned());
        }
        if let Some(handles) = handles {
            let (read, write) = handles.ok_or("--child needs READ and WRITE handles")?;
            if identity_only && lock {
                return Err("--identity-only and --lock exclude each other".to_owned());
            }
            return Ok(Args::Child {
                read,
                write,
                frames,
                attach,
                identity_only,
                lock,
                damage,
                display,
                thread_rule,
                wrong_desktop,
                clipboard,
                paste,
                audio,
                watch,
                keys,
                sas_child,
                key_repeat,
                rights,
                switch,
            });
        }
        if sas && relaunch.is_none() {
            return Err("--sas needs --relaunch".to_owned());
        }
        if keys.is_some() && relaunch.is_none() {
            return Err("--keys needs --relaunch".to_owned());
        }
        if sas_child && relaunch.is_none() {
            return Err("--sas-child needs --relaunch".to_owned());
        }
        if key_repeat && relaunch.is_none() {
            return Err("--key-repeat needs --relaunch".to_owned());
        }
        if rights.is_some() && relaunch.is_none() {
            return Err("--rights needs --relaunch".to_owned());
        }
        if switch.is_some() && relaunch.is_none() {
            return Err("--switch needs --relaunch".to_owned());
        }
        if sas_write && !sas {
            return Err("--sas-write needs --sas".to_owned());
        }
        // Each of these runs in place of the checks, so at most one is given, and only to a relaunch.
        let modes = [
            sas,
            lock,
            damage,
            thread_rule,
            wrong_desktop,
            clipboard,
            paste,
        ];
        let alone = relaunch.is_some() && modes.into_iter().filter(|&mode| mode).count() <= 1;
        if (lock || damage) && !alone {
            return Err("--lock and --damage want --relaunch alone".to_owned());
        }
        if thread_rule && !alone {
            return Err("--thread-rule wants --relaunch alone".to_owned());
        }
        if wrong_desktop && !alone {
            return Err("--wrong-desktop wants --relaunch alone".to_owned());
        }
        if clipboard && !alone {
            return Err("--clipboard wants --relaunch alone".to_owned());
        }
        if paste && !alone {
            return Err("--paste wants --relaunch alone".to_owned());
        }
        Ok(Args::Probe {
            relaunch,
            sas,
            frames,
            attach,
            lock,
            damage,
            display,
            thread_rule,
            wrong_desktop,
            clipboard,
            paste,
            audio,
            watch,
            keys,
            sas_child,
            sas_write,
            key_repeat,
            rights,
            switch,
        })
    }
}

/// Runs the probe on `args`, printing its lines to `out`, and gives the exit code.
fn probe_main(args: &[String], out: &mut dyn Write) -> io::Result<u8> {
    let args = Args::parse(args);
    if let Err(message) = &args {
        let usage = Line::new("usage", Verdict::Fail, message).expect("a valid name");
        writeln!(out, "{usage}")?;
        return Ok(2);
    }
    if let (true, Ok(args)) = (cfg!(windows), &args) {
        return windows(args, out);
    }
    let platform = Line::new("platform", Verdict::Fail, PLATFORM).expect("a valid name");
    let mut summary = Summary::default();
    summary.add(&platform);
    writeln!(out, "{platform}\n{}", summary.line())?;
    Ok(2)
}

/// A valid command on Windows: the Win32 probe, with the Win32 spawner for a relaunch; a child writes its
/// lines to its write pipe instead, and handles it can't take are a usage error.
#[cfg(windows)]
fn windows(args: &Args, out: &mut dyn Write) -> io::Result<u8> {
    let mut probe = jdv_platform_win::probe::Win32Probe::new();
    let sound = &mut jdv_platform_win::audio_probe::Win32AudioProbe;
    let Args::Child { read, write, .. } = *args else {
        let spawner = &mut relaunch::win32::Win32Spawner;
        let summary = relaunch::parent(&mut probe, sound, spawner, args, &nonce(), out);
        return Ok(summary.exit_code());
    };
    match relaunch::win32::child(read, write) {
        Ok((mut pipe, nonce)) => {
            let mut report = run::Report::new(&mut pipe);
            report.print(&relaunch::echo(nonce));
            Ok(run::run_with(&mut probe, sound, args, report).exit_code())
        }
        Err(error) => {
            let usage =
                Line::new("usage", Verdict::Fail, &error.to_string()).expect("a valid name");
            writeln!(out, "{usage}")?;
            Ok(2)
        }
    }
}

/// Never called off Windows, where a valid command fails as `platform`; it keeps the checks and the relaunch
/// built and linted there, over the `Unsupported` probe and spawner and the unsupported audio fake.
#[cfg(not(windows))]
fn windows(args: &Args, out: &mut dyn Write) -> io::Result<u8> {
    let (probe, spawner) = (&mut run::Unsupported, &mut relaunch::Unsupported);
    let sound = &mut jdv_platform_win::audio_probe::FakeAudioProbe::unsupported();
    Ok(relaunch::parent(probe, sound, spawner, args, &nonce(), out).exit_code())
}

/// A nonce for PA-01's echo: 16 hex digits from the standard library's randomly keyed hasher, new in each process.
fn nonce() -> String {
    format!(
        "{:016x}",
        RandomState::new().hash_one(std::time::SystemTime::now())
    )
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    ExitCode::from(probe_main(&args, &mut io::stdout().lock()).unwrap_or(2))
}

#[path = "main/tests.rs"]
#[cfg(test)]
mod tests;
