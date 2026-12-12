//! The session worker's start-up checks as pure functions (`spec/local-channel.md` §1.1).
//!
//! No I/O: the caller reads argv, its ids, the PAM environment and `/proc/self/cgroup`, and acts on a
//! [`Refusal`]: exit status 2 for argv and uid, `ended error` for the login environment and the scope.

use crate::logind::check_id;
use crate::session::valid_layout;
use std::ffi::OsString;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

/// §1.1's argv, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    pub session: String,
    pub user: String,
    /// The uid the token was issued for; the user's passwd entry must have it.
    pub uid: u32,
    pub rhost: IpAddr,
    pub agent_path: PathBuf,
    pub xkb_layout: String,
    pub allow_root: bool,
}

/// Why the worker won't go on, and what it does about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Bad argv or uid: exit status 2, before PAM opens.
    Exit2(String),
    /// Bad login environment or scope: `ended error`.
    EndedError(String),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Exit2(m) | Refusal::EndedError(m) => f.write_str(m),
        }
    }
}

const FLAGS: [&str; 6] = [
    "--session",
    "--user",
    "--uid",
    "--rhost",
    "--agent-path",
    "--xkb-layout",
];

fn usage(m: impl Into<String>) -> Refusal {
    Refusal::Exit2(m.into())
}

/// A session id as `SessionFiles` takes it, `[A-Za-z0-9_-]{1,64}`.
fn valid_session(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parses argv without its program name: each of [`FLAGS`] once with a value, `--allow-root` at most once,
/// nothing else.
pub fn parse(args: &[OsString]) -> Result<Args, Refusal> {
    let mut vals: [Option<OsString>; 6] = Default::default();
    let mut allow_root = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let name = a.to_str().ok_or_else(|| usage("non-UTF-8 argument"))?;
        if name == "--allow-root" {
            if allow_root {
                return Err(usage("--allow-root repeated"));
            }
            allow_root = true;
            continue;
        }
        let i = FLAGS
            .iter()
            .position(|f| *f == name)
            .ok_or_else(|| usage(format!("unknown argument {name:?}")))?;
        if vals[i].is_some() {
            return Err(usage(format!("{name} repeated")));
        }
        vals[i] = Some(
            it.next()
                .ok_or_else(|| usage(format!("{name} needs a value")))?
                .clone(),
        );
    }
    let mut take = |i: usize| {
        vals[i]
            .take()
            .ok_or_else(|| usage(format!("{} missing", FLAGS[i])))
    };
    let [session, user, uid, rhost, agent_path, xkb_layout] =
        [take(0)?, take(1)?, take(2)?, take(3)?, take(4)?, take(5)?];
    let text = |v: OsString, i: usize| {
        v.into_string()
            .map_err(|_| usage(format!("{} not UTF-8", FLAGS[i])))
    };
    let session = text(session, 0)?;
    if !valid_session(&session) {
        return Err(usage("bad --session"));
    }
    let user = text(user, 1)?;
    if user.is_empty() {
        return Err(usage("empty --user"));
    }
    // Digits only: `u32::from_str` alone would take a leading `+`.
    let uid = text(uid, 2)?;
    let uid = Some(&uid)
        .filter(|u| !u.is_empty() && u.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|u| u.parse::<u32>().ok())
        .ok_or_else(|| usage("--uid is not a decimal u32"))?;
    let rhost = text(rhost, 3)?
        .parse::<IpAddr>()
        .map_err(|_| usage("--rhost is not an IP address"))?;
    let agent_path = PathBuf::from(agent_path);
    if !agent_path.is_absolute() {
        return Err(usage("--agent-path is not absolute"));
    }
    let xkb_layout = text(xkb_layout, 5)?;
    if !valid_layout(&xkb_layout) {
        return Err(usage("bad --xkb-layout"));
    }
    Ok(Args {
        session,
        user,
        uid,
        rhost,
        agent_path,
        xkb_layout,
        allow_root,
    })
}

/// The user's passwd entry must have the uid jdvd gave (`--uid`), so the session never runs as another account
/// the name has come to mean.
pub fn same_account(entry_uid: u32, uid: u32) -> Result<(), Refusal> {
    if entry_uid != uid {
        return Err(usage(format!(
            "the user's uid is {entry_uid}, not --uid {uid}"
        )));
    }
    Ok(())
}

/// The worker runs only as root, and for a uid-0 user (the passwd entry's uid) only with `--allow-root`.
pub fn may_run(euid: u32, uid: u32, allow_root: bool) -> Result<(), Refusal> {
    if euid != 0 {
        return Err(usage("not running as root"));
    }
    if uid == 0 && !allow_root {
        return Err(usage("user has uid 0 and --allow-root is not set"));
    }
    Ok(())
}

/// The PAM session's environment: returns `XDG_SESSION_ID` once it is `[A-Za-z0-9]{1,32}` and
/// `XDG_RUNTIME_DIR` is exactly `/run/user/<uid>`.
pub fn check_env(env: &[(String, String)], uid: u32) -> Result<String, Refusal> {
    let get = |name: &str| {
        env.iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| Refusal::EndedError(format!("{name} not set")))
    };
    let id = get("XDG_SESSION_ID")?;
    if check_id(id).is_err() {
        return Err(Refusal::EndedError("XDG_SESSION_ID malformed".into()));
    }
    if get("XDG_RUNTIME_DIR")? != format!("/run/user/{uid}") {
        return Err(Refusal::EndedError(format!(
            "XDG_RUNTIME_DIR is not /run/user/{uid}"
        )));
    }
    Ok(id.to_string())
}

/// `/proc/self/cgroup`'s `0::` line must end in `/session-<id>.scope`.
pub fn check_cgroup(text: &str, id: &str) -> Result<(), Refusal> {
    let bad = |m: &str| Refusal::EndedError(m.into());
    check_id(id).map_err(|_| bad("bad logind session id"))?;
    let path = text
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or_else(|| bad("no 0:: line in /proc/self/cgroup"))?;
    if path.ends_with(&format!("/session-{id}.scope")) {
        Ok(())
    } else {
        Err(bad("not in the logind session's scope"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: [&str; 12] = [
        "--session",
        "s-1_a",
        "--user",
        "jdvtest",
        "--uid",
        "1000",
        "--rhost",
        "::1",
        "--agent-path",
        "/usr/lib/jdv/jdv-agent",
        "--xkb-layout",
        "gb",
    ];

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    fn exit2(v: &[&str]) {
        refused(os(v));
    }

    fn refused(v: Vec<OsString>) {
        assert!(
            matches!(parse(&v), Err(Refusal::Exit2(_))),
            "accepted {v:?}"
        );
    }

    fn with(flag: &str, value: &str) -> Vec<OsString> {
        let mut v = os(&GOOD);
        let i = GOOD.iter().position(|a| *a == flag).unwrap();
        v[i + 1] = value.into();
        v
    }

    #[test]
    fn good_argv_with_and_without_allow_root() {
        let want = Args {
            session: "s-1_a".into(),
            user: "jdvtest".into(),
            uid: 1000,
            rhost: "::1".parse().unwrap(),
            agent_path: "/usr/lib/jdv/jdv-agent".into(),
            xkb_layout: "gb".into(),
            allow_root: false,
        };
        assert_eq!(parse(&os(&GOOD)), Ok(want.clone()));
        let root = Ok(Args {
            allow_root: true,
            ..want
        });
        let mut v = GOOD.to_vec();
        v.push("--allow-root");
        assert_eq!(parse(&os(&v)), root);
        v.rotate_right(5); // order doesn't matter
        assert_eq!(parse(&os(&v)), root);
    }

    #[test]
    fn each_flag_missing_or_without_value() {
        for i in (0..GOOD.len()).step_by(2) {
            let mut v = GOOD.to_vec();
            v.drain(i..i + 2);
            exit2(&v);
            let mut v = GOOD.to_vec();
            v.remove(i + 1);
            exit2(&v);
        }
        let mut v = GOOD.to_vec();
        v.pop();
        exit2(&v);
        exit2(&[]);
    }

    #[test]
    fn each_flag_repeated() {
        for i in (0..GOOD.len()).step_by(2) {
            let mut v = GOOD.to_vec();
            v.extend([GOOD[i], GOOD[i + 1]]);
            exit2(&v);
        }
        let mut v = GOOD.to_vec();
        v.extend(["--allow-root", "--allow-root"]);
        exit2(&v);
    }

    #[test]
    fn unknown_arguments() {
        for extra in [
            &["--display", ":1"][..],
            &["extra"],
            &["--allow-root=1"],
            &["-s"],
        ] {
            let mut v = GOOD.to_vec();
            v.extend(extra);
            exit2(&v);
        }
    }

    #[test]
    fn bad_values() {
        let long = "a".repeat(65);
        for (flag, value) in [
            ("--session", ""),
            ("--session", long.as_str()),
            ("--session", "a/b"),
            ("--session", "a.b"),
            ("--user", ""),
            ("--uid", ""),
            ("--uid", "-1"),
            ("--uid", "+5"),
            ("--uid", "1e3"),
            ("--uid", " 1"),
            ("--uid", "4294967296"),
            ("--rhost", "localhost"),
            ("--rhost", "10.0.0"),
            ("--rhost", "[::1]"),
            ("--agent-path", "jdv-agent"),
            ("--agent-path", "./jdv-agent"),
            ("--agent-path", ""),
            ("--xkb-layout", ""),
            ("--xkb-layout", "-gb"),
            ("--xkb-layout", "GB"),
            ("--xkb-layout", "gb;rm"),
        ] {
            refused(with(flag, value));
        }
        assert!(parse(&with("--session", &"a".repeat(64))).is_ok());
        assert!(parse(&with("--xkb-layout", "us,de(nodeadkeys)")).is_ok());
        assert_eq!(parse(&with("--uid", "4294967295")).unwrap().uid, u32::MAX);
    }

    #[test]
    fn same_account_wants_the_given_uid() {
        assert_eq!(same_account(1000, 1000), Ok(()));
        match same_account(1001, 1000) {
            Err(Refusal::Exit2(m)) => assert!(m.contains("1001") && m.contains("1000"), "{m}"),
            r => panic!("{r:?}"),
        }
    }

    #[test]
    fn may_run_needs_root_and_allow_root_for_uid_0() {
        assert!(matches!(may_run(1000, 1000, false), Err(Refusal::Exit2(_))));
        assert!(matches!(may_run(1000, 1000, true), Err(Refusal::Exit2(_))));
        assert!(matches!(may_run(0, 0, false), Err(Refusal::Exit2(_))));
        assert_eq!(may_run(0, 0, true), Ok(()));
        assert_eq!(may_run(0, 1000, false), Ok(()));
    }

    fn env(id: Option<&str>, dir: Option<&str>) -> Vec<(String, String)> {
        let mut e = vec![("LANG".to_string(), "C.UTF-8".to_string())];
        if let Some(id) = id {
            e.push(("XDG_SESSION_ID".into(), id.into()));
        }
        if let Some(dir) = dir {
            e.push(("XDG_RUNTIME_DIR".into(), dir.into()));
        }
        e
    }

    fn ended(r: Result<String, Refusal>, name: &str) {
        match r {
            Err(Refusal::EndedError(m)) => assert!(m.contains(name), "{m}"),
            r => panic!("{r:?}"),
        }
    }

    #[test]
    fn check_env_returns_the_id_or_names_the_variable() {
        let dir = Some("/run/user/1000");
        assert_eq!(check_env(&env(Some("c12"), dir), 1000), Ok("c12".into()));
        ended(check_env(&env(None, dir), 1000), "XDG_SESSION_ID");
        let long = "a".repeat(33);
        for id in ["", "a-b", "1 2", "../x", long.as_str()] {
            ended(check_env(&env(Some(id), dir), 1000), "XDG_SESSION_ID");
        }
        ended(check_env(&env(Some("5"), None), 1000), "XDG_RUNTIME_DIR");
        for d in [
            "/run/user/1001",
            "/run/user/1000/",
            "/run/user/0",
            "run/user/1000",
            "",
        ] {
            ended(check_env(&env(Some("5"), Some(d)), 1000), "XDG_RUNTIME_DIR");
        }
    }

    #[test]
    fn check_cgroup_wants_the_sessions_scope() {
        let at = |p: &str| format!("0::{p}\n");
        assert_eq!(
            check_cgroup(&at("/user.slice/user-1000.slice/session-5.scope"), "5"),
            Ok(())
        );
        for (text, id) in [
            (at("/user.slice/user-1000.slice/session-6.scope"), "5"),
            (at("/user.slice/user-1000.slice/session-15.scope"), "5"),
            (at("/user.slice/user-1000.slice/session-5.scope.d"), "5"),
            (
                at("/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope"),
                "5",
            ),
            ("1:name=systemd:/session-5.scope\n".to_string(), "5"),
            (String::new(), "5"),
            (at("/session-5.scope"), "5/x"),
        ] {
            assert!(
                matches!(check_cgroup(&text, id), Err(Refusal::EndedError(_))),
                "{text:?} {id}"
            );
        }
    }
}
