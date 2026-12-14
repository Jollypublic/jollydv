// Off Unix, the helpers of the Unix-only tests below go unused.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]
use super::*;
#[cfg(unix)]
use jdv_platform_linux::pam::{AuthError, PamBackend};
use tokio::time::Instant as T;

/// jdv-proto's per-field limit (`jdv_proto::sign_in_body`), which `request_rules` probes.
const MAX_FIELD: usize = 1024;

/// Records the names that reach it; with `all`, accepts every name. The third field records
/// each attempt's address.
#[derive(Default)]
struct TestPam(Mutex<Vec<String>>, bool, Mutex<Vec<String>>);
#[cfg(unix)]
impl PamBackend for TestPam {
    fn authenticate_from(&self, user: &str, pw: &[u8], rhost: &str) -> Result<(), AuthError> {
        lock(&self.2).push(rhost.to_owned());
        self.authenticate(user, pw)
    }
    fn authenticate(&self, user: &str, password: &[u8]) -> Result<(), AuthError> {
        lock(&self.0).push(user.to_owned());
        match (user, password) {
            _ if self.1 => Ok(()),
            ("alice" | "carol" | "root" | "toor", b"pw") => Ok(()),
            ("expired" | "locked", b"pw") => Err(AuthError::Account),
            _ => Err(AuthError::Denied),
        }
    }
}
impl TestPam {
    fn calls(&self) -> usize {
        lock(&self.0).len()
    }
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *lock(&self.0))
    }
}

/// Takes 320 ms on the real clock, so the attempt passes the first 300 ms step.
struct SlowPam;
#[cfg(unix)]
impl PamBackend for SlowPam {
    fn authenticate(&self, _: &str, _: &[u8]) -> Result<(), AuthError> {
        std::thread::sleep(Duration::from_millis(320));
        Err(AuthError::Denied)
    }
}

/// `root` and `toor` are uid 0; `nouid` has no passwd entry. As a case-blind directory behind
/// `files` would, `Alice` finds the directory's `alice` (5000), `alice` the local one (1000),
/// and `Bob` and `bob` the one `bob`.
fn fake_account(name: &str) -> io::Result<(String, u32)> {
    match name {
        "root" | "toor" => Ok((name.to_owned(), 0)),
        "nouid" => Err(io::ErrorKind::NotFound.into()),
        "Alice" => Ok(("alice".to_owned(), 5000)),
        "Bob" | "bob" => Ok(("bob".to_owned(), 1001)),
        "daemon" => Ok((name.to_owned(), 2)),
        "Outsider" => Ok(("outsider".to_owned(), 1000)),
        // A directory's other spellings of one account, beyond case.
        "carol@AD" | "AD+carol" | "carol" => Ok(("carol".to_owned(), 5001)),
        _ => Ok((name.to_owned(), 1000)),
    }
}

/// The allow-list, asked with the passwd entry's name (`Outsider` finds `outsider`): `outsider` is in no allowed
/// group, nor is root, which `--allow-root` alone governs; `broken`'s group lookup fails; a uid below 1000 is
/// below the first ordinary uid.
fn fake_allowed(name: &str, uid: u32) -> io::Result<bool> {
    match name {
        "outsider" | "root" | "toor" => Ok(false),
        "broken" => Err(io::Error::other("lookup failed")),
        _ => Ok(uid >= 1000),
    }
}

#[cfg(unix)]
fn router_with(allow_root: bool) -> (Router, Arc<TestPam>) {
    router_on(allow_root, TestPam::default())
}

/// A router whose key puts each of `names` in a bucket of its own: two names share one about once in 4,096.
#[cfg(unix)]
fn router_apart(names: &[&str]) -> (Router, Arc<TestPam>) {
    loop {
        let (r, pam) = router_with(false);
        let mut buckets: Vec<_> = names.iter().map(|n| r.budget.index(n)).collect();
        buckets.sort_unstable();
        buckets.dedup();
        if buckets.len() == names.len() {
            return (r, pam);
        }
    }
}

#[cfg(unix)]
fn router_on<P: PamBackend>(allow_root: bool, pam: P) -> (Router, Arc<P>) {
    let pam = Arc::new(pam);
    let r = Router {
        pam: SignInBackend::new(pam.clone()),
        limiter: Arc::default(),
        tokens: Arc::default(),
        trusted: Default::default(),
        allow_root,
        account_of: fake_account,
        allowed: Arc::new(fake_allowed),
        budget: crate::failure_budget::FailureBudget::new().unwrap(),
    };
    (r, pam)
}

#[cfg(unix)]
fn router() -> Router {
    router_with(false).0
}
const H: [(&str, &str); 3] = [
    ("host", "jdv.test"),
    ("origin", "https://jdv.test"),
    ("content-type", "application/json"),
];
/// Sends `"METHOD /path"` from source `from` (one IPv6 /64 each, 64 to a /48, so each
/// has its own limiter key) and checks no-store.
async fn send(r: &Router, line: &str, h: &[(&str, &str)], body: &str, from: u16) -> Resp {
    let (method, uri) = line.split_once(' ').unwrap();
    let mut b = Request::builder().method(method).uri(uri);
    for (n, v) in h {
        b = b.header(*n, *v);
    }
    let peer = IpAddr::from([0x2001, 0xdb8, from / 64, from % 64, 0, 0, 0, 1]);
    let res = r.handle(b.body(body.into()).unwrap(), peer).await;
    assert_eq!(res.headers()[CACHE_CONTROL], "no-store");
    res
}
async fn post(r: &Router, h: &[(&str, &str)], body: &str) -> u16 {
    send(r, "POST /sign-in", h, body, 1).await.status().as_u16()
}
async fn login(r: &Router, u: &str, p: &str, from: u16) -> Resp {
    let body = format!(r#"{{"user":"{u}","password":"{p}"}}"#);
    send(r, "POST /sign-in", &H, &body, from).await
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn token_in_body_after_padding_then_30_a_minute_per_source() {
    let r = router();
    for _ in 0..30 {
        let t = T::now();
        let res = login(&r, "alice", "pw", 1).await;
        assert!(t.elapsed() >= PAD && !res.headers().contains_key("set-cookie"));
        let body = String::from_utf8(res.into_body()).unwrap();
        let token = body.strip_prefix(r#"{"token":""#).unwrap();
        assert_eq!(
            token.find(r#"","expires_in_ms":1800000}"#),
            Some(43),
            "{body}"
        );
    }
    let res = login(&r, "alice", "pw", 1).await;
    assert_eq!(res.status(), 429);
    assert!(res.headers().contains_key(RETRY_AFTER));
    assert_eq!(login(&r, "alice", "pw", 2).await.status(), 200);
}

/// From a trusted address 35 sign-ins in a minute all reach PAM; from another the 31st is 429.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_trusted_address_has_no_per_source_sign_in_cap() {
    let (mut r, pam) = router_with(false);
    // `send`'s source 1.
    let one = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1);
    r.trusted = Trusted::parse([one.to_string()]).unwrap();
    for i in 0..35 {
        assert_eq!(login(&r, "alice", "pw", 1).await.status(), 200, "{i}");
    }
    assert_eq!(pam.calls(), 35);
    for i in 0..30 {
        assert_eq!(login(&r, "alice", "pw", 2).await.status(), 200, "{i}");
    }
    assert_eq!(login(&r, "alice", "pw", 2).await.status(), 429);
    assert_eq!(pam.calls(), 65);
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn failures_are_identical_and_padded() {
    let r = router();
    let mut seen = Vec::new();
    // An unknown user, a wrong password, an expired and a locked account.
    for u in ["ghost", "alice", "expired", "locked"] {
        let (t, p) = (T::now(), ["pw", "x"][(u == "alice") as usize]);
        let res = login(&r, u, p, 1).await;
        assert!(t.elapsed() >= PAD && t.elapsed() < PAD * 2);
        seen.push((res.status(), res.headers().clone(), res.into_body()));
    }
    assert_eq!(seen[0].0, S::UNAUTHORIZED);
    assert_eq!(seen[0].2, br#"{"error":"auth_failed"}"#);
    assert!(seen.iter().all(|s| *s == seen[0]));
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn request_rules() {
    let r = router();
    let body = r#"{"user":"alice","password":"pw"}"#;
    let (host, origin, json) = (H[0], H[1], H[2]);
    for o in ["http://jdv.test", "https://x.test", "https://jdv.test:1"] {
        assert_eq!(post(&r, &[host, ("origin", o), json], body).await, 403);
    }
    assert_eq!(post(&r, &[host, json], body).await, 403);
    assert_eq!(post(&r, &[origin, json], body).await, 403);
    assert_eq!(post(&r, &[host, origin, origin, json], body).await, 403);
    let charset = ("content-type", "application/json; charset=utf-8");
    assert_eq!(post(&r, &[host, origin, charset], body).await, 200);
    let text = ("content-type", "text/plain");
    assert_eq!(post(&r, &[host, origin, text], body).await, 415);
    let big = [host, origin, json, ("x-pad", &"x".repeat(MAX_HEAD))];
    assert_eq!(post(&r, &big, body).await, 431);
    let pad = "a".repeat(MAX_BODY);
    assert_eq!(post(&r, &H, &pad).await, 400); // within the cap, but not JSON
    assert_eq!(post(&r, &H, &format!("{pad}a")).await, 413);
    for body in [
        r#"{"user":"a"}"#,
        r#"{"user":"a","password":"b","x":"c"}"#,
        r#"{"user":"a","user":"b","password":"c"}"#,
        r#"{"user":1,"password":"b"}"#,
        r#"{"user":"a","password":"b"} x"#,
        r#"{"user":"a","password":"\u+abc"}"#,
    ] {
        assert_eq!(post(&r, &H, body).await, 400, "{body}");
    }
    let (u, p) = (&"u".repeat(MAX_FIELD), &"p".repeat(MAX_FIELD));
    assert_eq!(login(&r, u, p, 2).await.status(), 401);
    assert_eq!(login(&r, &format!("{u}u"), "pw", 2).await.status(), 400);
    assert_eq!(login(&r, "alice", &format!("{p}p"), 2).await.status(), 400);
    let raw = r#" { "user" : "aé😀", "password":"p\"w\\\u0000😀\/\t" } "#;
    let (u, p) = parse_creds(raw.as_bytes()).unwrap();
    assert_eq!((u.as_str(), &p[..]), ("aé😀", "p\"w\\\0😀/\t".as_bytes()));
    // The app page comes from the server's bundle now, not the router.
    assert_eq!(send(&r, "GET /", &[], "", 1).await.status(), S::NOT_FOUND);
    let res = send(&r, "GET /sign-in", &H, "", 1).await;
    assert_eq!(res.status(), S::METHOD_NOT_ALLOWED);
    assert_eq!(res.headers()[ALLOW], "POST");
    assert_eq!(send(&r, "GET /nope", &H, "", 1).await.status(), 404);
}

/// Through jdv-proto's parser, a duplicate `user` is still refused before PAM.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn duplicate_user_key_is_bad_request() {
    let r = router();
    let t = T::now();
    let body = r#"{"user":"alice","user":"alice","password":"pw"}"#;
    let res = send(&r, "POST /sign-in", &H, body, 1).await;
    assert_eq!(res.status(), S::BAD_REQUEST);
    assert_eq!(res.headers()[CONTENT_TYPE], "application/json");
    assert_eq!(res.into_body(), br#"{"error":"bad_request"}"#);
    assert!(t.elapsed() < PAD, "refused before PAM and its padding");
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn bad_password_rejected_then_rate_limited() {
    let r = router();
    for _ in 0..5 {
        assert_eq!(login(&r, "alice", "bad", 1).await.status(), 401);
    }
    // Now alice's attempts wait 2 s, one per source; a second from the same source gets 429.
    let t = T::now();
    let (a, b) = tokio::join!(login(&r, "alice", "bad", 3), login(&r, "alice", "pw", 3));
    assert_eq!((a.status().as_u16(), b.status().as_u16()), (401, 429));
    assert!(b.headers().contains_key(RETRY_AFTER));
    assert!(t.elapsed() >= Duration::from_secs(2) + PAD);
    // The right password still gets in, so a user can't be locked out; bob is unaffected.
    assert_eq!(login(&r, "alice", "pw", 4).await.status(), 200);
    let t = T::now();
    assert_eq!(login(&r, "bob", "pw", 5).await.status(), 401);
    assert!(t.elapsed() < Duration::from_secs(1));
}

/// #1147 (protocol §3 step 1, Per user): a name's failures count whatever its case,
/// so where NSS ignores case its spellings can't each get five; another name is unaffected.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_names_failures_count_whatever_its_case() {
    let r = router();
    for (u, from) in ["alice", "Alice", "ALICE", "aLice", "alicE"]
        .iter()
        .zip(1..)
    {
        assert_eq!(login(&r, u, "bad", from).await.status(), 401, "{u}");
    }
    let t = T::now();
    assert_eq!(login(&r, "ALIce", "bad", 6).await.status(), 401);
    assert!(t.elapsed() >= Duration::from_secs(2) + PAD);
    let t = T::now();
    assert_eq!(login(&r, "bob", "bad", 7).await.status(), 401);
    assert!(t.elapsed() < Duration::from_secs(1));
}

/// Without `--allow-root`, any uid-0 name (and a failed lookup) gets a wrong password's
/// answer on the same step, and counts as a failure. PAM is asked once, under the
/// reserved name, never under root's.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn root_is_refused_like_a_wrong_password() {
    let (r, pam) = router_with(false);
    crate::log::capture::start();
    let res = login(&r, "alice", "x", 1).await;
    let want = (res.status(), res.headers().clone(), res.into_body());
    assert_eq!(pam.take(), ["alice"]);
    for u in ["root", "toor", "nouid"] {
        let t = T::now();
        let res = login(&r, u, "pw", 2).await;
        assert!(t.elapsed() >= PAD && t.elapsed() < PAD * 2, "{u}");
        assert_eq!((res.status(), res.headers().clone(), res.into_body()), want);
        assert_eq!(
            pam.take(),
            [NO_ACCOUNT],
            "{u}: its own account is never asked"
        );
    }
    // Five refusals delay root's sixth try, as five bad passwords do.
    for _ in 0..4 {
        assert_eq!(login(&r, "root", "pw", 1).await.status(), 401);
    }
    let t = T::now();
    assert_eq!(login(&r, "root", "pw", 3).await.status(), 401);
    assert!(t.elapsed() >= Duration::from_secs(2) + PAD);
    assert_eq!(pam.take(), [NO_ACCOUNT; 5]);
    // Each refusal logs a failed sign-in's line, as the wrong password does.
    let lines = crate::log::capture::take();
    assert_eq!(lines.len(), 9, "{lines:?}");
    let failed = "WARN jdv::auth: sign-in failed from=";
    assert!(lines.iter().all(|l| l.starts_with(failed)), "{lines:?}");
    assert_eq!(login(&r, "alice", "pw", 4).await.status(), 200);
}

/// The reserved name fails even when PAM accepts it, with a wrong password's
/// status, headers and body, and no token.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn reserved_name_fails_whatever_pam_answers() {
    let res = login(&router(), "alice", "x", 1).await;
    let want = (res.status(), res.headers().clone(), res.into_body());
    let (r, pam) = router_on(false, TestPam(Mutex::default(), true, Mutex::default()));
    for u in ["root", "toor", "nouid"] {
        let res = login(&r, u, "pw", 1).await;
        assert_eq!(
            (res.status(), res.headers().clone(), res.into_body()),
            want,
            "{u}"
        );
        assert_eq!(pam.take(), [NO_ACCOUNT], "{u}");
    }
    assert_eq!(
        login(&r, "alice", "x", 1).await.status(),
        200,
        "it accepts any name"
    );
}

/// #1147: a typed name's entry counts only if it looks up to itself, and
/// PAM and the token get the entry's own name, so `Alice` never gets the local `alice`'s
/// desktop; the sign-in lines keep the typed name.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn the_token_belongs_to_the_entry_pam_checked() {
    let res = login(&router(), "alice", "x", 1).await;
    let want = (res.status(), res.headers().clone(), res.into_body());
    let (r, pam) = router_on(false, TestPam(Mutex::default(), true, Mutex::default()));
    crate::log::capture::start();
    let res = login(&r, "Alice", "pw", 1).await;
    assert_eq!((res.status(), res.headers().clone(), res.into_body()), want);
    assert_eq!(pam.take(), [NO_ACCOUNT]);
    assert_eq!(lock(&r.tokens).len(), 0, "no token issued");
    let res = login(&r, "Bob", "pw", 1).await;
    assert_eq!(res.status(), 200);
    assert_eq!(pam.take(), ["bob"]);
    let t = BASE64URL_NOPAD.decode(&res.into_body()[10..53]).unwrap();
    let t: [u8; 32] = t.try_into().unwrap();
    let opened = lock(&r.tokens).open(&t, now());
    assert_eq!(opened, crate::tokens::Open::Opened("bob".into(), 1001));
    let lines = crate::log::capture::take();
    assert!(lines[0].ends_with(r#" user="Alice""#), "{lines:?}");
    assert!(lines[1].ends_with(r#" user="Bob""#), "{lines:?}");
}

/// An account outside the allowed groups, one below the first ordinary uid and one whose lookup fails each
/// take the reserved name's path: a wrong password's answer on the same step, and PAM sees only the reserved
/// name, even a PAM that accepts every name. A member signs in.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn an_account_the_allow_list_refuses_takes_the_reserved_name() {
    let res = login(&router(), "alice", "x", 1).await;
    let want = (res.status(), res.headers().clone(), res.into_body());
    let (r, pam) = router_on(false, TestPam(Mutex::default(), true, Mutex::default()));
    for u in ["outsider", "Outsider", "daemon", "broken"] {
        let t = T::now();
        let res = login(&r, u, "pw", 1).await;
        assert!(t.elapsed() >= PAD && t.elapsed() < PAD * 2, "{u}");
        let got = (res.status(), res.headers().clone(), res.into_body());
        assert_eq!(got, want, "{u}");
        assert_eq!(pam.take(), [NO_ACCOUNT], "{u}");
    }
    assert_eq!(lock(&r.tokens).len(), 0, "no token issued");
    assert_eq!(login(&r, "alice", "pw", 2).await.status(), 200);
    assert_eq!(pam.take(), ["alice"]);
}

/// The allow-list jdvd builds: with no group rule every account at or above the first ordinary uid; with
/// one, only a member; below that uid, nobody. An unknown account is a lookup error.
#[cfg(unix)]
#[test]
fn the_allow_list_checks_the_groups_and_the_first_ordinary_uid() {
    let id = |a: &[&str]| {
        let out = std::process::Command::new("id").args(a).output().unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let me = id(&["-un"]);
    let primary = id(&["-gn", &me]);
    let min = jdv_platform_linux::accounts::system_uid_min();
    let all = allow_list(None);
    assert!(all(&me, min).unwrap() && !all(&me, min - 1).unwrap());
    let mine = allow_list(Some(vec![primary]));
    assert!(mine(&me, min).unwrap() && !mine(&me, min - 1).unwrap());
    let other = allow_list(Some(vec!["jdv-no-such-group-xyz".to_owned()]));
    assert!(!other(&me, min).unwrap());
    assert!(other("jdv-no-such-user-xyz", min).is_err());
}

/// The address of `send`'s source `from`.
fn source(from: u16) -> IpAddr {
    IpAddr::from([0x2001, 0xdb8, from / 64, from % 64, 0, 0, 0, 1])
}

/// Ten failures from untrusted sources spend a name's budget: the next untrusted attempt is the limiter's 429,
/// with no PAM call, and the refusal is logged once, with a count and no name. A trusted source still reaches
/// PAM, and its failures don't count.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_spent_budget_refuses_untrusted_attempts_before_pam() {
    let (mut r, pam) = router_with(false);
    r.trusted = Trusted::parse([source(100).to_string()]).unwrap();
    // Trusted failures first: they spend nothing.
    for _ in 0..12 {
        assert_eq!(login(&r, "ghost", "x", 100).await.status(), 401);
    }
    for from in 1..=10 {
        assert_eq!(login(&r, "ghost", "x", from).await.status(), 401, "{from}");
    }
    assert_eq!(pam.take().len(), 22);
    crate::log::capture::start();
    for from in [11, 12] {
        let res = login(&r, "ghost", "x", from).await;
        assert_eq!(res.status(), 429);
        let wait: u64 = res.headers()[RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=3600).contains(&wait), "{wait}");
        assert_eq!(res.into_body(), br#"{"error":"rate_limited"}"#);
    }
    assert_eq!(pam.calls(), 0, "PAM isn't asked");
    let lines = crate::log::capture::take();
    let spent: Vec<_> = lines.iter().filter(|l| l.contains("budget")).collect();
    assert_eq!(spent.len(), 1, "{lines:?}");
    assert!(
        spent[0].starts_with("WARN jdv::auth: sign-in budget spent from="),
        "{spent:?}"
    );
    assert!(
        spent[0].contains(" refused=1 ") && !spent[0].contains("ghost"),
        "{spent:?}"
    );
    // The trusted source still reaches PAM.
    assert_eq!(login(&r, "ghost", "x", 100).await.status(), 401);
    assert_eq!(pam.take(), ["ghost"]);
}

/// A directory's spellings of one account share its budget: failures under other spellings spend the account's
/// own name, and once the account's name is spent another spelling is refused as a failure, without PAM.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn every_spelling_of_one_account_shares_its_budget() {
    let spellings = ["carol", "carol@AD", "AD+carol"];
    let (r, pam) = router_apart(&spellings);
    for from in 1..=5 {
        assert_eq!(login(&r, "carol@AD", "x", from).await.status(), 401);
        assert_eq!(login(&r, "AD+carol", "x", from + 5).await.status(), 401);
    }
    assert_eq!(pam.take().len(), 10);
    assert_eq!(
        login(&r, "carol", "x", 11).await.status(),
        429,
        "the account's name is spent"
    );
    let (r, pam) = router_apart(&spellings);
    for from in 1..=10 {
        assert_eq!(login(&r, "carol", "x", from).await.status(), 401);
    }
    assert_eq!(pam.take().len(), 10);
    crate::log::capture::start();
    let res = login(&r, "carol@AD", "pw", 11).await;
    let wrong = login(&router(), "alice", "x", 11).await;
    assert_eq!(
        (res.status(), res.headers()),
        (wrong.status(), wrong.headers())
    );
    assert_eq!(
        res.into_body(),
        wrong.into_body(),
        "a wrong password's answer"
    );
    assert_eq!(pam.take(), [NO_ACCOUNT], "PAM isn't asked for the account");
    let lines = crate::log::capture::take();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("sign-in budget spent from=")),
        "{lines:?}"
    );
}

/// A success under a spelling gives the account's place back: it isn't a failure.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_success_under_a_spelling_spends_nothing_of_the_account() {
    let (r, _) = router_apart(&["carol", "carol@AD"]);
    for from in 1..=9 {
        assert_eq!(login(&r, "carol", "x", from).await.status(), 401);
    }
    assert_eq!(login(&r, "carol@AD", "pw", 10).await.status(), 200);
    assert_eq!(
        login(&r, "carol", "x", 11).await.status(),
        401,
        "the tenth failure"
    );
    assert_eq!(login(&r, "carol", "x", 12).await.status(), 429);
}

/// With PAM slower than a step, a spelling of a spent account answers on the same step as a name with no
/// account: PAM is still asked, under the reserved name.
#[cfg(unix)]
#[tokio::test]
async fn a_spent_accounts_spelling_answers_on_the_same_step_as_an_unknown_name() {
    // A router whose key puts `nouid` and `carol@AD` outside carol's bucket: each shares it about once in 4,096.
    let r = loop {
        let (r, _) = router_on(false, SlowPam);
        let carol = r.budget.index("carol");
        if r.budget.index("nouid") != carol && r.budget.index("carol@AD") != carol {
            break r;
        }
    };
    let tries = (1..=10).map(|from| login(&r, "carol", "x", from));
    futures_util::future::join_all(tries).await;
    assert_eq!(login(&r, "carol", "x", 11).await.status(), 429);
    for (u, from) in [("carol@AD", 12), ("nouid", 13)] {
        let t = std::time::Instant::now();
        assert_eq!(login(&r, u, "x", from).await.status(), 401, "{u}");
        assert!(t.elapsed() >= PAD * 2, "{u}: {:?}", t.elapsed());
    }
}

/// Eleven untrusted attempts at once on a fresh name make at most ten PAM calls.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn parallel_attempts_cannot_pass_the_budget() {
    let (r, pam) = router_with(false);
    let tries = (1..=11).map(|from| login(&r, "zed", "x", from));
    let res = futures_util::future::join_all(tries).await;
    assert!(pam.calls() <= 10, "{}", pam.calls());
    assert!(res.iter().any(|r| r.status() == 429));
}

/// The same twelve untrusted attempts, for names that exist and names that don't, refused by the allow-list or
/// not: every answer's status, headers, body and time are the same, before, at and after the spent budget.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn the_budget_answers_alike_for_every_name() {
    let mut seen = Vec::new();
    for name in [
        "alice", "Bob", "nouid", "ghost", "outsider", "daemon", "root",
    ] {
        let r = router();
        let mut script = Vec::new();
        for from in 1..=12 {
            let t = T::now();
            let res = login(&r, name, "x", from).await;
            let head = (res.status(), res.headers().clone());
            script.push((head, res.into_body(), t.elapsed()));
        }
        seen.push((name, script));
    }
    let first = &seen[0].1;
    assert_eq!(first[9].0.0, 401);
    assert_eq!(first[10].0.0, 429);
    for (name, script) in &seen {
        assert_eq!(script, first, "{name}");
    }
}

/// PAM held past the first step moves a real account's failure and a name
/// with no account alike to the next step.
#[cfg(unix)]
#[tokio::test]
async fn slow_pam_answers_on_the_next_step() {
    let (r, _) = router_on(false, SlowPam);
    for u in ["alice", "nouid"] {
        let t = std::time::Instant::now();
        assert_eq!(login(&r, u, "x", 1).await.status(), 401, "{u}");
        assert!(t.elapsed() >= PAD * 2, "{u}: {:?}", t.elapsed());
    }
}

#[test]
fn reply_on_the_300_ms_grid() {
    let ms = Duration::from_millis;
    for (at, want) in [
        (0, 300),
        (299, 300),
        (300, 300),
        (301, 600),
        (600, 600),
        (601, 900),
    ] {
        assert_eq!(reply_at(ms(at)), ms(want), "{at} ms");
    }
}

/// With `--allow-root`, root gets a token and one warning naming the peer.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn allowed_root_signs_in_with_a_warning() {
    let (r, pam) = router_with(true);
    crate::log::capture::start();
    for u in ["root", "toor"] {
        let res = login(&r, u, "pw", 1).await;
        assert_eq!(res.status(), 200, "{u}");
        let body = String::from_utf8(res.into_body()).unwrap();
        assert!(body.starts_with(r#"{"token":""#), "{body}");
        let peer = IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, 1]);
        let msg = format!("root signed in from {peer}: --allow-root is set");
        // Then the sign-in's own line.
        let lines = crate::log::capture::take();
        let ok = format!(r#"INFO jdv::auth: sign-in ok from={peer} user="{u}""#);
        assert!(
            lines.len() == 2 && lines[0].starts_with("WARN "),
            "{lines:?}"
        );
        assert!(lines[0].ends_with(&msg) && lines[1] == ok, "{lines:?}");
        assert!(!lines[0].contains("pw") && !lines[0].contains(&body[10..53]));
    }
    assert_eq!(login(&r, "root", "x", 1).await.status(), 401);
    assert_eq!(login(&r, "alice", "pw", 1).await.status(), 200);
    assert_eq!(pam.calls(), 4);
    let lines = crate::log::capture::take();
    assert!(
        lines.iter().all(|l| l.contains(" jdv::auth: ")),
        "{lines:?}"
    );
}

/// A sign-in's line for a success, a wrong password, an unknown name and a 429,
/// with neither the password nor the token.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn each_sign_in_logs_its_line() {
    let r = router();
    crate::log::capture::start();
    let from = "2001:db8:0:1::1";
    let res = login(&r, "alice", "pw", 1).await;
    let body = String::from_utf8(res.into_body()).unwrap();
    let token = &body[10..53];
    assert_eq!(login(&r, "alice", "s3cret", 1).await.status(), 401);
    assert_eq!(login(&r, "nouid", "s3cret", 1).await.status(), 401);
    let mut lines = crate::log::capture::take();
    let want = [
        format!(r#"INFO jdv::auth: sign-in ok from={from} user="alice""#),
        format!(r#"WARN jdv::auth: sign-in failed from={from} user="alice""#),
        format!(r#"WARN jdv::auth: sign-in failed from={from} user="nouid""#),
    ];
    assert_eq!(lines, want);
    for _ in 0..27 {
        login(&r, "alice", "pw", 1).await;
    }
    crate::log::capture::start();
    let res = login(&r, "alice", "s3cret", 1).await;
    assert_eq!(res.status(), 429);
    let n = res.headers()[RETRY_AFTER].to_str().unwrap().to_owned();
    let refused = crate::log::capture::take();
    let line = format!(r#"sign-in refused from={from} retry_after_s={n} user="alice""#);
    assert_eq!(refused, [format!("WARN jdv::auth: {line}")]);
    lines.extend(refused);
    for l in &lines {
        assert!(!l.contains("s3cret") && !l.contains(token), "{l}");
    }
}

/// Past the per-source limit, refusals keep coming but their lines don't: one a minute, then a count.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn refusals_past_the_first_are_logged_once_a_minute() {
    let r = router();
    for _ in 0..30 {
        login(&r, "alice", "pw", 1).await;
    }
    crate::log::capture::start();
    for _ in 0..5 {
        assert_eq!(login(&r, "alice", "x", 1).await.status(), 429);
    }
    let lines = crate::log::capture::take();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("sign-in refused from="), "{lines:?}");
    tokio::time::advance(Duration::from_secs(61)).await;
    for _ in 0..30 {
        login(&r, "alice", "pw", 1).await;
    }
    crate::log::capture::start();
    assert_eq!(login(&r, "alice", "x", 1).await.status(), 429);
    let lines = crate::log::capture::take();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].ends_with("4 more sign-ins refused without a line of their own"),
        "{lines:?}"
    );
    assert!(lines[1].contains("sign-in refused from="), "{lines:?}");
}

/// A hostile name stays on one line inside the quotes; a long one is cut.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_hostile_name_is_held_in_its_quotes() {
    let r = router();
    crate::log::capture::start();
    let body = r#"{"user":"a\nb\" from=192.0.2.9 \\c","password":"x"}"#;
    assert_eq!(send(&r, "POST /sign-in", &H, body, 1).await.status(), 401);
    let lines = crate::log::capture::take();
    let user = r#""a\u{a}b\" from=192.0.2.9 \\c""#;
    let want = format!("WARN jdv::auth: sign-in failed from=2001:db8:0:1::1 user={user}");
    assert_eq!(lines, [want]);
    let (head, quoted) = lines[0].split_once(" user=").unwrap();
    assert_eq!(head.matches("from=").count(), 1);
    assert!(quoted.starts_with('"') && quoted.ends_with('"'));
    assert_eq!(
        login(&r, &"u".repeat(MAX_FIELD), "x", 2).await.status(),
        401
    );
    let lines = crate::log::capture::take();
    assert!(lines[0].ends_with(&format!("user=\"{}\"", "u".repeat(256))));
}

#[test]
fn the_name_is_cut_on_a_character_boundary_then_escaped() {
    let cut = user_field(&format!("a{}", "é".repeat(512)));
    assert_eq!(cut, format!("\"a{}\"", "é".repeat(127)));
    let quotes = user_field(&"\"".repeat(300));
    assert_eq!(quotes, format!("\"{}\"", r#"\""#.repeat(256)));
    assert_eq!(user_field("\u{7f}\t\\"), r#""\u{7f}\u{9}\\""#);
}

/// PAM is told the peer's canonical address, for a name with no account too.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn pam_sees_the_canonical_peer_address() {
    let (r, pam) = router_with(false);
    crate::log::capture::start();
    let mapped = IpAddr::from([0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201]);
    for u in ["alice", "nouid"] {
        let body = format!(r#"{{"user":"{u}","password":"pw"}}"#);
        let mut b = Request::builder().method("POST").uri("/sign-in");
        for (n, v) in H {
            b = b.header(n, v);
        }
        r.handle(b.body(body.into()).unwrap(), mapped).await;
    }
    assert_eq!(*lock(&pam.2), ["192.0.2.1"; 2]);
    let lines = crate::log::capture::take();
    assert!(lines[0].starts_with("INFO jdv::auth: sign-in ok from=192.0.2.1 "));
    assert!(lines[1].starts_with("WARN jdv::auth: sign-in failed from=192.0.2.1 "));
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn global_300_failures_then_delayed_never_refused() {
    let r = router();
    let users: Vec<String> = (0..300).map(|i| format!("u{i}")).collect();
    let tries = users.iter().zip(0..).map(|(u, i)| login(&r, u, "pw", i));
    futures_util::future::join_all(tries).await;
    let t = T::now();
    assert_eq!(login(&r, "alice", "pw", 1000).await.status(), 200);
    assert!(t.elapsed() >= Duration::from_secs(2));
}

// The failure budget's bounds (protocol §3 step 1, "On a Linux host"), by their numbers, through `/sign-in` alone.

/// The `Retry-After` of a 429, in whole seconds.
fn retry_after(res: &Resp) -> u64 {
    assert_eq!(res.status(), 429);
    res.headers()[RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// `n` failed untrusted attempts as `user`, from sources `from..`, each reaching PAM; then the time of the last one's
/// failure, a step before its answer.
#[cfg(unix)]
async fn failures(r: &Router, user: &str, n: u16, from: u16) -> T {
    for i in 0..n {
        assert_eq!(
            login(r, user, "x", from + i).await.status(),
            401,
            "{user} {i}"
        );
    }
    T::now() - PAD
}

/// A bucket allows 10 failures, then refuses until 60 minutes after its last one, the wait rounded up.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn ten_failures_spend_a_bucket_until_an_hour_after_the_last() {
    let (r, pam) = router_with(false);
    let last = failures(&r, "ghost", 10, 1).await;
    assert_eq!(pam.take().len(), 10);
    // A step after the last failure the wait is 3599.7 s.
    assert_eq!(retry_after(&login(&r, "ghost", "x", 11).await), 3600);
    tokio::time::sleep_until(last + Duration::from_secs(3600) - Duration::from_millis(1)).await;
    assert_eq!(retry_after(&login(&r, "ghost", "x", 12).await), 1);
    assert_eq!(pam.calls(), 0, "a refusal reaches no PAM call");
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(login(&r, "ghost", "x", 13).await.status(), 401);
    assert_eq!(pam.take(), ["ghost"]);
}

/// The count clears only after a whole hour with no failure: a failure late in the hour keeps the earlier ones.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_late_failure_keeps_the_earlier_ones_counted() {
    let r = router();
    let ninth = failures(&r, "ghost", 9, 1).await;
    tokio::time::sleep_until(ninth + Duration::from_secs(59 * 60)).await;
    let last = failures(&r, "ghost", 1, 10).await;
    // The first nine are over an hour old here: only a count that clears as a whole still holds them.
    tokio::time::sleep_until(last + Duration::from_secs(59 * 60)).await;
    assert_eq!(retry_after(&login(&r, "ghost", "x", 11).await), 60);
    tokio::time::sleep_until(last + Duration::from_secs(3600)).await;
    assert_eq!(login(&r, "ghost", "x", 12).await.status(), 401);
}

/// Fails every attempt, each held until the gate opens, or for 5 s of the real clock at most.
#[derive(Default)]
struct GatedPam(
    Mutex<bool>,
    std::sync::Condvar,
    std::sync::atomic::AtomicUsize,
);
#[cfg(unix)]
impl PamBackend for GatedPam {
    fn authenticate(&self, _: &str, _: &[u8]) -> Result<(), AuthError> {
        self.2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let open = lock(&self.0);
        drop(
            self.1
                .wait_timeout_while(open, Duration::from_secs(5), |open| !*open),
        );
        Err(AuthError::Denied)
    }
}

/// Ten attempts in flight: their reservations are counted before any PAM call ends, and the eleventh, refused by
/// reservations alone, waits 1 s.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn ten_reservations_fill_a_bucket_and_the_next_waits_one_second() {
    let (r, pam) = router_on(false, GatedPam::default());
    let held = futures_util::future::join_all((1..=10).map(|from| login(&r, "zed", "x", from)));
    let eleventh = async {
        // The ten have taken their reservations, and wait on PAM.
        tokio::task::yield_now().await;
        let res = login(&r, "zed", "x", 11).await;
        *lock(&pam.0) = true;
        pam.1.notify_all();
        res
    };
    let (held, res) = tokio::join!(held, eleventh);
    assert_eq!(retry_after(&res), 1);
    assert!(held.iter().all(|r| r.status() == 401));
    assert_eq!(pam.2.load(std::sync::atomic::Ordering::SeqCst), 10);
}

/// An attempt dropped before PAM answers is a failure, dated at its check.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_dropped_attempt_is_a_failure_dated_at_its_check() {
    let (r, pam) = router_with(false);
    failures(&r, "ghost", 5, 1).await;
    // From the fifth failure in a minute the per-user rule holds each attempt 2 s: each is dropped after 1 s.
    let mut checked = T::now();
    for from in 6..=10 {
        checked = T::now();
        let held = tokio::time::timeout(Duration::from_secs(1), login(&r, "ghost", "x", from));
        assert!(held.await.is_err());
    }
    assert_eq!(pam.take().len(), 5);
    let wait = checked + Duration::from_secs(3600) - T::now();
    assert_eq!(
        retry_after(&login(&r, "ghost", "x", 11).await),
        wait.as_secs()
    );
    assert_eq!(pam.calls(), 0);
}

/// 4,096 buckets, a name's picked by the table's keyed hash: a name past them shares a spent name's bucket, and its
/// 429 without a PAM call, and a name of another bucket still reaches PAM.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn names_share_4096_buckets() {
    let (r, pam) = router_with(false);
    let names: Vec<String> = (0..100_000).map(|i| format!("n{i}")).collect();
    let buckets: std::collections::HashSet<usize> =
        names.iter().map(|n| r.budget.index(n)).collect();
    assert_eq!(buckets.len(), 4096);
    assert!(buckets.iter().all(|&b| b < 4096));
    let of = |n: &String| r.budget.index(n);
    let twin = names[1..].iter().find(|&n| of(n) == of(&names[0])).unwrap();
    let other = names[1..].iter().find(|&n| of(n) != of(&names[0])).unwrap();
    failures(&r, &names[0], 10, 1).await;
    pam.take();
    assert_eq!(login(&r, twin, "x", 11).await.status(), 429);
    assert_eq!(pam.calls(), 0);
    assert_eq!(login(&r, other, "x", 12).await.status(), 401);
}

/// A refused attempt as `ghost` from source `from`, and the budget-spent lines it logged.
#[cfg(unix)]
async fn refused_lines(r: &Router, from: u16) -> Vec<String> {
    crate::log::capture::start();
    retry_after(&login(r, "ghost", "x", from).await);
    let lines = crate::log::capture::take();
    let spent = lines
        .into_iter()
        .filter(|l| l.contains("sign-in budget spent"));
    spent.collect()
}

/// A spent bucket's refusals are logged once a window: the first one, then, an hour after it, the next, with the
/// bucket's refusals since its last line, this one included.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_spent_buckets_refusals_are_logged_once_an_hour() {
    let (r, _) = router_with(false);
    failures(&r, "ghost", 10, 1).await;
    let first = refused_lines(&r, 11).await;
    assert!(
        first.len() == 1 && first[0].contains(" refused=1 "),
        "{first:?}"
    );
    tokio::time::advance(Duration::from_secs(30 * 60)).await;
    for from in 12..=14 {
        assert_eq!(
            refused_lines(&r, from).await,
            Vec::<String>::new(),
            "{from}"
        );
    }
    // The failures clear an hour after the last one; ten more spend the bucket again, past the hour since the line.
    tokio::time::advance(Duration::from_secs(31 * 60)).await;
    failures(&r, "ghost", 10, 15).await;
    let next = refused_lines(&r, 25).await;
    assert!(
        next.len() == 1 && next[0].contains(" refused=4 "),
        "{next:?}"
    );
    assert_eq!(refused_lines(&r, 26).await, Vec::<String>::new());
}
