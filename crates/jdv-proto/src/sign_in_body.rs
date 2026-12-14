//! The HTTPS `/sign-in` body of spec/protocol.md §3 step 1, moved verbatim from
//! jdvd's `login.rs` so that a fuzz target can reach it.

use zeroize::Zeroizing;

const MAX_FIELD: usize = 1024;
/// JSON's one-letter escapes, as pairs of (escape, character).
const ESCAPES: &[u8; 16] = b"\"\"\\\\//b\x08f\x0cn\nr\rt\t";

type Cur<'a> = std::iter::Peekable<std::slice::Iter<'a, u8>>;

/// Skips whitespace, then takes `c`.
fn eat(p: &mut Cur, c: u8) -> Option<()> {
    while p.next_if(|b| b" \t\r\n".contains(b)).is_some() {}
    p.next_if_eq(&&c).map(drop)
}

fn hex4(p: &mut Cur) -> Option<u32> {
    (0..4).try_fold(0, |a, _| Some(a << 4 | (*p.next()? as char).to_digit(16)?))
}

/// One JSON string, decoded; `None` past 1 KiB or if it isn't UTF-8.
fn string(p: &mut Cur) -> Option<Zeroizing<Vec<u8>>> {
    eat(p, b'"')?;
    // Reserved up front so the password is never copied by a reallocation.
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_FIELD + 4));
    while out.len() <= MAX_FIELD {
        let ch = match *p.next()? {
            b'"' => return std::str::from_utf8(&out).is_ok().then_some(out),
            0..=0x1f => return None,
            b'\\' => match *p.next()? {
                b'u' => {
                    let mut u = hex4(p)?;
                    if (0xd800..0xdc00).contains(&u) {
                        (p.next()? == &b'\\' && p.next()? == &b'u').then_some(())?;
                        let lo = hex4(p).filter(|lo| (0xdc00..0xe000).contains(lo))?;
                        u = 0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00);
                    }
                    char::from_u32(u)?
                }
                e => ESCAPES.chunks(2).find(|c| c[0] == e)?[1] as char,
            },
            c => {
                out.push(c);
                continue;
            }
        };
        out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
    }
    None
}

/// `{"user": tstr, "password": tstr}` and nothing else, each string at most 1 KiB of UTF-8.
pub fn parse_creds(b: &[u8]) -> Option<(String, Zeroizing<Vec<u8>>)> {
    let p = &mut b.iter().peekable();
    let (mut user, mut password) = (None, None);
    eat(p, b'{')?;
    loop {
        let key = string(p)?;
        eat(p, b':')?;
        let slot = match &key[..] {
            b"user" => &mut user,
            b"password" => &mut password,
            _ => return None,
        };
        slot.replace(string(p)?).is_none().then_some(())?;
        if eat(p, b',').is_none() {
            break;
        }
    }
    eat(p, b'}')?;
    p.all(|b| b" \t\r\n".contains(b)).then_some(())?;
    Some((String::from_utf8(user?.to_vec()).ok()?, password?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const PLAIN: &str = r#"{"user":"alice","password":"x"}"#;
    /// Every one-letter escape, in both fields.
    const ESC: &str = r#"{"user":"\"\\\/\b\f\n\r\t","password":"\"\\\/\b\f\n\r\t"}"#;
    /// U+1F600 as a `\u` surrogate pair, in both fields: ASCII, so the pair code must decode it.
    const PAIR: &str = r#"{"user":"\ud83d\ude00","password":"\ud83d\ude00"}"#;

    fn long() -> String {
        let f = "x".repeat(MAX_FIELD);
        format!(r#"{{"user":"{f}","password":"{f}"}}"#)
    }

    /// Bodies the parser accepts; the fuzz smoke run's `sign_in_body` seeds are the same.
    fn seeds() -> Vec<Vec<u8>> {
        let mut v: Vec<Vec<u8>> = [PLAIN, ESC, PAIR].map(|s| s.as_bytes().to_vec()).into();
        v.push(long().into_bytes());
        v
    }

    fn ok(b: &str) -> Option<(String, String)> {
        let (u, p) = parse_creds(b.as_bytes())?;
        Some((u, String::from_utf8(p.to_vec()).unwrap()))
    }

    fn pair(u: &str, p: &str) -> Option<(String, String)> {
        Some((u.into(), p.into()))
    }

    #[test]
    fn accepts() {
        assert_eq!(ok(PLAIN), pair("alice", "x"));
        let esc = "\"\\/\x08\x0c\n\r\t";
        assert_eq!(ok(ESC), pair(esc, esc));
        assert_eq!(ok(PAIR), pair("😀", "😀"));
        let f = "x".repeat(MAX_FIELD);
        assert_eq!(ok(&long()), pair(&f, &f));
        assert_eq!(
            ok(" \t\r\n{ \"password\" : \"p\" , \"user\" : \"\\u00e9\" } \n"),
            pair("é", "p")
        );
        let e = "é".repeat(MAX_FIELD / 2);
        assert_eq!(
            ok(&format!(r#"{{"user":"{e}","password":""}}"#)),
            pair(&e, "")
        );
    }

    #[test]
    fn refuses() {
        let f = "x".repeat(MAX_FIELD + 1);
        for b in [
            r#"{"user":"a","user":"b","password":"x"}"#.to_string(),
            r#"{"user":"a","password":"x","password":"y"}"#.into(),
            r#"{"user":"a","password":"x","extra":"y"}"#.into(),
            r#"{"user":"a"}"#.into(),
            "{}".into(),
            format!(r#"{{"user":"{f}","password":"x"}}"#),
            format!(r#"{{"user":"a","password":"{f}"}}"#),
            r#"{"user":"\ud800","password":"x"}"#.into(),
            r#"{"user":"\udc00","password":"x"}"#.into(),
            r#"{"user":"\ud800\u0041","password":"x"}"#.into(),
            "{\"user\":\"a\nb\",\"password\":\"x\"}".into(),
            format!("{PLAIN}x"),
            format!("{PLAIN}{PLAIN}"),
            r#"{"user":"a","password":"x",}"#.into(),
            r#"{"user":"\x","password":"x"}"#.into(),
            r#"{"user":1,"password":"x"}"#.into(),
            String::new(),
        ] {
            assert_eq!(ok(&b), None, "{b}");
        }
        assert!(parse_creds(b"{\"user\":\"\xff\",\"password\":\"x\"}").is_none());
    }

    #[test]
    fn password_buffer_is_reserved_up_front() {
        let x = "x".repeat(MAX_FIELD);
        let emoji = format!("{}😀", "x".repeat(MAX_FIELD - 4));
        for p in [x, emoji] {
            let (_, pw) = parse_creds(format!(r#"{{"user":"a","password":"{p}"}}"#).as_bytes())
                .expect("a 1024-byte password is accepted");
            assert_eq!(pw.len(), MAX_FIELD);
            assert_eq!(pw.capacity(), MAX_FIELD + 4, "the buffer was reallocated");
        }
    }

    /// `seeds()` must hold a real `\u` surrogate pair, not a literal
    /// emoji, so that an accepted seed reaches the pair-combining code.
    #[test]
    fn seeds_include_an_escaped_surrogate_pair() {
        let escaped = format!("{0}ud83d{0}ude00", '\\');
        assert!(PAIR.is_ascii() && PAIR.contains(&escaped) && !PAIR.contains(r"\\u"));
        assert!(seeds().iter().any(|s| s == PAIR.as_bytes()));
        assert_eq!(ok(PAIR), pair("😀", "😀"));
    }

    /// The `sign_in_body)` arm of `fuzz/smoke.sh`.
    fn smoke_login_arm() -> Vec<String> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/smoke.sh");
        let sh = std::fs::read_to_string(path).unwrap();
        let arm: Vec<String> = sh
            .lines()
            .skip_while(|l| l.trim() != "sign_in_body)")
            .take_while(|l| l.trim() != ";;")
            .map(str::to_string)
            .collect();
        assert!(!arm.is_empty(), "smoke.sh has no sign_in_body arm");
        arm
    }

    /// An unquoted `$(seq 1024)` in the seeds fails shellcheck SC2046.
    #[test]
    fn smoke_login_seeds_use_no_command_substitution() {
        for l in smoke_login_arm() {
            let l = l.replace("$((", "");
            assert!(!l.contains("$(") && !l.contains('`'), "{l}");
        }
    }

    /// smoke.sh's inline seeds are this module's, including the `\u`
    /// surrogate pair, byte for byte, and each is accepted.
    #[test]
    fn smoke_login_seeds_match_seeds() {
        let quoted: Vec<String> = smoke_login_arm()
            .iter()
            .map(|l| l.trim())
            .filter(|l| l.starts_with("'{"))
            .map(|l| l[1..l.rfind('\'').unwrap()].to_string())
            .collect();
        assert_eq!(quoted, [PLAIN, ESC, PAIR]);
        assert!(quoted.iter().all(|s| ok(s).is_some()));
    }

    #[test]
    fn property_holds_on_seeds() {
        for s in seeds() {
            assert!(parse_creds(&s).is_some());
            crate::fuzzing::sign_in_body(&s);
        }
    }

    /// Every UTF-16 unit as a `\u` escape, so that a non-BMP character becomes a surrogate pair.
    fn escape_all(s: &str) -> String {
        s.encode_utf16()
            .map(|u| format!("{}u{u:04x}", '\\'))
            .collect()
    }

    proptest::proptest! {
        #[test]
        fn property_holds_on_generated_objects(
            u in proptest::prelude::any::<String>(),
            p in proptest::prelude::any::<String>(),
            esc in proptest::prelude::any::<bool>(),
        ) {
            let body = if esc {
                format!(r#"{{"user":"{}","password":"{}"}}"#, escape_all(&u), escape_all(&p))
            } else {
                serde_json::json!({"user": u, "password": p}).to_string()
            };
            crate::fuzzing::sign_in_body(body.as_bytes());
            let fits = u.len() <= MAX_FIELD && p.len() <= MAX_FIELD;
            proptest::prop_assert_eq!(ok(&body), fits.then(|| (u.clone(), p.clone())));
        }

        #[test]
        fn property_holds_on_mutated_seeds(
            i in proptest::prelude::any::<proptest::sample::Index>(),
            at in proptest::prelude::any::<proptest::sample::Index>(),
            b in proptest::prelude::any::<u8>(),
        ) {
            let seeds = seeds();
            let mut s = seeds[i.index(seeds.len())].clone();
            let at = at.index(s.len());
            s[at] = b;
            crate::fuzzing::sign_in_body(&s);
        }
    }
}
