//! The jdv command-line tool: talks to jdvd over its local control socket.
//!
//! Framing, as on jdvd's side: each message is a 4-byte big-endian length, then that many bytes
//! of CBOR from `jdv_proto::control_socket`. One request, one response, per connection.
//!
//! The control socket is a Unix socket, so the client is `cfg(unix)`; on Windows every command
//! says it isn't supported yet and exits 2. The protocol code stays shared.
#![forbid(unsafe_code)]
// On Windows nothing calls the shared protocol code yet.
#![cfg_attr(not(unix), allow(dead_code))]

use jdv_proto::control_socket::{Request, Response};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

/// Where jdvd listens unless `JDV_CONTROL_SOCKET` says otherwise.
const DEFAULT_SOCKET: &str = "/run/jdv/control.sock";
/// A response larger than this is refused (256 rows fit well inside).
const MAX_MESSAGE: usize = 1 << 20;

const USAGE: &str =
    "usage: jdv status | jdv session list | jdv session close <id> | jdv sign-in reset <name>";

fn version_line() -> String {
    format!("jdv {}", env!("CARGO_PKG_VERSION"))
}

/// Turn the command line (without the program name) into a request.
fn parse(args: &[String]) -> Result<Request, String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["status"] => Ok(Request::Status),
        ["session", "list"] => Ok(Request::SessionList),
        ["session", "close", id] => Ok(Request::SessionClose {
            id: (*id).to_owned(),
        }),
        ["sign-in", "reset", name] => Ok(Request::SignInReset {
            name: (*name).to_owned(),
        }),
        _ => Err(USAGE.to_owned()),
    }
}

/// Send one request over `s` and read one response.
fn exchange<S: Read + Write>(s: &mut S, req: &Request) -> Result<Response, String> {
    let body = req.encode();
    let len = u32::try_from(body.len()).map_err(|_| "request too large".to_owned())?;
    let io = |e: std::io::Error| format!("control socket: {e}");
    s.write_all(&len.to_be_bytes()).map_err(io)?;
    s.write_all(&body).map_err(io)?;
    s.flush().map_err(io)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(io)?;
    let len = u32::from_be_bytes(head) as usize;
    if len > MAX_MESSAGE {
        return Err("control socket: response too large".to_owned());
    }
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).map_err(io)?;
    Response::decode(&buf).map_err(|e| format!("control socket: bad response ({e:?})"))
}

/// Render a response as the text the user sees; a jdvd error becomes `Err`.
fn render(resp: Response) -> Result<String, String> {
    match resp {
        Response::Status {
            version,
            uptime_s,
            sessions,
            cert_sha256,
        } => {
            let mut out = format!("jdvd {version}, up {uptime_s}s, {sessions} session(s)");
            // The serving certificate's fingerprint, to compare with what a browser shows; an older jdvd sends none.
            if let Some(c) = cert_sha256 {
                out.push_str(&format!("\ncertificate sha256 {c}"));
            }
            Ok(out)
        }
        Response::Sessions(rows) => {
            let mut out = String::from("ID\tUSER\tKIND\tATTACHED");
            for r in rows {
                let attached = if r.attached { "yes" } else { "no" };
                out.push_str(&format!("\n{}\t{}\t{}\t{attached}", r.id, r.user, r.kind));
            }
            Ok(out)
        }
        Response::Closed => Ok("closed".to_owned()),
        Response::SignInReset => Ok("sign-in reset".to_owned()),
        Response::Error { message } => Err(message),
    }
}

fn run<S: Read + Write>(s: &mut S, req: &Request) -> Result<String, String> {
    render(exchange(s, req)?)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args == ["--version"] {
        println!("{}", version_line());
        return ExitCode::SUCCESS;
    }
    client(&args)
}

/// Run one command against jdvd's control socket.
#[cfg(unix)]
fn client(args: &[String]) -> ExitCode {
    let result = parse(args).and_then(|req| {
        let path = std::env::var("JDV_CONTROL_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET.into());
        let mut s =
            UnixStream::connect(&path).map_err(|e| format!("cannot reach jdvd at {path}: {e}"))?;
        run(&mut s, &req)
    });
    match result {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("jdv: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The control socket is Unix-only for now.
#[cfg(not(unix))]
fn client(_args: &[String]) -> ExitCode {
    eprintln!("jdv: not supported on Windows yet");
    ExitCode::from(2)
}

// The fake jdvd in these tests runs on a Unix socket pair.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use jdv_proto::control_socket::SessionInfo;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    /// A fake jdvd on a socket pair: answers one request with `resp`, returns the request it saw.
    fn call(_name: &str, a: &[&str], resp: Response) -> (Result<String, String>, Request) {
        let req = parse(&args(a)).unwrap();
        let (mut client, mut c) = UnixStream::pair().unwrap();
        let h = std::thread::spawn(move || {
            let mut head = [0u8; 4];
            c.read_exact(&mut head).unwrap();
            let mut buf = vec![0u8; u32::from_be_bytes(head) as usize];
            c.read_exact(&mut buf).unwrap();
            let body = resp.encode();
            c.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
            c.write_all(&body).unwrap();
            Request::decode(&buf).unwrap()
        });
        let out = run(&mut client, &req);
        (out, h.join().unwrap())
    }

    #[test]
    fn version_line_starts_with_jdv() {
        assert!(version_line().starts_with("jdv "));
    }

    #[test]
    fn parse_commands() {
        assert_eq!(parse(&args(&["status"])), Ok(Request::Status));
        assert_eq!(parse(&args(&["session", "list"])), Ok(Request::SessionList));
        let close = Request::SessionClose { id: "s1".into() };
        assert_eq!(parse(&args(&["session", "close", "s1"])), Ok(close));
        for bad in [
            &["session"][..],
            &["session", "close"],
            &["status", "x"],
            &["nope"],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn status() {
        let status = |cert_sha256| Response::Status {
            version: "0.1.0".into(),
            uptime_s: 5,
            sessions: 2,
            cert_sha256,
        };
        let (out, seen) = call("status", &["status"], status(None));
        assert_eq!(seen, Request::Status);
        assert_eq!(out.unwrap(), "jdvd 0.1.0, up 5s, 2 session(s)");
        // With the serving certificate's fingerprint, one line more.
        let digits = "0123456789abcdef".repeat(4);
        let (out, _) = call("status", &["status"], status(Some(digits.clone())));
        let want = format!("jdvd 0.1.0, up 5s, 2 session(s)\ncertificate sha256 {digits}");
        assert_eq!(out.unwrap(), want);
    }

    #[test]
    fn session_list() {
        let row = SessionInfo {
            id: "s1".into(),
            user: "alice".into(),
            kind: "virtual".into(),
            attached: true,
        };
        let (out, seen) = call("list", &["session", "list"], Response::Sessions(vec![row]));
        assert_eq!(seen, Request::SessionList);
        assert_eq!(
            out.unwrap(),
            "ID\tUSER\tKIND\tATTACHED\ns1\talice\tvirtual\tyes"
        );
    }

    #[test]
    fn session_close_and_error() {
        let (out, seen) = call("close", &["session", "close", "s1"], Response::Closed);
        assert_eq!(seen, Request::SessionClose { id: "s1".into() });
        assert_eq!(out.unwrap(), "closed");
        let err = Response::Error {
            message: "no such session".into(),
        };
        let (out, _) = call("closeerr", &["session", "close", "zz"], err);
        assert_eq!(out.unwrap_err(), "no such session");
    }

    #[test]
    fn sign_in_reset() {
        let alice = Request::SignInReset {
            name: "alice".into(),
        };
        let reset = ["sign-in", "reset", "alice"];
        assert_eq!(parse(&args(&reset)), Ok(alice.clone()));
        // The old command, `unlock <name>`, is refused with the usage: no alias.
        for bad in [
            &["sign-in"][..],
            &["sign-in", "reset"],
            &["sign-in", "reset", "alice", "bob"],
            &["unlock", "alice"],
        ] {
            assert_eq!(parse(&args(bad)), Err(USAGE.to_owned()), "{bad:?}");
        }
        assert!(USAGE.contains(" | jdv sign-in reset <name>"), "{USAGE}");
        let (out, seen) = call("reset", &reset, Response::SignInReset);
        assert_eq!((out.unwrap(), seen), ("sign-in reset".to_owned(), alice));
        // An older jdvd's answer is shown as it is.
        let old = Response::Error {
            message: "malformed request".into(),
        };
        let (out, _) = call("resetold", &reset, old);
        assert_eq!(out.unwrap_err(), "malformed request");
    }

    #[test]
    fn refuses_oversized_and_garbled_responses() {
        let mut huge = std::io::Cursor::new(u32::MAX.to_be_bytes().to_vec());
        assert!(exchange(&mut Duplex(&mut huge), &Request::Status).is_err());
        let mut junk = vec![0, 0, 0, 1, 0x01];
        let mut c = std::io::Cursor::new(std::mem::take(&mut junk));
        assert!(exchange(&mut Duplex(&mut c), &Request::Status).is_err());
    }

    /// Reads from the cursor, discards writes.
    struct Duplex<'a>(&'a mut std::io::Cursor<Vec<u8>>);
    impl Read for Duplex<'_> {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(b)
        }
    }
    impl Write for Duplex<'_> {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}
