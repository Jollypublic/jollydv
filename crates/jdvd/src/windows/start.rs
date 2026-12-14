//! The start path on the hosted runner: a web directory with the installer's list and a data directory as
//! `data_dirs` lays it out, then `server::run_until` to the point where running is reported, and a stop.
//! No service, no SYSTEM and no desktop. Tests alone, all inside `mod tests` (jdvd starts no process on Windows, and
//! `jdvd_names_no_process_command_on_windows` reads the code before it).

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::Duration;

    use jdv_platform_win::data_dir::{Created, DataDir, Win32DataDir};
    use jdv_platform_win::membership::ADMINISTRATORS;
    use jdv_platform_win::trusted::{self, Trusted};
    use tokio::sync::oneshot;

    use crate::server::{self, Unsupported};
    use crate::windows::service::{EXIT_WEB_DIR, exit_code};

    /// S-1-5-18, SYSTEM.
    const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    /// How long the start may take to report running, and the stop to end serving.
    const WAIT: Duration = Duration::from_secs(20);

    /// A scratch root holding `web`, `data` and `data\tls`, removed with what it holds on drop.
    struct Tree(PathBuf);

    impl Tree {
        fn web(&self) -> PathBuf {
            self.0.join("web")
        }
        fn data(&self) -> PathBuf {
            self.0.join("data")
        }
        fn tls(&self) -> PathBuf {
            self.data().join("tls")
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// System32's icacls on `path` with `args`; it must succeed.
    fn icacls(path: &Path, args: &[&str]) {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let tool = Path::new(&root).join("System32").join("icacls.exe");
        let out = Command::new(tool).arg(path).args(args).output();
        let out = out.expect("icacls");
        assert!(out.status.success(), "icacls {path:?} {args:?}: {out:?}");
    }

    /// A tree like the installer's. Each directory is made by data_dir's `Win32DataDir.create`, its protected list
    /// (SYSTEM and Administrators full, inherited) given in the creating call: icacls on a directory std made left the
    /// hosted runner's account full control. icacls only grants Users read and execute on `web`, before
    /// `index.html` is written there, and makes Administrators the owner of all.
    fn tree(name: &str) -> Tree {
        let name = format!("jdvd-start-{name}-{}", std::process::id());
        let tree = Tree(std::env::temp_dir().join(name));
        let _ = std::fs::remove_dir_all(&tree.0);
        std::fs::create_dir(&tree.0).expect("the scratch root");
        for dir in [tree.web(), tree.data(), tree.tls()] {
            assert_eq!(Win32DataDir.create(&dir), Ok(Created::New), "{dir:?}");
        }
        icacls(&tree.web(), &["/grant", "*S-1-5-32-545:(OI)(CI)RX", "/Q"]);
        std::fs::write(tree.web().join("index.html"), b"<html>jdv</html>").expect("index.html");
        for dir in [tree.web(), tree.data()] {
            icacls(&dir, &["/setowner", "*S-1-5-32-544", "/T", "/Q"]);
        }
        tree
    }

    /// A line for the job's log: written to standard error itself, which the test harness does not capture.
    fn say(line: &str) {
        let _ = writeln!(std::io::stderr(), "{line}");
    }

    /// The pair to give: none when a file written in the TLS directory is owned by SYSTEM or Administrators, so
    /// jdvd writes its own; else (jdvd's key would not pass) an operator pair, as `tls::test_config` gives.
    fn pair(tree: &Tree) -> Option<(PathBuf, PathBuf)> {
        let probe = tree.tls().join("probe");
        std::fs::write(&probe, b"probe").expect("a file in tls");
        let facts = trusted::Win32Trusted.facts(&probe);
        std::fs::remove_file(&probe).expect("remove the probe");
        let owner = facts.expect("the probe's facts").owner;
        if owner.as_bytes() == SYSTEM || owner == ADMINISTRATORS {
            say("self-signed: ran here");
            return None;
        }
        say(&format!(
            "self-signed: not run here, files are owned by {}",
            crate::sid_text(&owner)
        ));
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let (c, k) = (tree.0.join("c.pem"), tree.0.join("k.pem"));
        std::fs::write(&c, ck.cert.pem()).unwrap();
        std::fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
        Some((c, k))
    }

    /// The data directories as jdvd takes them, then the configuration: loopback, port 0, the
    /// tree's web and TLS directories, and the pair [`pair`] gives.
    fn config(tree: &Tree) -> server::Config {
        let data = tree.data();
        let tls = crate::data_dirs(&Win32DataDir, Some(data.to_str().expect("UTF-8")));
        assert_eq!(tls, Ok(tree.tls()));
        server::Config {
            listen: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            tls_cert: pair(tree),
            tls_dir: tree.tls(),
            web_dir: tree.web(),
            ..Default::default()
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_start_reaches_running() {
        let tree = tree("running");
        let cfg = config(&tree);
        let own = cfg.tls_cert.is_none();
        let (bound, ran) = oneshot::channel();
        let (stop, stopped) = oneshot::channel::<()>();
        let serving = server::run_until(
            cfg,
            Unsupported,
            async {
                let _ = stopped.await;
            },
            || {},
            move || {
                let _ = bound.send(());
            },
        );
        tokio::pin!(serving);
        tokio::select! {
            got = ran => assert!(got.is_ok(), "bound was dropped uncalled"),
            served = &mut serving => panic!("serving ended before bound: {served:?}"),
            () = tokio::time::sleep(WAIT) => panic!("bound was not called within {WAIT:?}"),
        }
        stop.send(()).expect("serving holds the stop");
        let served = tokio::time::timeout(WAIT, serving).await;
        assert!(matches!(served, Ok(Ok(()))), "{served:?}");
        if own {
            for name in ["key.pem", "cert.pem"] {
                assert!(tree.tls().join(name).is_file(), "{name}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bundle_users_can_write_stops_the_start() {
        let tree = tree("writable");
        icacls(
            &tree.web().join("index.html"),
            &["/grant", "*S-1-5-32-545:M", "/Q"],
        );
        let (bound, ran) = oneshot::channel();
        let serving = server::run_until(
            config(&tree),
            Unsupported,
            std::future::pending(),
            || {},
            move || {
                let _ = bound.send(());
            },
        );
        let served = tokio::time::timeout(WAIT, serving).await;
        let e = served
            .expect("the start ends")
            .expect_err("the bundle is refused");
        assert_eq!(exit_code(&e), EXIT_WEB_DIR, "{e}");
        // `bound` went with serving, uncalled.
        assert!(ran.await.is_err(), "bound was called");
    }
}
