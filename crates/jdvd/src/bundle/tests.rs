use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

/// An empty bundle directory, mode 0755, for test `name`.
fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("jdvd-bundle-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    mkdir(&d);
    d
}

fn mkdir(p: &Path) {
    fs::create_dir_all(p).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
}

fn put(p: &Path, body: &[u8]) {
    fs::write(p, body).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
}

fn names(b: &Bundle) -> Vec<&str> {
    b.files.keys().map(String::as_str).collect()
}

#[test]
fn loads_each_content_type_and_skips_other_extensions() {
    let d = tmp("types");
    mkdir(&d.join("assets"));
    let want = [
        ("/index.html", "text/html; charset=utf-8"),
        ("/assets/app.js", "text/javascript; charset=utf-8"),
        ("/assets/app.css", "text/css; charset=utf-8"),
        ("/assets/logo.svg", "image/svg+xml"),
        ("/assets/logo.png", "image/png"),
        ("/favicon.ico", "image/x-icon"),
        ("/manifest.json", "application/json; charset=utf-8"),
        ("/robots.txt", "text/plain; charset=utf-8"),
    ];
    for (n, _) in want {
        put(&d.join(&n[1..]), n.as_bytes());
    }
    put(&d.join("README.md"), b"skip");
    put(&d.join("assets/app.js.map"), b"skip");
    put(&d.join("noext"), b"skip");
    let b = Bundle::load(&d, me()).unwrap();
    assert_eq!(b.files.len(), want.len(), "{:?}", names(&b));
    for (n, ct) in want {
        let a = &b.files[n];
        assert_eq!(a.content_type, ct, "{n}");
        assert_eq!(a.body, n.as_bytes(), "{n}");
    }
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn symlinked_file_and_directory_are_skipped() {
    let d = tmp("symlink");
    let outside = tmp("symlink-outside");
    put(&outside.join("secret.txt"), b"secret");
    put(&d.join("index.html"), b"hi");
    symlink(outside.join("secret.txt"), d.join("link.txt")).unwrap();
    symlink(&outside, d.join("linkdir")).unwrap();
    let b = Bundle::load(&d, me()).unwrap();
    assert_eq!(names(&b), ["/index.html"]);
    fs::remove_dir_all(&d).unwrap();
    fs::remove_dir_all(&outside).unwrap();
}

#[test]
fn deeper_than_four_directories_is_skipped() {
    let d = tmp("depth");
    let four = d.join("a/b/c/d");
    mkdir(&d.join("a"));
    mkdir(&d.join("a/b"));
    mkdir(&d.join("a/b/c"));
    mkdir(&four);
    mkdir(&four.join("e"));
    put(&four.join("ok.js"), b"1");
    put(&four.join("e/deep.js"), b"2");
    let b = Bundle::load(&d, me()).unwrap();
    assert_eq!(names(&b), ["/a/b/c/d/ok.js"]);
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn group_writable_file_refuses_naming_it() {
    let d = tmp("gw");
    mkdir(&d.join("assets"));
    put(&d.join("index.html"), b"hi");
    let f = d.join("assets/app.js");
    put(&f, b"x");
    fs::set_permissions(&f, fs::Permissions::from_mode(0o664)).unwrap();
    let e = Bundle::load(&d, me()).unwrap_err();
    assert_eq!(e.path, f);
    assert!(e.to_string().contains("assets/app.js"), "{e}");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn other_uid_refuses_naming_the_top_directory() {
    let d = tmp("uid");
    put(&d.join("index.html"), b"hi");
    let e = Bundle::load(&d, me().wrapping_add(1)).unwrap_err();
    assert_eq!(e.path, d);
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn at_most_256_files() {
    let d = tmp("count");
    for i in 0..MAX_FILES {
        put(&d.join(format!("{i}.js")), b"x");
    }
    assert_eq!(Bundle::load(&d, me()).unwrap().files.len(), MAX_FILES);
    put(&d.join("one-more.js"), b"x");
    let e = Bundle::load(&d, me()).unwrap_err();
    assert!(e.reason.contains("256 files"), "{e}");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn at_most_16_mib_in_total() {
    let d = tmp("bytes");
    let half = (MAX_BYTES / 2) as usize;
    put(&d.join("a.png"), &vec![0; half]);
    put(&d.join("b.png"), &vec![0; half]);
    let b = Bundle::load(&d, me()).unwrap();
    assert_eq!(
        b.files.values().map(|a| a.body.len()).sum::<usize>(),
        MAX_BYTES as usize
    );
    put(&d.join("b.png"), &vec![0; half + 1]);
    let e = Bundle::load(&d, me()).unwrap_err();
    assert!(e.reason.contains("bytes in total"), "{e}");
    fs::remove_dir_all(&d).unwrap();
}

/// A bundle with the app page, one asset and one skipped file.
fn served(name: &str) -> (PathBuf, Bundle) {
    let d = tmp(name);
    mkdir(&d.join("assets"));
    put(&d.join("index.html"), b"<app>");
    put(&d.join("assets/app.js"), b"js");
    put(&d.join("assets/app.js.map"), b"skip");
    let b = Bundle::load(&d, me()).unwrap();
    (d, b)
}

#[test]
fn get_matches_exactly_and_ignores_the_query() {
    let (d, b) = served("get");
    for target in ["/", "/index.html", "/?codec=vp9", "/index.html?x=1"] {
        let r = b.get(&Method::GET, target);
        assert_eq!(r.status(), S::OK, "{target}");
        assert_eq!(r.headers()[CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(r.body(), b"<app>", "{target}");
    }
    let r = b.get(&Method::GET, "/assets/app.js");
    assert_eq!(r.status(), S::OK);
    assert_eq!(r.headers()[CONTENT_TYPE], "text/javascript; charset=utf-8");
    assert_eq!(r.body(), b"js");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn get_never_decodes_or_normalises() {
    let (d, b) = served("traversal");
    for target in [
        "/../x",
        "/%2e%2e/x",
        "//etc/passwd",
        "/assets/../index.html",
        "/assets/%2F..",
        "/assets/app.js.map",
        "/%69ndex.html",
        "/assets\\app.js",
        "/assets//app.js",
        "/assets/",
        "",
    ] {
        let r = b.get(&Method::GET, target);
        assert_eq!(r.status(), S::NOT_FOUND, "{target}");
        assert_ne!(r.body(), b"<app>", "{target}");
    }
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn head_has_no_body_and_other_methods_get_405() {
    let (d, b) = served("methods");
    let r = b.get(&Method::HEAD, "/");
    assert_eq!(r.status(), S::OK);
    assert_eq!(r.headers()[CONTENT_TYPE], "text/html; charset=utf-8");
    assert!(r.body().is_empty());
    assert_eq!(b.get(&Method::HEAD, "/nope").status(), S::NOT_FOUND);
    for m in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
        let r = b.get(&m, "/");
        assert_eq!(r.status(), S::METHOD_NOT_ALLOWED, "{m}");
        assert_eq!(r.headers()[ALLOW], "GET, HEAD", "{m}");
    }
    fs::remove_dir_all(&d).unwrap();
}

const SVG: &[u8] = b"<svg/>";

/// A PNG head with an `IHDR` of `w` by `h`, padded to a whole (if not decodable) file.
fn png(w: u32, h: u32) -> Vec<u8> {
    let mut b = PNG_HEAD.to_vec();
    b.extend(w.to_be_bytes());
    b.extend(h.to_be_bytes());
    b.extend([8, 6, 0, 0, 0, 0, 0, 0, 0]);
    b
}

/// A bundle with (`svg`) or without the default logo, and an empty logo directory, mode 0755, beside it.
fn branded(name: &str, svg: bool) -> (PathBuf, Bundle, PathBuf) {
    let d = tmp(&format!("brand-{name}"));
    if svg {
        mkdir(&d.join("branding"));
        put(&d.join("branding/logo.svg"), SVG);
    }
    let b = Bundle::load(&d, me()).unwrap();
    let logo_dir = tmp(&format!("brand-{name}-etc"));
    (d, b, logo_dir)
}

fn logo(b: &Bundle) -> Resp {
    b.get(&Method::GET, "/branding/logo")
}

fn assert_default(b: &Bundle, case: &str) {
    let r = logo(b);
    assert_eq!(r.status(), S::OK, "{case}");
    assert_eq!(r.headers()[CONTENT_TYPE], "image/svg+xml", "{case}");
    assert_eq!(r.body(), SVG, "{case}");
}

#[test]
fn no_operator_logo_serves_the_default() {
    let (d, mut b, e) = branded("default", true);
    b.brand(&e.join("logo.png"), me());
    assert_default(&b, "no file");
    fs::remove_dir_all(&d).unwrap();
    fs::remove_dir_all(&e).unwrap();
}

#[test]
fn a_valid_png_is_served_as_image_png() {
    let (d, mut b, e) = branded("png", true);
    let body = png(2048, 1);
    put(&e.join("logo.png"), &body);
    b.brand(&e.join("logo.png"), me());
    let r = logo(&b);
    assert_eq!(r.status(), S::OK);
    assert_eq!(r.headers()[CONTENT_TYPE], "image/png");
    assert_eq!(r.body(), &body);
    // Read once: a change after the start is never seen.
    put(&e.join("logo.png"), &png(1, 1));
    assert_eq!(logo(&b).body(), &body);
    fs::remove_dir_all(&d).unwrap();
    fs::remove_dir_all(&e).unwrap();
}

#[test]
fn a_refused_logo_serves_the_default() {
    type Spoil = fn(&Path, &Path) -> u32;
    let cases: [(&str, Spoil); 7] = [
        ("symlink", |e, f| {
            put(&e.join("real.png"), &png(1, 1));
            symlink(e.join("real.png"), f).unwrap();
            me()
        }),
        ("wrong uid", |_, f| {
            put(f, &png(1, 1));
            me().wrapping_add(1)
        }),
        ("group-writable file", |_, f| {
            put(f, &png(1, 1));
            fs::set_permissions(f, fs::Permissions::from_mode(0o664)).unwrap();
            me()
        }),
        ("group-writable directory", |e, f| {
            put(f, &png(1, 1));
            fs::set_permissions(e, fs::Permissions::from_mode(0o775)).unwrap();
            me()
        }),
        ("262145 bytes", |_, f| {
            let mut body = png(1, 1);
            body.resize(BRAND_MAX_BYTES as usize + 1, 0);
            put(f, &body);
            me()
        }),
        ("jpeg", |_, f| {
            put(f, b"\xff\xd8\xff\xe0\0\x10JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
            me()
        }),
        ("4096 wide", |_, f| {
            put(f, &png(4096, 1));
            me()
        }),
    ];
    for (i, (case, spoil)) in cases.into_iter().enumerate() {
        let (d, mut b, e) = branded(&format!("refused{i}"), true);
        let f = e.join("logo.png");
        let uid = spoil(&e, &f);
        b.brand(&f, uid);
        assert_default(&b, case);
        fs::remove_dir_all(&d).unwrap();
        fs::remove_dir_all(&e).unwrap();
    }
}

#[test]
fn neither_logo_is_404() {
    let (d, mut b, e) = branded("none", false);
    b.brand(&e.join("logo.png"), me());
    assert_eq!(logo(&b).status(), S::NOT_FOUND);
    fs::remove_dir_all(&d).unwrap();
    fs::remove_dir_all(&e).unwrap();
}
