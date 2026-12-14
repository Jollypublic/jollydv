//! Paths, links, install commands, the product's name, licence terms, retired names and code spans in the docs.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const DOCS: &[&str] = &[
    "README.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "docs/INSTALL.md",
    "docs/USER-GUIDE.md",
    "docs/ARCHITECTURE.md",
    "docs/branding.md",
    "docs/NAMING.md",
];

const PREFIXES: &[&str] = &[
    "/usr/lib/jdv",
    "/usr/bin/jdv",
    "/usr/share/jdv",
    "/usr/share/doc/jollydv",
    "/etc/default/jdvd",
    "/etc/pam.d/jdv",
    "/etc/jdv",
    "/var/lib/jdv",
    "/run/jdv",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

/// Append every UTF-8 file under `dir` to `out`.
fn read_tree(dir: &Path, out: &mut String) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            read_tree(&p, out);
        } else if let Ok(t) = fs::read_to_string(&p) {
            out.push_str(&t);
            out.push('\n');
        }
    }
}

/// The text of the package's sources: `crates/*/src/` and this crate's `deb/` and `data/`.
fn corpus(root: &Path) -> String {
    let mut out = String::new();
    if let Ok(entries) = fs::read_dir(root.join("crates")) {
        for e in entries.flatten() {
            read_tree(&e.path().join("src"), &mut out);
        }
    }
    for d in ["deb", "data"] {
        read_tree(&root.join("crates/jdv-platform-linux").join(d), &mut out);
    }
    out
}

fn is_path_char_before(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '/' | '.' | '-' | '_')
}

/// Absolute paths under `PREFIXES` on one line, once each and not after a path character: each cut at whitespace,
/// a quote, a backtick, `)` or `,`, then stripped of a trailing `/`, `.` or `:`; a placeholder (`<`, `*`) is skipped.
fn paths_in_line(line: &str) -> Vec<String> {
    let mut found = Vec::new();
    for prefix in PREFIXES {
        for (at, _) in line.match_indices(prefix) {
            if line[..at]
                .chars()
                .next_back()
                .is_some_and(is_path_char_before)
            {
                continue;
            }
            let rest = &line[at..];
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '`' | '"' | '\'' | ')' | ','))
                .unwrap_or(rest.len());
            let token = rest[..end].trim_end_matches(['/', '.', ':']);
            if token.contains('<') || token.contains('*') {
                continue;
            }
            if token.len() >= prefix.len() && !found.iter().any(|f| f == token) {
                found.push(token.to_string());
            }
        }
    }
    found
}

/// `(line, path)` for each path of `text` not found in `corpus`.
fn check_paths(text: &str, corpus: &str) -> Vec<(usize, String)> {
    let mut bad = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for p in paths_in_line(line) {
            if !corpus.contains(&p) {
                bad.push((i + 1, p));
            }
        }
    }
    bad
}

/// Link targets on one line: `](target)` and `href="target"`.
fn targets_in_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (marker, close) in [("](", ')'), ("href=\"", '"'), ("href='", '\'')] {
        let mut rest = line;
        while let Some(a) = rest.find(marker) {
            rest = &rest[a + marker.len()..];
            let Some(b) = rest.find(close) else { break };
            let t = rest[..b].split_whitespace().next().unwrap_or("");
            out.push(t.to_string());
            rest = &rest[b..];
        }
    }
    out
}

/// `(line, target)` for each relative link of `text` whose file is missing, a file of the docs set included.
fn check_links(text: &str, dir: &Path) -> Vec<(usize, String)> {
    relative_links(text, dir)
        .into_iter()
        .filter(|(_, _, full)| !full.exists())
        .map(|(line, file, _)| (line, file))
        .collect()
}

/// `(line, target, resolved path)` for each relative link of `text`, `#fragment` cut, resolved against `dir`.
fn relative_links(text: &str, dir: &Path) -> Vec<(usize, String, PathBuf)> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for t in targets_in_line(line) {
            if t.is_empty()
                || t.starts_with('#')
                || t.starts_with("http:")
                || t.starts_with("https:")
                || t.starts_with("mailto:")
            {
                continue;
            }
            let file = t.split('#').next().unwrap_or("");
            if file.is_empty() {
                continue;
            }
            let mut full = PathBuf::new();
            for c in dir.join(file).components() {
                match c {
                    std::path::Component::ParentDir => {
                        full.pop();
                    }
                    std::path::Component::CurDir => {}
                    c => full.push(c),
                }
            }
            out.push((i + 1, file.to_string(), full));
        }
    }
    out
}

/// The text of the docs-set file `doc`, or the failure naming it when it is missing or unreadable.
fn read_doc(root: &Path, doc: &str) -> Result<String, String> {
    fs::read_to_string(root.join(doc)).map_err(|e| format!("{doc}: missing or unreadable ({e})"))
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("jdv-docs-content-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn fixture_paths_known_and_unknown() {
    let corpus = "ExecStart=/usr/lib/jdv/jdvd\n";
    let text = "Run `/usr/lib/jdv/jdvd`.\nSee /usr/share/jdv/nothing.txt, or /etc/jdv/<x> and /run/jdv/*.\n";
    let bad = check_paths(text, corpus);
    assert_eq!(bad, vec![(2, "/usr/share/jdv/nothing.txt".to_string())]);
}

#[test]
fn fixture_links() {
    let d = temp_dir("links");
    fs::write(d.join("good.md"), "x").unwrap();
    let text = "[a](good.md) [b](missing.md) [c](good.md#frag) [d](#top)\n\
                [e](https://example.org/x) <a href=\"gone.html\">g</a> [f](mailto:a@b)\n\
                [g](later.md)\n";
    let bad = check_links(text, &d);
    assert_eq!(
        bad,
        vec![
            (1, "missing.md".to_string()),
            (2, "gone.html".to_string()),
            (3, "later.md".to_string())
        ]
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn fixture_missing_document_fails() {
    let d = temp_dir("missing-doc");
    fs::write(d.join("README.md"), "x").unwrap();
    assert_eq!(read_doc(&d, "README.md").unwrap(), "x");
    let err = read_doc(&d, "docs/INSTALL.md").unwrap_err();
    assert!(err.starts_with("docs/INSTALL.md: missing"), "{err}");
    // a link to a missing file of the set fails like any other
    let bad = check_links("[i](docs/INSTALL.md)\n", &d);
    assert_eq!(bad, vec![(1, "docs/INSTALL.md".to_string())]);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn docs_paths_exist_in_package() {
    let root = root();
    let corpus = corpus(&root);
    let mut failures = Vec::new();
    for doc in DOCS {
        let text = match read_doc(&root, doc) {
            Ok(t) => t,
            Err(e) => {
                failures.push(e);
                continue;
            }
        };
        for (line, p) in check_paths(&text, &corpus) {
            failures.push(format!("{doc}:{line}: {p}"));
        }
    }
    assert!(
        failures.is_empty(),
        "paths not in the package:\n{}",
        failures.join("\n")
    );
}

#[test]
fn docs_links_resolve() {
    let root = root();
    let mut failures = Vec::new();
    for doc in DOCS {
        let path = root.join(doc);
        let text = match read_doc(&root, doc) {
            Ok(t) => t,
            Err(e) => {
                failures.push(e);
                continue;
            }
        };
        let dir = path.parent().unwrap();
        for (line, t) in check_links(&text, dir) {
            failures.push(format!("{doc}:{line}: {t}"));
        }
    }
    assert!(
        failures.is_empty(),
        "broken links:\n{}",
        failures.join("\n")
    );
}

// ---- the install guide refreshes the package lists first ----

/// What a guide gets wrong about the install order: the first message, or `Ok`.
fn install_order(text: &str) -> Result<(), String> {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let install = lines
        .iter()
        .position(|l| l.starts_with("sudo apt install ./jollydv_"))
        .ok_or("no line starting `sudo apt install ./jollydv_`")?;
    if !lines[..install].contains(&"sudo apt update") {
        return Err("no line `sudo apt update` before the install".to_string());
    }
    if !lines.contains(&"sudo add-apt-repository universe") {
        return Err("no line `sudo add-apt-repository universe`".to_string());
    }
    if !text.contains("universe") {
        return Err("no mention of the universe component".to_string());
    }
    Ok(())
}

#[test]
fn fixture_install_order() {
    let ok = "sudo apt update\nsudo apt install ./jollydv_1_amd64.deb\n\nuniverse:\nsudo add-apt-repository universe\n";
    assert_eq!(install_order(ok), Ok(()));
    let only = "sudo apt install ./jollydv_1_amd64.deb\nsudo add-apt-repository universe\n";
    assert!(install_order(only).unwrap_err().contains("apt update"));
    let after = "sudo apt install ./jollydv_1_amd64.deb\nsudo apt update\nsudo add-apt-repository universe\n";
    assert!(
        install_order(after)
            .unwrap_err()
            .contains("before the install")
    );
    let no_universe = "sudo apt update\nsudo apt install ./jollydv_1_amd64.deb\n";
    assert!(
        install_order(no_universe)
            .unwrap_err()
            .contains("add-apt-repository")
    );
    let no_mention = "sudo apt update\nsudo apt install ./jollydv_1_amd64.deb\n";
    assert!(install_order(no_mention).is_err());
}

#[test]
fn install_guide_updates_package_lists_first() {
    let text = read_doc(&root(), "docs/INSTALL.md").unwrap();
    if let Err(e) = install_order(&text) {
        panic!("docs/INSTALL.md: {e}");
    }
}

/// `line` without its code spans (text between backticks).
fn without_code_spans(line: &str) -> String {
    let mut out = String::new();
    for (i, part) in line.split('`').enumerate() {
        if i % 2 == 0 {
            out.push_str(part);
        } else {
            out.push(' ');
        }
    }
    out
}

/// `(line, what)` for the old name in prose: the word JDV (not before `_`) and "Jolly Desktop Viewer",
/// outside code spans and fenced blocks.
fn check_old_name(text: &str) -> Vec<(usize, &'static str)> {
    let mut bad = Vec::new();
    let mut fenced = false;
    for (i, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        let prose = without_code_spans(line);
        if prose.contains("Jolly Desktop Viewer") {
            bad.push((i + 1, "Jolly Desktop Viewer"));
        }
        let b = prose.as_bytes();
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        if prose
            .match_indices("JDV")
            .any(|(at, _)| (at == 0 || !word(b[at - 1])) && b.get(at + 3).is_none_or(|&c| !word(c)))
        {
            bad.push((i + 1, "JDV"));
        }
    }
    bad
}

#[test]
fn fixture_old_name() {
    let text = "The JDV viewer\nuse `JDV` here\n```\nJDV in a block\n```\nJDV_HOME and Jolly Desktop Viewer\n";
    assert_eq!(
        check_old_name(text),
        vec![(1, "JDV"), (6, "Jolly Desktop Viewer")]
    );
}

/// The old name fails in the docs set and `spec/`.
#[test]
fn docs_use_jollydv() {
    let root = root();
    let mut found = Vec::new();
    for doc in DOCS.iter().chain(&["docs/PROVENANCE.md"]) {
        match read_doc(&root, doc) {
            Ok(text) => {
                for (line, w) in check_old_name(&text) {
                    found.push((Mode::Fail, format!("{doc}:{line}: {w}")));
                }
            }
            Err(e) => found.push((Mode::Fail, e)),
        }
    }
    for (path, text) in &tree(&root) {
        if path.starts_with("spec/") && path.ends_with(".md") {
            let lines = check_old_name(text).into_iter();
            found.extend(lines.map(|(line, w)| (Mode::Fail, format!("{path}:{line}: {w}"))));
        }
    }
    settle("the old name", &found).unwrap();
}

// ---- the guide names `jollydv`, and the upgrade section ----

/// Install-line tokens naming a `jdv` file that isn't the transitional `_all.deb`.
fn stray_jdv_files(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for tok in line.split_whitespace() {
            if tok.starts_with("./jdv_") && !tok.ends_with("_all.deb") {
                out.push((i + 1, tok.to_string()));
            }
        }
    }
    out
}

#[test]
fn fixture_stray_jdv_files() {
    assert!(stray_jdv_files("sudo apt install ./jdv_1_all.deb").is_empty());
    assert!(stray_jdv_files("sudo apt install ./jollydv_1_amd64.deb").is_empty());
    let bad = "sudo apt install --no-install-recommends ./jdv_1_amd64.deb";
    assert_eq!(stray_jdv_files(bad).len(), 1);
}

/// README's and INSTALL's install lines name jollydv's package, never `./jdv_<version>_amd64.deb`.
#[test]
fn docs_install_lines_name_jollydv() {
    let root = root();
    for doc in ["README.md", "docs/INSTALL.md"] {
        let text = read_doc(&root, doc).unwrap();
        let bad = stray_jdv_files(&text);
        assert!(bad.is_empty(), "{doc}: install lines naming jdv: {bad:?}");
        assert!(
            text.contains("sudo apt install ./jollydv_"),
            "{doc}: no jollydv install line"
        );
    }
}

/// The new section's text, up to the next `## ` heading.
fn upgrade_section(text: &str) -> Result<&str, String> {
    let head = "## Upgrading from the `jdv` package";
    let at = text.find(head).ok_or("no section for the jdv package")?;
    let rest = &text[at + head.len()..];
    Ok(rest.split("\n## ").next().unwrap_or(rest))
}

#[test]
fn fixture_upgrade_section() {
    assert!(upgrade_section("## Other\nx").is_err());
    let s = upgrade_section("## Upgrading from the `jdv` package\nbody\n## Next\nz").unwrap();
    assert!(s.contains("body") && !s.contains('z'));
}

#[test]
fn install_guide_has_upgrade_section() {
    let text = read_doc(&root(), "docs/INSTALL.md").unwrap();
    let s = upgrade_section(&text).unwrap();
    let first = s
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("sudo "))
        .expect("no command in the section");
    assert!(
        first.starts_with("sudo apt install ./jollydv_")
            && first.contains("./jdv_")
            && first.contains("_all.deb"),
        "first command: {first}"
    );
    for want in [
        "/etc/default/jdvd",
        "/etc/pam.d/jdv",
        "certificate",
        "OpenH264",
        "sudo apt remove jdv",
        "apt purge jdv",
        "keep your version",
    ] {
        assert!(s.contains(want), "section lacks `{want}`");
    }
}

#[test]
fn install_guide_names_jollydv_everywhere() {
    let text = read_doc(&root(), "docs/INSTALL.md").unwrap();
    for want in [
        "dpkg-reconfigure jollydv",
        "apt remove jollydv",
        "/usr/share/doc/jollydv/copyright",
        "apt purge jollydv",
    ] {
        assert!(text.contains(want), "INSTALL lacks `{want}`");
    }
}

// ---- the docs say Apache-2.0 ----

/// `(line, what)` for each retired licence term in `text`, and the retired copyright line's "JollyDV contributors"
/// (the holder is now "the JollyDV authors"). Bare `AGPL` is not probed: CONTRIBUTING's rule names it.
fn check_old_licence(text: &str) -> Vec<(usize, &'static str)> {
    const OLD: [&str; 5] = [
        "AGPL-3.0",
        "Affero",
        "GPL-3",
        "JollyDV contributors",
        "Corresponding Source",
    ];
    let mut bad = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for w in OLD {
            if line.contains(w) {
                bad.push((i + 1, w));
            }
        }
    }
    bad
}

#[test]
fn fixture_old_licence() {
    let text = "fine\nunder the AGPL-3.0-or-later\nNo GPL, AGPL or LGPL code\nJollyDV contributors, GPL-3\n";
    assert_eq!(
        check_old_licence(text),
        vec![
            (2, "AGPL-3.0"),
            (2, "GPL-3"),
            (4, "GPL-3"),
            (4, "JollyDV contributors")
        ]
    );
}

#[test]
fn docs_say_apache() {
    let root = root();
    let mut failures = Vec::new();
    for doc in &DOCS[..6] {
        match read_doc(&root, doc) {
            Ok(text) => {
                for (line, w) in check_old_licence(&text) {
                    failures.push(format!("{doc}:{line}: {w}"));
                }
            }
            Err(e) => failures.push(e),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn readme_holds_copyright_and_notice() {
    let text = read_doc(&root(), "README.md").unwrap();
    assert!(text.contains("Copyright (C) 2026 the JollyDV authors"));
    assert!(text.contains("](NOTICE)"), "README does not link NOTICE");
}

// ---- shared by the old-name check, the retired names and the code spans ----

/// Whether a finding fails the test or is only reported.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Fail,
    Report,
}

/// Writes report-only findings to stderr, past the harness's capture, for the log; the failing ones are the error.
fn settle(what: &str, found: &[(Mode, String)]) -> Result<(), String> {
    let (mut fail, mut log) = (String::new(), std::io::stderr());
    for (mode, f) in found {
        match mode {
            Mode::Report => writeln!(log, "{what} (report-only): {f}").unwrap(),
            Mode::Fail => fail += &format!("\n{f}"),
        }
    }
    let err = format!("{what}:{fail}");
    if fail.is_empty() { Ok(()) } else { Err(err) }
}

/// Every UTF-8 file of the repository by relative path, without build output, `node_modules` and dot-entries.
type Tree = BTreeMap<String, String>;

fn tree(root: &Path) -> Tree {
    fn walk(root: &Path, dir: &Path, out: &mut Tree) {
        for e in fs::read_dir(dir).into_iter().flatten().flatten() {
            let (p, name) = (e.path(), e.file_name().to_string_lossy().into_owned());
            let skip = matches!(name.as_str(), "target" | "node_modules" | "dist");
            if skip || name.starts_with('.') {
                continue;
            }
            if p.is_dir() {
                walk(root, &p, out);
            } else if let Ok(t) = fs::read_to_string(&p) {
                let rel = p.strip_prefix(root).unwrap().to_string_lossy();
                out.insert(rel.replace('\\', "/"), t);
            }
        }
    }
    let mut out = Tree::new();
    walk(root, root, &mut out);
    out
}

/// The text with the last column of `docs/NAMING.md`'s glossary, "Replaces", emptied: it holds retired names.
fn readable(path: &str, text: &str) -> String {
    let mut out = String::new();
    let mut glossary = false;
    for line in text.lines() {
        if line.starts_with("## ") {
            glossary = path == "docs/NAMING.md" && line == "## Glossary";
        }
        let row = glossary && line.starts_with('|');
        let cells = line.trim_end().strip_suffix('|').filter(|_| row);
        let at = cells.and_then(|r| r.rfind('|'));
        out.push_str(at.map_or(line, |at| &line[..=at]));
        out.push('\n');
    }
    out
}

const IDENT: fn(char) -> bool = |c| c.is_alphanumeric() || c == '_';

// ---- retired names ----

/// How a retired term is matched, so that a common word or an identifier outside the renames is not a hit.
#[derive(Clone, Copy)]
enum Form {
    Exact,     // as written
    AnyCase,   // in any case
    Word,      // no letter, digit or `_` on either side
    TypeConst, // `TYPE_`, capitals and `_`, then `: u16 = 0x`: a local copy of a message type's number
    UrlPath,   // no letter, `_` or `/` before it, and no letter, digit, `_` or `-` after it
    Flag,      // no letter, digit, `_` or `-` after it
}

type Scope = fn(&str) -> bool;
const ANY: Scope = |_| true;
const CRATE_SRC: Scope = |p| p.starts_with("crates/") && p.split('/').nth(2) == Some("src");
const VECTORS: Scope = |p| p.starts_with("crates/jdv-proto/tests/vectors/") && p.ends_with(".json");
const PROTO_SRC: Scope = |p| p.starts_with("crates/jdv-proto/src/");
const LOCAL: Scope = |p| {
    p == "crates/jdv-proto/src/local.rs"
        || p.ends_with("/local_channel.rs")
        || p.ends_with("/local_channel/tests.rs")
};

/// The retired names, `|` between them, with their form, the files they are looked for in, and whether a hit fails.
/// The wire names (keys, quoted strings, `/login`, the clipboard messages) stay until the protocol's rename, and are
/// only reported until then.
const RETIRED: &[(&str, Form, Scope, Mode)] = &[
    ("TYPE_", Form::TypeConst, ANY, Mode::Fail),
    (
        "as ctl|jdv_transport::Session",
        Form::Exact,
        ANY,
        Mode::Fail,
    ),
    ("spike", Form::AnyCase, ANY, Mode::Fail),
    (
        "pub struct Win32|pub struct Fake",
        Form::Word,
        CRATE_SRC,
        Mode::Fail,
    ),
    (
        "clip_bridge|clip_gate|clip_text",
        Form::Word,
        ANY,
        Mode::Fail,
    ),
    ("win_selftest_clip", Form::Word, ANY, Mode::Fail),
    ("expires_ms|max_res", Form::Word, ANY, Mode::Report),
    (
        "clip_offer|clip_request|clip_data",
        Form::Word,
        ANY,
        Mode::Report,
    ),
    (
        "RESERVED_TYPES|retry_s|jdv unlock",
        Form::Word,
        ANY,
        Mode::Report,
    ),
    ("/login", Form::UrlPath, ANY, Mode::Report),
    ("--idle-timeout", Form::Flag, ANY, Mode::Report),
    (
        r#""monitor":|"session":|"proto":"#,
        Form::Exact,
        VECTORS,
        Mode::Report,
    ),
    (
        r#""logout"|"clock"|"unlock""#,
        Form::Exact,
        PROTO_SRC,
        Mode::Report,
    ),
    (
        r#""ack"|"keyframe_request""#,
        Form::Exact,
        LOCAL,
        Mode::Report,
    ),
];

/// The marker, in a comment with its reason, on a line that must still spell a retired name.
const MARKER: &str = "retired-name-kept:";

/// Whether `line` holds `term` in `form`.
fn holds(line: &str, term: &str, form: Form) -> bool {
    if let Form::AnyCase = form {
        return line.to_lowercase().contains(term);
    }
    line.match_indices(term).any(|(at, _)| {
        let rest = &line[at + term.len()..];
        let tail = rest.trim_start_matches(|c: char| c.is_ascii_uppercase() || c == '_');
        let before = line[..at].chars().next_back();
        let ends = |f: fn(char) -> bool| !rest.chars().next().is_some_and(f);
        let flag = |c: char| IDENT(c) || c == '-';
        let url = |c: char| c.is_alphabetic() || c == '_' || c == '/';
        match form {
            Form::Exact | Form::AnyCase => true,
            Form::Word => !before.is_some_and(IDENT) && ends(IDENT),
            Form::TypeConst => tail.len() < rest.len() && tail.starts_with(": u16 = 0x"),
            Form::UrlPath => !before.is_some_and(url) && ends(flag),
            Form::Flag => ends(flag),
        }
    })
}

/// The retired names that `line` of the file at `path` holds, each with its mode.
fn retired_in(path: &str, line: &str) -> Vec<(Mode, &'static str)> {
    let rows = RETIRED.iter().filter(|r| (r.2)(path));
    let terms = rows.flat_map(|&(t, f, _, m)| t.split('|').map(move |t| (t, f, m)));
    let hits = terms.filter(|&(t, f, _)| holds(line, t, f));
    hits.map(|(t, _, m)| (m, t)).collect()
}

/// Each hit is found in its term's mode; a marker covers its own line, or the next if it is alone in a comment, and
/// fails on no hit.
fn retired(path: &str, text: &str) -> Vec<(Mode, String)> {
    let text = readable(path, text);
    let lines: Vec<&str> = text.lines().collect();
    let mut covered = vec![false; lines.len() + 1];
    let mut out = Vec::new();
    for (i, l) in lines.iter().enumerate().filter(|(_, l)| l.contains(MARKER)) {
        let t = l.trim_start();
        let at = i + usize::from(["//", "#", "<!--", "/*"].iter().any(|c| t.starts_with(c)));
        let stale = format!("{path}:{}: a marker that covers no hit", i + 1);
        match lines.get(at).filter(|l| !retired_in(path, l).is_empty()) {
            Some(_) => covered[at] = true,
            None => out.push((Mode::Fail, stale)),
        }
    }
    for (i, l) in lines.iter().enumerate().filter(|(i, _)| !covered[*i]) {
        let hits = retired_in(path, l).into_iter();
        out.extend(hits.map(|(m, t)| (m, format!("{path}:{}: {t}", i + 1))));
    }
    out
}

/// A case a line: the term, a path, a line that is a hit there, a near miss, and the near miss's path if not the same.
const RETIRED_CASES: &str = r#"TYPE_ | crates/a/src/a.rs | const TYPE_HELLO: u16 = 0x0001; | const TYPE_X: u8 = 1;
as ctl | web/a.ts | use jdv_proto::control::{self as ctl}; | use x as control;
jdv_transport::Session | docs/a.md | `jdv_transport::Session` | jdv_transport::Conn
spike | spec/a.md | the /Spike.html page | a spoke
pub struct Win32 | crates/a/src/a.rs | pub struct Win32; | pub struct Win32Seam;
pub struct Fake | crates/a/src/a.rs | pub struct Fake<T>(T); | pub(crate) struct Fake;
pub struct Fake | crates/a/src/a.rs | pub struct Fake; | pub struct Fake; | crates/a/tests/a.rs
clip_bridge | crates/a/src/a.rs | mod clip_bridge; | clip_bridges
clip_gate | docs/a.md | `clip_gate.rs` | clip_gates.rs
clip_text | crates/a/src/a.rs | clip_text::read() | clip_texture
win_selftest_clip | docs/a.md | win_selftest_clip.rs | win_selftest_clipboard.rs
expires_ms | web/a.ts | m.expires_ms | expires_ms2
max_res | web/a.ts | max_res: [1, 2] | max_reset
clip_offer | web/a.ts | 'clip_offer' | clip_offers
clip_request | web/a.ts | clip_request() | on_clip_request
clip_data | web/a.ts | clip_data | clip_database
RESERVED_TYPES | crates/a/src/a.rs | RESERVED_TYPES.len() | IS_RESERVED_TYPES
retry_s | web/a.ts | retry_s = 5 | retry_secs
jdv unlock | docs/a.md | sudo jdv unlock alice | jdv unlocked
/login | docs/a.md | POST /login. | /etc/login.defs
/login | web/a.ts | fetch("/login") | /usr/bin/loginctl
/login | docs/a.md | https://host:8443/login | /login-page
--idle-timeout | docs/a.md | --idle-timeout 30 | --idle-timeout-s
"monitor": | crates/jdv-proto/tests/vectors/a.json | {"monitor": 1} | {"monitor_id": 1}
"session": | crates/jdv-proto/tests/vectors/a.json | "session":{ | "session"
"proto": | crates/jdv-proto/tests/vectors/a.json | "proto":1 | "proto": 1 | docs/a.md
"logout" | crates/jdv-proto/src/a.rs | "logout" => | "logout_all"
"clock" | crates/jdv-proto/src/a.rs | e(1, "clock") | "clock_sync"
"unlock" | crates/jdv-proto/src/a.rs | op: "unlock" | "unlocked"
"ack" | crates/jdv-proto/src/local_channel.rs | "ack" | "frame_ack"
"keyframe_request" | crates/jdv-proto/src/local.rs | "keyframe_request" | "keyframe_request" | web/a.ts"#;

#[test]
fn fixture_retired_names() {
    let cases = format!("\n{RETIRED_CASES}");
    let terms = RETIRED
        .iter()
        .flat_map(|r| r.0.split('|').map(|t| (t, r.3)));
    for (t, _) in terms.clone() {
        assert!(cases.contains(&format!("\n{t} | ")), "no case for {t}");
    }
    for c in RETIRED_CASES.lines() {
        let c: Vec<&str> = c.split(" | ").collect();
        let (term, path, hit) = (c[0], c[1], c[2]);
        let mode = terms.clone().find(|&(t, _)| t == term).unwrap().1;
        let want = [(mode, format!("{path}:1: {term}"))];
        assert_eq!(retired(path, hit), want);
        // a failing term's hit fails the test; a wire name's is only reported
        let fails = settle("fixture", &want).is_err();
        assert_eq!(fails, mode == Mode::Fail, "{term}");
        assert_eq!(retired(c.get(4).unwrap_or(&path), c[3]), [], "{c:?}");
        let marked = format!("{hit} // {MARKER} kept\n  // {MARKER} next\n{hit}");
        assert_eq!(retired(path, &marked), [], "{marked}");
    }
    // a marker that covers no hit fails, in every mode; it covers one line only
    let text = "a // retired-name-kept: x\n# retired-name-kept: y\nb\n/login // retired-name-kept: z\n/login\n";
    let found = retired("docs/a.md", text);
    let s = "a marker that covers no hit";
    let want = format!("fixture:\ndocs/a.md:1: {s}\ndocs/a.md:2: {s}");
    assert_eq!(settle("fixture", &found), Err(want));
    assert_eq!(found[2], (Mode::Report, "docs/a.md:5: /login".to_string()));
    // report-only: a wire name's hits alone pass, and any other term's fails
    let hits = retired("docs/a.md", "/login\nmax_res\n");
    assert_eq!((hits.len(), settle("fixture", &hits)), (2, Ok(())));
    let hits = retired("docs/a.md", "/login\nspike\n");
    assert_eq!(
        settle("fixture", &hits),
        Err("fixture:\ndocs/a.md:2: spike".into())
    );
    // the glossary's "Replaces" column is not read
    let naming = "## Glossary\n| sign-in | `/login`, spike |\n";
    assert_eq!(retired("docs/NAMING.md", naming), []);
    assert_eq!(retired("docs/OTHER.md", naming).len(), 2);
}

#[test]
fn retired_names() {
    let mut found = Vec::new();
    for (path, text) in &tree(&root()) {
        let top = path.split('/').next();
        let read = matches!(top, Some("crates" | "web" | "spec" | "docs"));
        if read && path != "crates/jdv-platform-linux/tests/docs_content.rs" {
            found.extend(retired(path, text));
        }
    }
    settle("retired names", &found).unwrap();
}

// ---- code spans ----

/// The docs set and `spec/`, but not CHANGELOG (its releases' names) or THIRD_PARTY (upstream's). NAMING and the
/// two protocol specs name items that later changes add, so for now they are only reported.
fn span_mode(path: &str) -> Option<Mode> {
    let read = path.ends_with(".md") && (path.starts_with("docs/") || path.starts_with("spec/"));
    match path {
        "docs/NAMING.md" | "spec/protocol.md" | "spec/local-channel.md" => Some(Mode::Report),
        "README.md" | "CONTRIBUTING.md" => Some(Mode::Fail),
        "docs/THIRD_PARTY.md" => None,
        _ => read.then_some(Mode::Fail),
    }
}

/// The workspace crate's `src/`, by its package name with `-` as `_`.
fn crate_src(tree: &Tree, name: &str) -> Option<String> {
    tree.iter().find_map(|(p, t)| {
        let dir = p.strip_prefix("crates/")?.strip_suffix("/Cargo.toml")?;
        let line = t.lines().find(|l| l.starts_with("name = "))?;
        let n = line["name = ".len()..].trim_matches('"').replace('-', "_");
        (n == name).then(|| format!("crates/{dir}/src"))
    })
}

/// Whether one of `files` declares `name` as one of `kinds` (space-separated), or re-exports it.
fn declares(tree: &Tree, files: &[String], kinds: &str, name: &str) -> bool {
    let decl: Vec<String> = kinds.split(' ').map(|k| format!("{k} {name}")).collect();
    files.iter().flat_map(|f| tree[f].lines()).any(|l| {
        decl.iter().any(|d| holds(l, d, Form::Word))
            || (l.trim_start().starts_with("pub use") && holds(l, name, Form::Word))
    })
}

/// Whether the code-formatted word `w` resolves, or `None` when it is neither a `.rs` or `.ts` file name nor a Rust
/// path that starts with a workspace crate. A file resolves when a file's path ends with it at a `/`; a Rust path
/// when each module is one of the crate's and the item after them, if any, is declared there.
fn resolves(tree: &Tree, w: &str) -> Option<bool> {
    let w = w.trim_start_matches('(');
    let w = w.trim_end_matches(['.', ',', ';', ':', ')']);
    if w.ends_with(".rs") || w.ends_with(".ts") {
        let w = w.trim_start_matches("./");
        let found = tree.keys().any(|p| p == w || p.ends_with(&format!("/{w}")));
        return (!w.contains(['<', '>', '*', '{', '$'])).then_some(found);
    }
    let path = w.split(['<', '(', '{', '[', '!']).next()?;
    let path = path.trim_end_matches(':');
    let mut segments = path.split("::");
    let mut dir = crate_src(tree, segments.next()?).filter(|_| path.contains("::"))?;
    let roots = [format!("{dir}/lib.rs"), format!("{dir}/main.rs")];
    let mut files: Vec<String> = roots.into_iter().filter(|f| tree.contains_key(f)).collect();
    for s in segments {
        let module = [format!("{dir}/{s}.rs"), format!("{dir}/{s}/mod.rs")];
        dir = format!("{dir}/{s}");
        if let Some(f) = module.into_iter().find(|f| tree.contains_key(f)) {
            files = vec![f];
        } else if !declares(tree, &files, "mod", s) {
            let kinds = "fn struct enum trait type const static mod union macro_rules!";
            return Some(declares(tree, &files, kinds, s));
        }
    }
    Some(true)
}

/// Each word of a code span, outside fenced blocks, that does not resolve.
fn span_findings(tree: &Tree, path: &str, text: &str) -> Vec<(Mode, String)> {
    let Some(mode) = span_mode(path) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut fenced = false;
    for (i, line) in readable(path, text).lines().enumerate() {
        fenced ^= line.trim_start().starts_with("```");
        let spans = line.split('`').skip(1).step_by(2).filter(|_| !fenced);
        for w in spans.flat_map(str::split_whitespace) {
            if resolves(tree, w) == Some(false) {
                found.push((mode, format!("{path}:{}: {w}", i + 1)));
            }
        }
    }
    found
}

#[test]
fn fixture_code_spans() {
    let files = r#"crates/jdv-proto/Cargo.toml | [package]\nname = "jdv-proto"
crates/jdv-proto/src/lib.rs | pub mod local;\npub struct Header;\nmod inline {\n    pub fn f() {}\n}
crates/jdv-proto/src/local.rs | pub enum Request { Unlock }
crates/jdvd/src/win/pnp.rs | "#;
    let mut tree = Tree::new();
    for (p, t) in files.lines().filter_map(|l| l.split_once(" | ")) {
        tree.insert(p.to_string(), t.replace("\\n", "\n"));
    }
    let good = "`src/win/pnp.rs` and `pnp.rs`, `jdv_proto::local::Request::Unlock`, `jdv_proto::Header<T>`,\n\
                `jdv_proto::inline::f()` `jdv_proto::local` `io::copy` `jdv::auth` `<file>.rs` `INetFwRules::Add`\n\
                ```\n`nope.rs`\n```\n";
    assert_eq!(span_findings(&tree, "docs/A.md", good), []);
    let bad = "`in/pnp.rs`, `nope.ts`\n`jdv_proto::gone::X` and `jdv_proto::local::Gone`\n";
    let found = span_findings(&tree, "docs/A.md", bad);
    let want = "fixture:\ndocs/A.md:1: in/pnp.rs\ndocs/A.md:1: nope.ts\ndocs/A.md:2: jdv_proto::gone::X\n\
                docs/A.md:2: jdv_proto::local::Gone";
    assert_eq!(settle("fixture", &found), Err(want.to_string()));
    // report-only in NAMING and the protocol specs; not read in CHANGELOG, THIRD_PARTY or "Replaces"
    for path in "docs/NAMING.md spec/protocol.md spec/local-channel.md".split(' ') {
        assert_eq!(settle("fixture", &span_findings(&tree, path, bad)), Ok(()));
    }
    assert_eq!(span_findings(&tree, "CHANGELOG.md", bad), []);
    assert_eq!(span_findings(&tree, "docs/THIRD_PARTY.md", bad), []);
    let naming = "## Glossary\n| a | `jdv_proto::gone` | `nope.rs` |\n";
    assert_eq!(span_findings(&tree, "docs/NAMING.md", naming).len(), 1);
}

#[test]
fn code_spans_resolve() {
    let tree = tree(&root());
    let mut found = Vec::new();
    for (path, text) in &tree {
        found.extend(span_findings(&tree, path, text));
    }
    settle("code spans", &found).unwrap();
}
