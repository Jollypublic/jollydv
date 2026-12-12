//! Paths, links, install commands, the product's name and licence terms in the docs set.
#![cfg(unix)]

use std::fs;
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

#[test]
fn docs_use_jollydv() {
    let root = root();
    let mut failures = Vec::new();
    for doc in DOCS.iter().chain(&["docs/PROVENANCE.md"]) {
        match read_doc(&root, doc) {
            Ok(text) => {
                for (line, w) in check_old_name(&text) {
                    failures.push(format!("{doc}:{line}: {w}"));
                }
            }
            Err(e) => failures.push(e),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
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
