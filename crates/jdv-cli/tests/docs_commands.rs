//! Every `jdv` command shown in the docs set must parse with jdv-cli.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;

const DOCS: &[&str] = &[
    "README.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "docs/INSTALL.md",
    "docs/USER-GUIDE.md",
    "docs/ARCHITECTURE.md",
    "docs/branding.md",
];

/// Reduce one code snippet to the words of a `jdv` command, or `None` if it is not one.
fn command_words(snippet: &str) -> Option<Vec<String>> {
    let mut s = snippet.trim();
    if let Some(i) = s.find(" #") {
        s = &s[..i];
    }
    let mut end = s.len();
    for sep in [" | ", " && ", " || ", ";", " > ", " 2>"] {
        if let Some(i) = s.find(sep) {
            end = end.min(i);
        }
    }
    let mut s = s[..end].trim();
    if let Some(r) = s.strip_prefix("$ ") {
        s = r.trim_start();
    }
    if let Some(r) = s.strip_prefix("sudo ") {
        s = r.trim_start();
    }
    // Replace <...> placeholders with a sample id.
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find('<') {
        match rest[a..].find('>') {
            Some(b) => {
                out.push_str(&rest[..a]);
                out.push_str("s1");
                rest = &rest[a + b + 1..];
            }
            None => break,
        }
    }
    out.push_str(rest);
    let words: Vec<String> = out.split_whitespace().map(str::to_string).collect();
    (words.first().map(String::as_str) == Some("jdv")).then_some(words)
}

/// All `jdv` commands in a document: `(line, words)`.
fn extract(text: &str) -> Vec<(usize, Vec<String>)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    let mut in_fence = false;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let start = i + 1;
        i += 1;
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            let mut joined = line.to_string();
            while joined.trim_end().ends_with('\\') && i < lines.len() {
                let t = joined.trim_end();
                joined = format!("{} {}", &t[..t.len() - 1], lines[i].trim());
                i += 1;
            }
            if let Some(w) = command_words(&joined) {
                found.push((start, w));
            }
        } else {
            for (n, span) in line.split('`').enumerate() {
                if n % 2 == 1
                    && let Some(w) = command_words(span)
                {
                    found.push((start, w));
                }
            }
        }
    }
    found
}

/// The part of `doc` whose commands must parse today. A released version's section of the changelog (its heading
/// carries a date) records that release's commands, so the changelog is read only up to the first of them.
fn current<'a>(doc: &str, text: &'a str) -> &'a str {
    let released = |l: &str| {
        l.starts_with("## v")
            && l.split_once(" (")
                .is_some_and(|(_, d)| d.starts_with(|c: char| c.is_ascii_digit()))
    };
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if doc == "CHANGELOG.md" && released(line) {
            return &text[..at];
        }
        at += line.len();
    }
    text
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

#[test]
fn extraction_on_fixtures() {
    let text = "```sh\n\
        sudo jdv session list\n\
        sudo jdv session list | wc -l\n\
        $ jdv status\n\
        jdv session \\\n  close <id>  # done\n\
        jdv-agent --help\n\
        ```\n\
        Run `jdv --version`, not `jdv-agent`. Some prose about jdv status.\n\
        Also `jdv sessions` and `jdv session create`.\n";
    let got: Vec<String> = extract(text).iter().map(|(_, w)| w.join(" ")).collect();
    assert_eq!(
        got,
        [
            "jdv session list",
            "jdv session list",
            "jdv status",
            "jdv session close s1",
            "jdv --version",
            "jdv sessions",
            "jdv session create",
        ]
    );
    assert_eq!(extract(text)[3].0, 5);
}

#[test]
fn a_released_changelog_section_is_history() {
    let text = "# Changelog\n\n## v0.3.0\n\n`jdv status`\n\n## v0.2.1 (unreleased)\n\n`jdv session list`\n\n\
                ## v0.2.0 (7 Dec 2026)\n\n`jdv gone`\n";
    let words = |doc| -> Vec<String> {
        let found = extract(current(doc, text));
        found.iter().map(|(_, w)| w.join(" ")).collect()
    };
    // a heading without a date is still read; the first one with a date ends it
    assert_eq!(words("CHANGELOG.md"), ["jdv status", "jdv session list"]);
    let all = ["jdv status", "jdv session list", "jdv gone"];
    assert_eq!(words("docs/INSTALL.md"), all);
}

#[test]
fn docs_commands_parse() {
    let root = repo_root();
    let dir = std::env::temp_dir().join(format!("jdv-docs-commands-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let socket = dir.join("missing.sock");
    let mut failures = Vec::new();
    for doc in DOCS {
        let Ok(text) = std::fs::read_to_string(root.join(doc)) else {
            continue;
        };
        for (line, words) in extract(current(doc, &text)) {
            let out = Command::new(env!("CARGO_BIN_EXE_jdv"))
                .args(&words[1..])
                .env("JDV_CONTROL_SOCKET", &socket)
                .output()
                .expect("run jdv");
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let ok = (out.status.success() && stdout.starts_with("jdv "))
                || stderr.contains("cannot reach jdvd");
            if !ok && stderr.contains("usage:") {
                failures.push(format!("{doc}:{line}: `{}`", words.join(" ")));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        failures.is_empty(),
        "commands rejected by jdv-cli:\n{}",
        failures.join("\n")
    );
}
