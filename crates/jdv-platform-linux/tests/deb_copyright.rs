//! The copyright file: rendered from `copyright.in` with the source line, the reference to the system's
//! Apache-2.0 text and Cisco's licence text.
#![cfg(unix)]

mod common;

use common::{STUB_SHA, TempDir, build_command, build_deb, deb_dir, stub_inputs};
use std::fs;
use std::path::Path;
use std::process::Command;

const REPO: &str = "https://github.com/Jollypublic/jollydv";

fn root_file(name: &str) -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(name),
    )
    .unwrap()
}

fn packed() -> String {
    let t = TempDir::new();
    let deb = build_deb(&t);
    let x = t.path().join("x");
    let st = Command::new("dpkg-deb")
        .arg("-x")
        .arg(&deb)
        .arg(&x)
        .status()
        .unwrap();
    assert!(st.success());
    fs::read_to_string(x.join("usr/share/doc/jollydv/copyright")).unwrap()
}

/// `text` as a copyright field continuation: a space before each line, blank lines as " .".
fn indent(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| {
            if l.is_empty() {
                " .".into()
            } else {
                format!(" {l}")
            }
        })
        .collect()
}

fn contains_block(haystack: &[&str], block: &[String]) -> bool {
    haystack.windows(block.len()).any(|w| w == block)
}

#[test]
fn the_packed_file_has_the_header_source_notice_and_the_texts() {
    let text = packed();
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines[0].starts_with(
            "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
        )
    );
    let source = lines
        .iter()
        .find(|l| l.starts_with("Source: "))
        .expect("Source:");
    assert!(
        source.contains(REPO) && source.contains(STUB_SHA),
        "{source}"
    );
    assert!(text.contains("OpenH264 Video Codec provided by Cisco Systems, Inc."));
    // The Comment names the new doc directory.
    assert!(text.contains("\n /usr/share/doc/jollydv/third-party-licenses.txt.gz.\n"));
    // The common-licenses path, not the full text.
    let files = [
        "Files: *",
        "Copyright: 2026 the JollyDV authors",
        "License: Apache-2.0",
        " On Debian systems, the full text of the Apache License, Version 2.0 is in",
        " /usr/share/common-licenses/Apache-2.0. The package's NOTICE is /usr/share/doc/jollydv/NOTICE.",
    ]
    .map(String::from);
    assert!(contains_block(&lines, &files), "no Apache-2.0 paragraph");
    assert!(
        !contains_block(&lines, &indent(&root_file("LICENSE"))),
        "LICENSE's full text is in the copyright file"
    );
    assert!(!text.contains("TERMS AND CONDITIONS FOR USE"), "{text}");
    assert!(text.contains("only on request"));
    assert!(text.contains("not part of this package"));
    let cisco = fs::read_to_string(deb_dir().join("openh264-BINARY_LICENSE.txt")).unwrap();
    assert!(
        contains_block(&lines, &indent(&cisco)),
        "Cisco text missing"
    );
}

/// #754: a paragraph after the header that is neither a Files nor a stand-alone
/// License paragraph (the rejected file ended in one holding only `Comment:`) is not format 1.0.
#[test]
fn every_paragraph_after_the_header_is_a_files_or_license_paragraph() {
    let text = packed();
    let paras: Vec<&str> = text
        .split("\n\n")
        .filter(|p| !p.trim().is_empty())
        .collect();
    assert!(paras[0].starts_with("Format:"));
    assert!(paras.len() >= 3, "header, JollyDV and OpenH264 paragraphs");
    for p in &paras[1..] {
        assert!(
            p.lines()
                .any(|l| l.starts_with("Files:") || l.starts_with("License:")),
            "not a Files or License paragraph:\n{p}"
        );
        assert!(
            !p.starts_with("Comment:"),
            "paragraph starts with Comment:\n{p}"
        );
    }
}

/// Builds from a copy of the deb directory (`skip` left out, subdirectories copied) in a mini workspace. A `skip`
/// of `NOTICE` leaves out the root NOTICE instead.
fn build_from_copy(skip: &str) -> (std::process::Output, TempDir) {
    let t = TempDir::new();
    let tree = t.path().join("tree");
    let copy = tree.join("crates/jdv-platform-linux/deb");
    fs::create_dir_all(&copy).unwrap();
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml"),
        tree.join("Cargo.toml"),
    )
    .unwrap();
    fs::write(tree.join("LICENSE"), root_file("LICENSE")).unwrap();
    if skip != "NOTICE" {
        fs::write(tree.join("NOTICE"), root_file("NOTICE")).unwrap();
    }
    for e in fs::read_dir(deb_dir()).unwrap() {
        let e = e.unwrap();
        if e.file_name() == skip {
            continue;
        }
        let to = copy.join(e.file_name());
        if e.path().is_dir() {
            let st = Command::new("cp")
                .arg("-R")
                .arg(e.path())
                .arg(&to)
                .status()
                .unwrap();
            assert!(st.success());
        } else {
            fs::copy(e.path(), to).unwrap();
        }
    }
    let stubs = stub_inputs(t.path());
    let mut cmd = build_command(&t, &stubs);
    // build_command points at the real script; run the copy instead.
    let mut c2 = Command::new("bash");
    c2.arg(copy.join("build-deb.sh"));
    c2.args(cmd.get_args().skip(1));
    c2.env("TMPDIR", t.path());
    let _ = &mut cmd;
    let out = c2.output().unwrap();
    (out, t)
}

#[test]
fn a_build_without_the_cisco_text_fails_naming_it() {
    let (out, t) = build_from_copy("openh264-BINARY_LICENSE.txt");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("openh264-BINARY_LICENSE.txt"), "{err}");
    assert!(!t.path().join("out").exists());
}

#[test]
fn a_build_without_the_licence_template_fails_naming_it() {
    let (out, t) = build_from_copy("copyright.in");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("copyright.in"), "{err}");
    assert!(!t.path().join("out").exists());
}

/// A missing NOTICE is refused as LICENSE is.
#[test]
fn a_build_without_the_notice_fails_naming_it() {
    let (out, t) = build_from_copy("NOTICE");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("/NOTICE is missing or empty"), "{err}");
    assert!(!t.path().join("out").exists());
}
