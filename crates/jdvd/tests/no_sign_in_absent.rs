//! A default (release) jdvd has no spike: `--spike` is an unknown
//! flag, exit 2.
#![cfg(not(feature = "spike"))]

use std::process::Command;

#[test]
fn spike_is_an_unknown_flag() {
    let out = Command::new(env!("CARGO_BIN_EXE_jdvd"))
        .arg("--spike")
        .output()
        .expect("run jdvd --spike");
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unknown flag --spike"), "{err}");
}
