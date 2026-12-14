//! A default (release) jdvd has no no-sign-in mode: `--no-sign-in` is an unknown flag, exit 2, and so is the
//! mode's old flag.
#![cfg(not(feature = "no-sign-in"))]

use std::process::Command;

/// jdvd's exit code and standard error for `flag`.
fn run_with(flag: &str) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_jdvd"))
        .arg(flag)
        .output()
        .expect("run jdvd");
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code(), err)
}

#[test]
fn no_sign_in_is_an_unknown_flag() {
    let (code, err) = run_with("--no-sign-in");
    assert_eq!(code, Some(2));
    assert!(err.contains("unknown flag --no-sign-in"), "{err}");
}

#[test]
fn the_old_flag_is_unknown_too() {
    let old = "--spike"; // retired-name-kept: the old flag must stay refused
    let (code, err) = run_with(old);
    assert_eq!(code, Some(2));
    assert!(err.contains(&format!("unknown flag {old}")), "{err}");
}
