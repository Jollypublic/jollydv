//! `jdv-setup.exe` runs elevated from wherever its zip was extracted. Its load-time imports are resolved before its
//! first line runs, from that folder first, unless the linker's `/DEPENDENTLOADFLAG` limits them to System32
//! (LOAD_LIBRARY_SEARCH_SYSTEM32). The MSVC linker alone has the flag; `tests/dll_search.rs` checks it,
//! and that every DLL imported is one whose own imports, which the flag doesn't reach, are never looked for there.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bin=jdv-setup=/DEPENDENTLOADFLAG:0x800");
    }
}
