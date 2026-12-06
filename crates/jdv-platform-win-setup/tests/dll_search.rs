//! `jdv-setup.exe` runs elevated from wherever its zip was extracted, so no DLL it loads may be looked for in that
//! folder. The DLLs it imports at load time are resolved before its first line runs, so `harden_dll_search` can't
//! cover them: the linker's `/DEPENDENTLOADFLAG` makes the loader search System32 alone for them. The flag doesn't
//! reach those DLLs' own imports, so the executable imports only DLLs whose imports are never looked for beside it;
//! `newdev.dll`, whose imports are, is loaded at run time instead. These tests read the built executable's load
//! configuration and import directories.
#![cfg(windows)]

/// LOAD_LIBRARY_SEARCH_SYSTEM32.
#[cfg(target_env = "msvc")]
const SEARCH_SYSTEM32: u16 = 0x800;

/// Every DLL `jdv-setup.exe` may import, in lower case. A DLL is added only once a trace of the file lookups on
/// Windows shows that neither it nor any of its imports is looked for in the folder the executable runs from.
const IMPORTS: &[&str] = &[
    "advapi32.dll",
    "api-ms-win-core-synch-l1-2-0.dll",
    "bcryptprimitives.dll",
    "cfgmgr32.dll",
    "combase.dll",
    "crypt32.dll",
    "kernel32.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "setupapi.dll",
    "shell32.dll",
    "wintrust.dll",
];

/// What the GNU toolchain's runtime and import libraries add; the release is built with MSVC.
#[cfg(target_env = "gnu")]
const GNU_IMPORTS: &[&str] = &[
    "api-ms-win-core-winrt-error-l1-1-0.dll",
    "msvcrt.dll",
    "rpcrt4.dll",
    "userenv.dll",
    "ws2_32.dll",
];

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// The PE32+ optional header's offset, and the section table's offset and length.
fn headers(image: &[u8]) -> (usize, usize, usize) {
    let pe = u32_at(image, 0x3c) as usize;
    assert_eq!(&image[pe..pe + 4], b"PE\0\0", "a PE signature");
    let optional = pe + 24;
    assert_eq!(u16_at(image, optional), 0x20b, "a PE32+ optional header");
    let table = optional + u16_at(image, pe + 20) as usize;
    (optional, table, u16_at(image, pe + 6) as usize)
}

/// An RVA's file offset, through the section that holds it.
fn offset(image: &[u8], rva: u32) -> usize {
    let (_, table, sections) = headers(image);
    (0..sections)
        .map(|i| table + i * 40)
        .find_map(|s| {
            let (virtual_size, virtual_address, raw) = (
                u32_at(image, s + 8),
                u32_at(image, s + 12),
                u32_at(image, s + 20),
            );
            (virtual_address..virtual_address + virtual_size)
                .contains(&rva)
                .then(|| (rva - virtual_address + raw) as usize)
        })
        .expect("a section holding the RVA")
}

/// Data directory `index`: its file offset and size.
fn directory(image: &[u8], index: usize) -> (usize, u32) {
    let entry = headers(image).0 + 112 + index * 8;
    let (rva, size) = (u32_at(image, entry), u32_at(image, entry + 4));
    assert!(rva != 0, "data directory {index}");
    (offset(image, rva), size)
}

/// The `DependentLoadFlags` field of the load configuration directory (data directory 10).
#[cfg(target_env = "msvc")]
fn dependent_load_flags(image: &[u8]) -> u16 {
    let (at, size) = directory(image, 10);
    assert!(
        size >= 80,
        "a load configuration with DependentLoadFlags (size {size})"
    );
    // IMAGE_LOAD_CONFIG_DIRECTORY64: DependentLoadFlags follows CSDVersion, at 0x4e.
    u16_at(image, at + 0x4e)
}

/// The names of the DLLs in the import directory (data directory 1), in lower case.
fn imports(image: &[u8]) -> Vec<String> {
    let (mut at, _) = directory(image, 1);
    let mut names = Vec::new();
    // IMAGE_IMPORT_DESCRIPTOR: 20 bytes, the name's RVA at 12; an all-zero one ends the list.
    while image[at..at + 20].iter().any(|&b| b != 0) {
        let name = offset(image, u32_at(image, at + 12));
        let end = name + image[name..].iter().position(|&b| b == 0).expect("a NUL");
        names.push(String::from_utf8_lossy(&image[name..end]).to_lowercase());
        at += 20;
    }
    names
}

fn jdv_setup() -> Vec<u8> {
    std::fs::read(env!("CARGO_BIN_EXE_jdv-setup")).expect("the built jdv-setup.exe")
}

#[cfg(target_env = "msvc")]
#[test]
fn jdv_setup_loads_its_imports_from_system32_alone() {
    assert_eq!(dependent_load_flags(&jdv_setup()), SEARCH_SYSTEM32);
}

#[test]
fn jdv_setup_imports_no_dll_whose_imports_are_looked_for_beside_it() {
    let found = imports(&jdv_setup());
    assert!(found.iter().any(|d| d == "kernel32.dll"), "{found:?}");
    #[cfg(target_env = "gnu")]
    let allowed = |d: &str| IMPORTS.contains(&d) || GNU_IMPORTS.contains(&d);
    #[cfg(not(target_env = "gnu"))]
    let allowed = |d: &str| IMPORTS.contains(&d);
    let other: Vec<_> = found.iter().filter(|d| !allowed(d)).collect();
    assert!(other.is_empty(), "imports outside the list: {other:?}");
}
