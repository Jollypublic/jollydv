//! The Win32 system: every call the installer makes.
//!
//! [`Win32System`] implements [`System`] on Windows, every method real: the service through `scm` (the stop
//! then waits for the agents, `process`), the rule through `firewall`, directories and access lists through `acl`,
//! the OS facts through `os`, the Uninstall key through `registry`, and the protected copy and the deletes through
//! `stage`. Files are written as contents only, and the console is std's. [`harden_dll_search`] is the first
//! call in `main`. The virtual display is real too: the certificate through `trust`, the device
//! and the package through `pnp`, and the settings folder through `acl`, `stage` and `crate::remove`.

use std::fs;
use std::io::{ErrorKind, IsTerminal, Read as _, Write as _};
use std::path::Path;

use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, SECURITY_IDENTIFICATION,
};
use windows::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};

mod acl;
pub(crate) use acl::account;
pub mod firewall;
pub mod os;
pub mod pnp;
pub mod process;
mod registry;
mod scm;
mod stage;
pub mod trust;

use crate::args::Scope;
use crate::names::{DATA_DIR_NAME, INSTALL_DIR_NAME};
use crate::openh264::{Enabled, PIN, enable, sha256_hex};
use crate::remove::remove_settings;
use crate::system::{
    Catalog, CreatedDevice, Deleted, InstalledPackage, Marker, TrustEntry, Vdd, Walk,
};
use crate::system::{
    DirAccess, Existing, InstallationType, Principal, RuleState, Security, ServiceConfig,
    SysResult, System, SystemError,
};
use crate::vdd::{SETTINGS_DIR, SETTINGS_FILE, SIGNER_THUMBPRINT};

/// Limits the process's DLL search to the system directory, so nothing it loads later comes from the folder it runs
/// from. Its error names the call and the OS's cause.
pub fn harden_dll_search() -> SysResult<()> {
    // SAFETY: the call takes one flag by value and touches no memory of ours; LOAD_LIBRARY_SEARCH_SYSTEM32 is one of
    // its documented flags.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .map_err(|e| SystemError(format!("SetDefaultDllDirectories: {e}")))
}

/// The machine, through Win32.
#[derive(Debug, Default)]
pub struct Win32System;

/// `dir\name`.
fn join(dir: &str, name: &str) -> String {
    format!(r"{}\{name}", dir.trim_end_matches('\\'))
}

/// A read's result, `None` when nothing is there; any other failure names the call and the path.
fn found<T>(call: &str, path: &str, read: std::io::Result<T>) -> SysResult<Option<T>> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(SystemError(format!("{call} {path}: {e}"))),
    }
}

impl System for Win32System {
    fn is_elevated(&mut self) -> SysResult<bool> {
        os::is_elevated()
    }
    fn installation_type(&mut self) -> SysResult<InstallationType> {
        os::installation_type()
    }
    fn build(&mut self) -> SysResult<u32> {
        os::build()
    }
    fn program_files_dir(&mut self) -> SysResult<String> {
        os::program_files_dir()
    }
    fn program_data_dir(&mut self) -> SysResult<String> {
        os::program_data_dir()
    }
    fn existing(&mut self, install_dir: &str, data_dir: &str) -> SysResult<Existing> {
        Ok(Existing {
            service: scm::query()?.is_some(),
            install_dir: acl::read(install_dir)?.is_some(),
            data_dir: acl::read(data_dir)?.is_some(),
            rule: firewall::rule()?.is_some(),
            uninstall_key: registry::read()?.is_some(),
        })
    }
    fn install_parent_security(&mut self, parent: &str) -> SysResult<Security> {
        acl::read(parent)?
            .map(|(_, s)| s)
            .ok_or_else(|| SystemError(format!("{parent}: not found")))
    }
    fn source_security(&mut self, source: &str) -> SysResult<Vec<(String, Security)>> {
        acl::walk(source).map(|(objects, _)| objects)
    }
    fn source_reparse_points(&mut self, source: &str) -> SysResult<Vec<String>> {
        acl::walk(source).map(|(_, reparse_points)| reparse_points)
    }
    fn recorded_dir_owner(&mut self, path: &str) -> SysResult<Option<Principal>> {
        Ok(acl::read(path)?.map(|(_, s)| s.owner))
    }
    fn read_manifest(&mut self, path: &str) -> SysResult<Option<String>> {
        found("read", path, fs::read_to_string(path))
    }
    fn kept_dir(&mut self, path: &str) -> SysResult<Option<(bool, Security)>> {
        let link = FILE_ATTRIBUTE_REPARSE_POINT.0;
        Ok(acl::read(path)?.map(|(attributes, s)| (attributes & link != 0, s)))
    }
    /// The kept marker (#2049): one handle that doesn't follow a reparse point and lets a pipe server only identify us
    /// (`SECURITY_IDENTIFICATION`, never impersonate); a plain file's first 1,025 bytes are read from it.
    fn kept_marker(&mut self, path: &str) -> SysResult<Marker> {
        let failed = |e: std::io::Error| SystemError(format!("read {path}: {e}"));
        let flags = (FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS).0;
        let opened = fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .security_qos_flags(SECURITY_IDENTIFICATION.0)
            .open(path);
        let Some(file) = found("read", path, opened)? else {
            return Ok(Marker::Absent);
        };
        let bits = (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT).0;
        if file.metadata().map_err(failed)?.file_attributes() & bits != 0 {
            return Ok(Marker::NotAFile);
        }
        let mut text = Vec::new();
        file.take(1025).read_to_end(&mut text).map_err(failed)?;
        Ok(Marker::Text(String::from_utf8_lossy(&text).into_owned()))
    }
    fn kept_tree(&mut self, dir: &str) -> SysResult<Walk> {
        acl::walk(dir)
    }
    fn service_config(&mut self) -> SysResult<Option<ServiceConfig>> {
        scm::query()
    }
    fn rule_state(&mut self) -> SysResult<Option<RuleState>> {
        firewall::rule()
    }
    fn firewall_state(&mut self) -> SysResult<crate::system::FirewallState> {
        firewall::state()
    }
    fn uninstall_key(&mut self) -> SysResult<Option<(String, String)>> {
        registry::read()
    }
    fn security(&mut self, path: &str) -> SysResult<Option<Security>> {
        Ok(acl::read(path)?.map(|(_, s)| s))
    }
    fn file_sha256(&mut self, path: &str) -> SysResult<Option<String>> {
        Ok(found("read", path, fs::read(path))?.map(|bytes| sha256_hex(&bytes)))
    }

    fn create_dir(&mut self, path: &str, access: DirAccess) -> SysResult<()> {
        acl::create(path, access)
    }
    fn set_dir_access(&mut self, path: &str, access: DirAccess) -> SysResult<()> {
        acl::set_access(path, access)
    }
    /// Each file written is then owned by Administrators, as are the settings and the codec's.
    fn write_manifest(&mut self, path: &str, text: &str) -> SysResult<()> {
        fs::write(path, text).map_err(|e| SystemError(format!("write {path}: {e}")))?;
        acl::set_owner(path)
    }
    fn write_file(&mut self, from: &str, to: &str) -> SysResult<()> {
        stage::copy_contents(Path::new(from), to, false)?;
        acl::set_owner(to)
    }
    fn delete_file(&mut self, path: &str) -> SysResult<Deleted> {
        stage::delete_file(path)
    }
    fn remove_dir(&mut self, path: &str) -> SysResult<Deleted> {
        stage::remove_dir(path)
    }
    /// Only inside the two directories, never through a reparse point.
    fn remove_tree(&mut self, path: &str) -> SysResult<Deleted> {
        let install = join(&os::program_files_dir()?, INSTALL_DIR_NAME);
        let data = join(&os::program_data_dir()?, DATA_DIR_NAME);
        stage::remove_tree(path, &[Path::new(&install), Path::new(&data)])
    }
    fn enable_openh264(&mut self, target: &str) -> SysResult<()> {
        match enable(&PIN, Path::new(target), self)? {
            Enabled::Placed => acl::set_owner(target),
            Enabled::Kept => Ok(()),
        }
    }
    fn create_service(&mut self, command_line: &str) -> SysResult<()> {
        scm::create(command_line)
    }
    fn reconfigure_service(&mut self, command_line: &str) -> SysResult<()> {
        scm::reconfigure(command_line)
    }
    fn set_service_sid(&mut self) -> SysResult<()> {
        scm::set_sid_type()
    }
    fn start_service(&mut self) -> SysResult<()> {
        scm::start()
    }
    /// The stop: the service within 30 s, then its agents within 10 s, ending those that are left.
    fn stop_service(&mut self) -> SysResult<()> {
        scm::stop()?;
        let install_dir = join(&os::program_files_dir()?, INSTALL_DIR_NAME);
        process::stop_agents(&install_dir).map(|_| ())
    }
    fn delete_service(&mut self) -> SysResult<Deleted> {
        scm::delete()
    }
    fn add_rule(&mut self, program: &str, scope: &Scope) -> SysResult<()> {
        firewall::add(program, scope)
    }
    fn update_rule(&mut self, scope: &Scope) -> SysResult<()> {
        firewall::set_scope(scope)
    }
    fn remove_rule(&mut self) -> SysResult<()> {
        firewall::remove()
    }
    fn write_uninstall_key(
        &mut self,
        version: &str,
        _commit: &str,
        install_dir: &str,
    ) -> SysResult<()> {
        registry::write(version, install_dir)
    }
    fn delete_uninstall_key(&mut self) -> SysResult<()> {
        registry::delete()
    }
    fn delete_manifest(&mut self, path: &str) -> SysResult<()> {
        found("delete", path, fs::remove_file(path)).map(|_| ())
    }
    fn delete_at_restart(&mut self, path: &str) -> SysResult<()> {
        stage::at_restart(path)
    }
    /// The kept marker (#2049): each path looked at as itself, the marker made new, never written through a link.
    fn write_kept_marker(&mut self, path: &str, text: &str) -> SysResult<()> {
        let failed = |why: &str| Err(SystemError(format!("write {path}: {why}")));
        let (dir_bit, link_bit) = (FILE_ATTRIBUTE_DIRECTORY.0, FILE_ATTRIBUTE_REPARSE_POINT.0);
        let dir = Path::new(path)
            .parent()
            .and_then(Path::to_str)
            .unwrap_or_default();
        match acl::attributes(dir)? {
            None => return Ok(()), // the data directory is gone: nothing to adopt
            Some(a) if a & (dir_bit | link_bit) != dir_bit => {
                return failed("its directory isn't one, or is a reparse point");
            }
            Some(_) => {}
        }
        match acl::attributes(path)? {
            Some(a) if a & (dir_bit | link_bit) != 0 => {
                return failed("a directory, or a reparse point, is there");
            }
            Some(_) => stage::delete_file(path).map(|_| ())?,
            None => {}
        }
        let io = |e: std::io::Error| SystemError(format!("write {path}: {e}"));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(io)?;
        file.write_all(text.as_bytes()).map_err(io)?;
        drop(file);
        acl::set_owner(path)
    }
    fn adopt_data_dir(&mut self, path: &str) -> SysResult<()> {
        acl::set_access(path, DirAccess::Data)
    }
    fn stage_uninstall(&mut self) -> SysResult<String> {
        stage::stage()
    }

    /// Read alone: `check` asks it on every install, Off included.
    fn trusted(&mut self, thumbprint: &str) -> SysResult<bool> {
        trust::trusted(thumbprint)
    }
    // A read that fails fails the whole observation: nothing is decided on facts read in part.
    fn vdd(&mut self) -> SysResult<Vdd> {
        let ((devices, adapters), packages) = (pnp::devices()?, pnp::packages()?);
        // The folder as itself, never followed: a handle opened with FILE_FLAG_OPEN_REPARSE_POINT. One that
        // denies that open exists, and isn't said to be a link (#1712).
        let dir = acl::attributes(SETTINGS_DIR)?;
        Ok(Vdd {
            devices,
            packages,
            dir_exists: dir.is_some(),
            dir_is_reparse_point: dir.is_some_and(|a| a & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0),
            adapters,
            trusted: trust::trusted(SIGNER_THUMBPRINT)?,
        })
    }
    fn catalog(&mut self, path: &str) -> SysResult<Catalog> {
        trust::catalog(path)
    }
    fn add_trust(&mut self, catalog: &str, thumbprint: &str) -> SysResult<TrustEntry> {
        trust::add_trust(catalog, thumbprint)
    }
    fn remove_trust(&mut self, thumbprint: &str) -> SysResult<()> {
        trust::remove_trust(thumbprint)
    }
    /// One call, with the install directory's descriptor; anything already there, a link too, is an error.
    fn create_vdd_dir(&mut self) -> SysResult<()> {
        acl::create_absent(SETTINGS_DIR, DirAccess::Install)
    }
    /// A new file in the folder just created: contents only, and never over a file already there.
    fn write_vdd_settings(&mut self, from: &str) -> SysResult<()> {
        stage::copy_contents(Path::new(from), SETTINGS_FILE, true)?;
        acl::set_owner(SETTINGS_FILE)
    }
    fn create_vdd_device(&mut self, inf: &str) -> SysResult<CreatedDevice> {
        pnp::create_device(inf)
    }
    fn install_vdd_package(&mut self, inf: &str) -> SysResult<InstalledPackage> {
        pnp::install_package(inf)
    }
    fn remove_vdd_device(&mut self, instance_id: &str) -> SysResult<Deleted> {
        pnp::remove_device(instance_id)
    }
    fn delete_vdd_package(&mut self, name: &str) -> SysResult<Deleted> {
        pnp::delete_package(name)
    }
    /// A folder or file that is a reparse point is left, and that is done, never an error (#1712).
    fn remove_vdd_settings(&mut self) -> SysResult<Deleted> {
        let (dir, file) = (Path::new(SETTINGS_DIR), Path::new(SETTINGS_FILE));
        remove_settings(dir, file).map_err(|e| SystemError(e.to_string()))?;
        Ok(Deleted::Done)
    }

    fn fetch(&mut self, args: &[String]) -> SysResult<()> {
        process::curl(args)
    }
    /// Both ends of the console: the question is printed and its answer read.
    fn is_terminal(&mut self) -> bool {
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
    }
    fn read_line(&mut self) -> SysResult<Option<String>> {
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) => Ok(None),
            Ok(_) => Ok(Some(line.trim_end_matches(['\r', '\n']).to_owned())),
            Err(e) => Err(SystemError(format!("read the console: {e}"))),
        }
    }
    fn print(&mut self, line: &str) {
        println!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::{Win32System, acl, harden_dll_search};
    use crate::system::{Marker, Principal, System};

    #[test]
    fn the_dll_search_is_limited_and_a_missing_manifest_is_none() {
        assert_eq!(harden_dll_search(), Ok(()));
        let mut sys = Win32System;
        let missing = r"C:\jdv-no-such-dir\setup-manifest.txt";
        assert_eq!(sys.read_manifest(missing), Ok(None));
        assert_eq!(sys.file_sha256(missing), Ok(None));
        assert_eq!(sys.delete_manifest(missing), Ok(()));
    }

    /// A file written from a source, and the manifest, are each owned by Administrators.
    #[test]
    fn a_written_file_and_the_manifest_are_owned_by_administrators() {
        let root = std::env::temp_dir().join(format!("jdv-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let at = |name: &str| root.join(name).to_str().unwrap().to_owned();
        std::fs::write(at("source"), b"x").unwrap();
        let mut sys = Win32System;
        let written = (
            sys.write_file(&at("source"), &at("file")),
            sys.write_manifest(&at("manifest"), "m"),
        );
        let owner = |name: &str| acl::read(&at(name)).map(|r| r.map(|(_, s)| s.owner));
        let owners = (owner("file"), owner("manifest"));
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(written, (Ok(()), Ok(())));
        let admins = Ok(Some(Principal::Administrators));
        assert_eq!(owners, (admins.clone(), admins));
    }

    /// The kept marker (#2049) is written owned by Administrators, a plain file there replaced; a directory there
    /// is refused; with its directory gone nothing is written and it isn't an error.
    #[test]
    #[rustfmt::skip]
    fn the_kept_marker_is_written_new_and_never_over_a_directory() {
        let root = std::env::temp_dir().join(format!("jdv-kept-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("dir").join("setup-kept.txt")).unwrap();
        let at = |name: &str| root.join(name).to_str().unwrap().to_owned();
        let mut sys = Win32System;
        let wrote = [sys.write_kept_marker(&at("setup-kept.txt"), "old"), sys.write_kept_marker(&at("setup-kept.txt"), "new")];
        let (text, owner) = (std::fs::read_to_string(at("setup-kept.txt")), acl::read(&at("setup-kept.txt")).map(|r| r.map(|(_, s)| s.owner)));
        let over_dir = sys.write_kept_marker(&at(r"dir\setup-kept.txt"), "x");
        let gone = sys.write_kept_marker(&at(r"gone\setup-kept.txt"), "x");
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!((wrote, text.ok().as_deref(), owner), ([Ok(()), Ok(())], Some("new"), Ok(Some(Principal::Administrators))));
        assert!(over_dir.is_err_and(|e| e.0.ends_with("a directory, or a reparse point, is there")));
        assert_eq!(gone, Ok(()));
    }

    /// The kept marker (#2049) as itself: absent, a directory, or a plain file's first 1,025 bytes.
    #[test]
    #[rustfmt::skip]
    fn the_kept_marker_is_read_as_itself_and_capped() {
        let root = std::env::temp_dir().join(format!("jdv-marker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::write(root.join("long"), "x".repeat(2000)).unwrap();
        let at = |name: &str| root.join(name).to_str().unwrap().to_owned();
        let read = ["absent", "dir", "long"].map(|name| Win32System.kept_marker(&at(name)));
        let dir = Win32System.kept_dir(&at("dir")).map(|d| d.map(|(link, _)| link));
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(read, [Ok(Marker::Absent), Ok(Marker::NotAFile), Ok(Marker::Text("x".repeat(1025)))]);
        assert_eq!(dir, Ok(Some(false)), "a plain directory is no reparse point");
    }

    /// Reading only: the virtual display's facts read without an error (the `unwrap`); the assertion
    /// only checks that the two folder facts agree.
    #[test]
    fn the_virtual_displays_facts_read_without_an_error() {
        let vdd = Win32System.vdd().unwrap();
        assert!(vdd.dir_exists || !vdd.dir_is_reparse_point, "{vdd:?}");
    }
}
