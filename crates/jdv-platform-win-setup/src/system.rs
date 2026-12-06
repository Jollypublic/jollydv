//! The machine as the plan sees it.
//!
//! [`Observed`] is everything preflight reads, [`Step`] is one change (one line of the change list), and
//! [`System`] is the only way the installer touches the machine: one observation per [`Observed`] field, one method
//! per [`Step`], `fetch` (runs curl) and the console. `Win32System` (`src/win/`) implements it on Windows; the fake in
//! `tests/common/mod.rs` implements it as data. The virtual display adds [`Vdd`], [`Catalog`] and nine steps.

use std::fmt::{self, Write as _};
use std::time::Duration;

use crate::args::Scope;
use crate::manifest::Manifest;
#[rustfmt::skip]
use crate::names::{PORT, RECOVERY_DELAYS, RECOVERY_RESET, RULE_NAME, SERVICE_NAME, UNINSTALL_KEY_NAME};
use crate::vdd::{DEVICE_START_WAIT, HARDWARE_ID, SETTINGS_DIR, SETTINGS_FILE};

/// A security principal, as an owner or a writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    System,
    Administrators,
    TrustedInstaller,
    /// Anyone else, by SID or name.
    Other(String),
}

/// What preflight reads off one object's security descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Security {
    pub owner: Principal,
    /// The principals given write, append, write attributes, delete, write-DAC or ownership by an access-list entry.
    pub writers: Vec<Writer>,
    /// Whether an OWNER RIGHTS (S-1-3-4) entry withholds write-DAC from the owner.
    pub owner_rights_withhold_write_dac: bool,
    /// The principals an allow entry names that grants no kind of write, inherit-only ones included.
    pub readers: Vec<Principal>,
}

/// One access-list entry that grants a kind of write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Writer {
    pub principal: Principal,
    /// An inherit-only entry grants nothing on the object itself.
    pub inherit_only: bool,
}

/// A directory the manifest records, as found now, for an upgrade's owner check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedDir {
    pub path: String,
    /// `None` when the directory no longer exists.
    pub owner: Option<Principal>,
}

/// The installation type (Server Core is refused).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallationType {
    Server,
    ServerCore,
    Client,
}

/// Which of the installer's objects are present: a first install refuses any present one, bar a kept data directory
/// it can adopt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Existing {
    pub service: bool,
    pub install_dir: bool,
    pub data_dir: bool,
    pub rule: bool,
    pub uninstall_key: bool,
}

/// A present device with hardware ID `Root\MttVDD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VddDevice {
    pub instance_id: String,
    pub started: bool,
    /// The device's problem code, 0 for none.
    pub problem: u32,
}

/// A present Display-class device (matched on the service, a hardware ID or the instance ID).
#[derive(Debug, Clone, PartialEq, Eq)]
#[rustfmt::skip]
pub struct DisplayAdapter { pub instance_id: String, pub name: String, pub service: String, pub hardware_ids: Vec<String> }

/// The virtual display's facts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vdd {
    /// The present devices with hardware ID `Root\MttVDD`, by instance ID.
    pub devices: Vec<VddDevice>,
    /// The published names (`oem<n>.inf`) of the driver-store packages whose location ends in `mttvdd.inf`.
    pub packages: Vec<String>,
    /// Whether `C:\VirtualDisplayDriver` exists, and whether it is then a reparse point.
    pub dir_exists: bool,
    pub dir_is_reparse_point: bool,
    /// Every present Display-class device.
    pub adapters: Vec<DisplayAdapter>,
    /// Whether LocalMachine `TrustedPublisher` holds the pinned thumbprint.
    pub trusted: bool,
}

/// A catalog's Authenticode signature as this machine verifies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    /// `Ok` when the signature is valid here, else the verification's status by name.
    pub status: Result<(), String>,
    /// The signer certificate's SHA-1 thumbprint, 40 upper-case hex digits, when the signature has a signer.
    pub signer_thumbprint: Option<String>,
}

/// What a `trust` run reads of `--source`'s `vdd\` before any change: the SHA-256 of each of
/// `vdd::FILES`, in that order, `None` for a missing file; and the catalog's signature, read only when the catalog's
/// SHA-256 is its pin.
#[derive(Debug, Clone, PartialEq, Eq)]
#[rustfmt::skip]
pub struct VddSource { pub sha256: Vec<Option<String>>, pub catalog: Option<Catalog> }

/// `AddTrust`'s answer: the entry was added, or one was there already and nothing changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[rustfmt::skip]
pub enum TrustEntry { Added, Exists }

/// `InstallVddPackage`'s answer: the published name (`oem<n>.inf`), whether Windows asks for a
/// restart, and `started`: `Ok` when the device was started with problem code 0 within the wait, else what it showed.
/// The name comes back either way, so the package is recorded before a device that didn't start fails the step
/// (#1712).
#[derive(Debug, Clone, PartialEq, Eq)]
#[rustfmt::skip]
pub struct InstalledPackage { pub published_name: String, pub restart: bool, pub started: Result<(), String> }

/// `CreateVddDevice`'s answer: the new device's instance ID, and `registered`: `Ok`
/// when `DIF_REGISTERDEVICE` succeeded, else its failure. The ID comes back either way once it was read, so the device
/// is recorded before a failed registration fails the step, and the rollback removes a node Windows made (#1742).
#[derive(Debug, Clone, PartialEq, Eq)]
#[rustfmt::skip]
pub struct CreatedDevice { pub instance_id: String, pub registered: Result<(), String> }

/// The uninstaller's marker in a kept data directory, looked at as itself (#2049).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Marker {
    Absent,
    /// A directory or a reparse point.
    NotAFile,
    /// A plain file's first 1,025 bytes, as text.
    Text(String),
}

/// The data directory a first install finds: the directory as itself, whether a reparse point and its owner
/// and access, and `below` only once that passes the directory's own check, so nothing under a planted one is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
#[rustfmt::skip]
pub struct Kept { pub reparse_point: bool, pub security: Security, pub below: Option<Below> }

/// Every object walked, by path, with its owner and writers; and every reparse point among them.
pub type Walk = (Vec<(String, Security)>, Vec<String>);

/// The marker, then, with one present, the directory and everything below it as preflight walks `--source`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[rustfmt::skip]
pub struct Below { pub marker: Marker, pub objects: Vec<(String, Security)>, pub reparse_points: Vec<String> }

/// Everything preflight reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    pub elevated: bool,
    pub installation_type: InstallationType,
    pub build: u32,
    /// `%ProgramFiles%`, the install directory's parent.
    pub program_files_dir: String,
    /// `%ProgramData%`, the data directory's parent.
    pub program_data_dir: String,
    pub existing: Existing,
    /// Whether the service and the manifest exist and the service's SID type isn't unrestricted.
    pub service_lacks_sid: bool,
    /// The install directory's parent's owner and writers.
    pub install_parent: Security,
    /// The `--source` folder and everything below it, by path.
    pub source: Vec<(String, Security)>,
    /// Every reparse point below `--source`, by path.
    pub source_reparse_points: Vec<String>,
    pub recorded_dirs: Vec<RecordedDir>,
    pub manifest: Option<Manifest>,
    /// Read only with a manifest, for a run again to repair what is gone or changed: the service, the rule and the
    /// Uninstall key as found (`None`: not there), and the SHA-256 of each shipped file in `--source`, of its copy in
    /// the install directory and of `openh264.dll`, by path (`None`: not there).
    pub service: Option<ServiceConfig>,
    pub rule: Option<RuleState>,
    pub key: Option<(String, String)>,
    pub hashes: Vec<(String, Option<String>)>,
    /// The data directory found with no manifest, else `None`.
    pub kept: Option<Kept>,
    /// `None` until read (`plan::observe_vdd`), which an Off run never does: a plan that needs it refuses (#1712).
    pub vdd: Option<Vdd>,
    /// `None` until a `trust` run reads it: a `trust` plan is refused without it.
    pub vdd_source: Option<VddSource>,
}

/// Which of the two security descriptors a directory gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirAccess {
    /// `%ProgramFiles%\JollyDV`: SYSTEM and Administrators full, Users read and execute.
    Install,
    /// `%ProgramData%\JollyDV`: SYSTEM and Administrators full, nobody else.
    Data,
}

impl fmt::Display for DirAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("owner Administrators; SYSTEM and Administrators full, ")?;
        f.write_str(match self {
            Self::Install => "Users read and execute",
            Self::Data => "nobody else",
        })
    }
}

/// One change to the machine, printed as one line of the change list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Create a directory with its security descriptor in one call.
    CreateDir { path: String, access: DirAccess },
    /// Set a recorded directory's protected access list again (an upgrade or a reconfigure).
    SetDirAccess { path: String, access: DirAccess },
    /// Write the manifest as it stands.
    WriteManifest { path: String },
    /// Copy a file's contents, not its streams.
    WriteFile { from: String, to: String },
    /// Delete a file.
    DeleteFile { path: String },
    /// Remove a directory once empty, never through a reparse point.
    RemoveDir { path: String },
    /// Remove a directory and everything in it, never through a reparse point (`-Purge`).
    RemoveTree { path: String },
    /// Fetch, check and place Cisco's OpenH264.
    EnableOpenH264 { target: String },
    /// Create the service with its description and recovery.
    CreateService { command_line: String },
    /// Reconfigure the service in place, never deleting it.
    ReconfigureService { command_line: String },
    /// Give the service an unrestricted service SID, which the firewall rule's service condition matches.
    SetServiceSid,
    /// Start the service and wait up to 90 s for running.
    StartService,
    /// Stop the service and wait up to 30 s for stopped, then for the agents.
    StopService,
    /// Delete the service.
    DeleteService,
    /// Add the inbound firewall rule.
    AddRule { program: String, scope: Scope },
    /// Change the rule's remote addresses.
    UpdateRule { scope: Scope },
    /// Remove the rule by its name.
    RemoveRule,
    /// Write or update the Uninstall key, which shows the version; the manifest records the version and the commit.
    WriteUninstallKey {
        version: String,
        commit: String,
        install_dir: String,
    },
    /// Delete the Uninstall key.
    DeleteUninstallKey,
    /// Delete the manifest, last.
    DeleteManifest { path: String },
    /// Schedule a file or directory for deletion at restart.
    DeleteAtRestart { path: String },
    /// Add the catalog's signer certificate, checked against the thumbprint, to `TrustedPublisher`.
    AddTrust { catalog: String, thumbprint: String },
    /// Remove the certificate with that thumbprint from `TrustedPublisher`.
    RemoveTrust { thumbprint: String },
    /// Create `C:\VirtualDisplayDriver` with the install directory's descriptor in one call.
    CreateVddDir,
    /// Write the folder's `vdd_settings.xml`, contents only.
    WriteVddSettings { from: String },
    /// Create and register the `Root\MttVDD` device, of the class the INF names.
    CreateVddDevice { inf: String },
    /// Install the INF's package on that device and wait for it to start.
    InstallVddPackage { inf: String },
    /// Remove the recorded device.
    RemoveVddDevice { instance_id: String },
    /// Delete the recorded package from the driver store.
    DeleteVddPackage { name: String },
    /// Delete the settings file, then the folder if empty, never through a reparse point.
    RemoveVddSettings,
    /// Keep the manifest, holding only the records of the virtual display's device and package and of its own
    /// directory: where an uninstall ends when the machine couldn't be read, failed.
    KeepManifest { path: String },
    /// Write the uninstaller's marker in the kept data directory: an uninstall without `-Purge`'s last step (#2049).
    WriteKeptMarker { path: String },
    /// Adopt the kept data directory: set its protected access list again (#2049).
    AdoptDataDir { path: String },
}

/// A service's recovery: the restart delays after the first, second and later failures, the period after
/// which the failure count resets, and whether a non-crash failure (stopped with an error) counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[rustfmt::skip]
pub struct Recovery { pub delays: [Duration; 3], pub reset: Duration, pub on_non_crash: bool }

/// The recovery the service is given.
#[rustfmt::skip]
pub const RECOVERY: Recovery = Recovery { delays: RECOVERY_DELAYS, reset: RECOVERY_RESET, on_non_crash: false };
/// The account the service runs as.
pub const SERVICE_ACCOUNT: &str = "LocalSystem";

/// The service's settings as found, which `check` compares.
#[derive(Debug, Clone, PartialEq, Eq)]
#[rustfmt::skip]
pub struct ServiceConfig {
    pub command_line: String, pub display_name: String, pub description: String,
    /// Whether the start type is automatic.
    pub automatic: bool, pub account: String, pub recovery: Recovery,
    /// Whether the service SID type is unrestricted, which `check` requires.
    pub unrestricted_sid: bool,
}

/// The firewall rule as found, which `check` compares.
#[derive(Debug, Clone, PartialEq, Eq)]
#[rustfmt::skip]
pub struct RuleState { pub program: String, pub scope: Scope, pub enabled: bool, pub settings: RuleSettings }

/// The rule's other settings, as read back: direction in, action allow, the protocol's number, the local
/// ports, the service and the profiles' bits.
#[derive(Debug, Clone, PartialEq, Eq)]
#[rustfmt::skip]
pub struct RuleSettings { pub inbound: bool, pub allow: bool, pub protocol: i32, pub local_ports: String, pub service: String, pub profiles: i32 }

/// TCP's IP protocol number (`NET_FW_IP_PROTOCOL_TCP`).
pub const TCP: i32 = 6;
/// Every profile (`NET_FW_PROFILE2_ALL`), which the rule is added with.
pub const ALL_PROFILES: i32 = 0x7FFF_FFFF;

impl RuleSettings {
    /// What `add_rule` sets.
    pub fn installed() -> Self {
        let (local_ports, service) = (PORT.to_string(), SERVICE_NAME.to_owned());
        Self {
            inbound: true,
            allow: true,
            protocol: TCP,
            local_ports,
            service,
            profiles: ALL_PROFILES,
        }
    }
}

/// Whether a new local rule takes effect (`LocalPolicyModifyState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModifyState {
    Ok,
    GroupPolicyOverride,
    InboundBlocked,
    /// A value the API documents no meaning for.
    Other(i32),
}

/// What the installer prints after an install: each profile's enabled state and the policy's modify state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirewallState {
    pub domain: bool,
    pub private: bool,
    pub public: bool,
    pub modify: ModifyState,
}

/// A delete's outcome: done, scheduled at restart (in use) or marked for deletion (the service): 3010.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[rustfmt::skip]
pub enum Deleted { Done, AtRestart, Marked }

/// What the exit code of a `pnputil.exe` removal means: 0 is done, 3010 done once Windows restarts,
/// and any other a failure naming the `run` and the code, in hex too, as SetupAPI's own codes are documented.
pub fn pnputil_exit(run: &str, code: u32) -> SysResult<Deleted> {
    let failed = || SystemError(format!("{run}: exit code {code} ({code:#010x})"));
    match code {
        0 => Ok(Deleted::Done),
        3010 => Ok(Deleted::AtRestart),
        _ => Err(failed()),
    }
}

/// A sized read, made again once when its buffer was short (#1712). `read` is given a buffer's size
/// and fails with the call's code and the size the call reports. On `ERROR_INSUFFICIENT_BUFFER` (122) with a larger
/// size reported it is made once more, with that size, and that result stands. A failure is its code.
pub fn read_resized<T>(
    first: u32,
    mut read: impl FnMut(u32) -> Result<T, (u32, u32)>,
) -> Result<T, u32> {
    let read = match read(first) {
        Err((122, needed)) if needed > first => read(needed),
        other => other,
    };
    read.map_err(|(code, _)| code)
}

/// The codes `SetupGetInfDriverStoreLocationW` gives for an orphan: a published `oem<n>.inf` that has no driver-store
/// location (#1712). Microsoft's page names 122 alone, a short buffer, so the code is the one a test host gave:
/// `ERROR_FILE_NOT_FOUND` (2). On a Windows Server 2025 host (build 26100.33674), a probe copied
/// a published `oem0.inf` that reads a location to `oem9999.inf`, and read both with
/// this call: the copy gave `error=2 hex=0x00000002 required=0`, the original `ok`. The caveat: 2 also means a
/// missing file. `packages()` only asks for files it has just listed in the INF folder, so a 2 there is a file with no
/// store location or one gone since the listing, and neither is a staged package. A skip only leaves a file out of
/// the observation, and a removal deletes only a package the observation lists, so no code here can remove one.
pub const ORPHAN_INF_CODES: &[u32] = &[2];

/// Whether a failed read of a published INF's driver-store location says the file is an orphan, which the package
/// list skips: it is no staged package.
pub fn is_orphan_inf(code: u32) -> bool {
    ORPHAN_INF_CODES.contains(&code)
}

/// The codes for which a published INF is skipped only when its own text shows it is neither the driver's nor
/// JollyDV's ([`names_ours`]; #2059). On the same host a real published
/// `oem3.inf` read `ERROR_NOT_FOUND` (1168). Microsoft's page names no such code and no probe has tied it to an orphan,
/// so it isn't one of [`ORPHAN_INF_CODES`]: that host's driver was always `oem13.inf`, and `oem3.inf` is unconfirmed.
/// The driver store's package keeps a copy of the published INF (Microsoft's page), so the driver's published INF
/// holds its hardware ID, `Root\MttVDD`, and a text that names neither is no package the installer means.
pub const UNRELATED_INF_CODES: &[u32] = &[1168];

/// What a published INF's text must not name for [`UNRELATED_INF_CODES`]' skip: the driver (its hardware ID, INF,
/// DLL and service are all `MttVDD`) and JollyDV. Lower case, compared without ASCII case.
const OURS: [&[u8]; 2] = [b"mttvdd", b"jollydv"];

/// Whether an INF's bytes name the driver or JollyDV, without ASCII case. NULs are dropped first, so an INF in
/// UTF-16, as Windows allows besides ANSI, matches as one in ANSI does; dropping them can only add a match.
pub fn names_ours(text: &[u8]) -> bool {
    let flat: Vec<u8> = text
        .iter()
        .filter(|&&b| b != 0)
        .map(u8::to_ascii_lowercase)
        .collect();
    OURS.iter()
        .any(|name| flat.windows(name.len()).any(|w| w == *name))
}

/// Why `packages()` leaves out a published INF whose location read failed with `code`, or `None` when the failure
/// stands (#1712, #2059). An orphan's code is skipped as it is. For [`UNRELATED_INF_CODES`] `text`
/// is called for the file's bytes: one that reads and doesn't name ours ([`names_ours`]) is skipped; one that names
/// ours, or can't be read, might be the driver's package and stays a failure, so the run refuses. Nothing else is read.
pub fn skipped_inf(code: u32, text: impl FnOnce() -> Option<Vec<u8>>) -> Option<&'static str> {
    if is_orphan_inf(code) {
        return Some("an orphan: no driver-store package");
    }
    let unrelated = UNRELATED_INF_CODES.contains(&code) && text().is_some_and(|t| !names_ours(&t));
    unrelated.then_some("its text names neither MttVDD nor JollyDV")
}

/// What the open of `C:\VirtualDisplayDriver` as itself says is there (#1712): its attributes, or
/// `None` for nothing, given with `CreateFileW`'s code beside a failure. Access denied (5) is something there: a
/// folder put there can deny Administrators the `READ_CONTROL` the open asks for, and that must fail neither every
/// observation nor a create with "run elevated". Its attributes aren't read then, and are 0.
pub fn vdd_dir_seen(opened: Result<Option<u32>, (u32, SystemError)>) -> SysResult<Option<u32>> {
    match opened {
        Err((5, _)) => Ok(Some(0)),
        other => other.map_err(|(_, error)| error),
    }
}

/// Whether two Windows paths, or components of one, name the same thing.
pub fn same_path(a: &str, b: &str) -> bool {
    // ASCII case only: Unicode folding is many-to-one (U+FB01 "fi" uppercases to "FI"), so it could match a look-alike
    // directory NTFS treats as different. A non-ASCII difference must fail to match, the safe way round.
    a.eq_ignore_ascii_case(b)
}

/// Whether a same-named process, by the image path read from it, is `want`, the install directory's agent (#1542
/// item 3). `None` is a read that failed, such as 122 for a path over 1,024 characters: that process is
/// passed over, never waited for or ended.
pub fn is_agent(image: Option<&str>, want: &str) -> bool {
    image.is_some_and(|path| same_path(path, want))
}

fn scope_text(scope: &Scope) -> String {
    match scope {
        Scope::Any => "Any".to_owned(),
        Scope::List(items) => items.join(","),
    }
}

impl fmt::Display for Step {
    /// One line: a control character in a value is escaped, so a path can't break the line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[rustfmt::skip]
        let line = match self {
            Self::CreateDir { path, access } => format!("create directory {path} ({access})"),
            Self::SetDirAccess { path, access } => format!("set the access list of {path} ({access})"),
            Self::WriteManifest { path } => format!("write the manifest {path}"),
            Self::WriteFile { from, to } => format!("write {to} from {from}"),
            Self::DeleteFile { path } => format!("delete {path}"),
            Self::RemoveDir { path } => format!("remove directory {path} once empty"),
            Self::RemoveTree { path } => format!("remove directory {path} and everything in it"),
            Self::EnableOpenH264 { target } => format!("fetch Cisco's OpenH264, check its SHA-256 and place it at {target}"),
            Self::CreateService { command_line } => format!("create service {SERVICE_NAME} (automatic, LocalSystem): {command_line}"),
            Self::ReconfigureService { command_line } => format!("reconfigure service {SERVICE_NAME}: {command_line}"),
            Self::SetServiceSid => format!("set service {SERVICE_NAME}'s SID type to unrestricted, which firewall rule {RULE_NAME} matches"),
            Self::StartService => format!("start service {SERVICE_NAME} and wait for running"),
            Self::StopService => format!("stop service {SERVICE_NAME} and wait for stopped"),
            Self::DeleteService => format!("delete service {SERVICE_NAME}"),
            Self::AddRule { program, scope } => {
                let s = scope_text(scope);
                format!("add firewall rule {RULE_NAME}: inbound TCP {PORT} for {program}, remote addresses {s}")
            }
            Self::UpdateRule { scope } => format!("set firewall rule {RULE_NAME}'s remote addresses to {}", scope_text(scope)),
            Self::RemoveRule => format!("remove firewall rule {RULE_NAME}"),
            Self::WriteUninstallKey { version, install_dir, .. } => format!("write Uninstall key {UNINSTALL_KEY_NAME}: {version} in {install_dir}"),
            Self::DeleteUninstallKey => format!("delete the Uninstall key {UNINSTALL_KEY_NAME}"),
            Self::DeleteManifest { path } => format!("delete the manifest {path}"),
            Self::DeleteAtRestart { path } => format!("delete {path} at the next restart"),
            Self::AddTrust { catalog, thumbprint } => format!(r"add certificate {thumbprint}, the signer of {catalog}, to LocalMachine\TrustedPublisher"),
            Self::RemoveTrust { thumbprint } => format!(r"remove certificate {thumbprint} from LocalMachine\TrustedPublisher"),
            Self::CreateVddDir => format!("create directory {SETTINGS_DIR} ({})", DirAccess::Install),
            Self::WriteVddSettings { from } => format!("write {SETTINGS_FILE} from {from}"),
            Self::CreateVddDevice { inf } => format!("create a device with hardware ID {HARDWARE_ID}, of the class {inf} names"),
            Self::InstallVddPackage { inf } => {
                let wait = DEVICE_START_WAIT.as_secs();
                format!("install driver package {inf} on {HARDWARE_ID} and wait up to {wait} s for the device to start")
            }
            Self::RemoveVddDevice { instance_id } => format!("remove device {instance_id}"),
            Self::DeleteVddPackage { name } => format!("delete driver package {name} from the driver store"),
            Self::RemoveVddSettings => format!("delete {SETTINGS_FILE}, then remove directory {SETTINGS_DIR} once empty"),
            Self::KeepManifest { path } => format!("keep the manifest {path}, with the virtual display's device and package recorded"),
            Self::WriteKeptMarker { path } => format!("write {path}, so that the next install can adopt the kept data directory"),
            Self::AdoptDataDir { path } => format!("adopt directory {path}, kept by an uninstall without -Purge, and set its access list again ({})", DirAccess::Data),
        };
        for c in line.chars() {
            if c.is_control() {
                write!(f, "{}", c.escape_default())?;
            } else {
                f.write_char(c)?;
            }
        }
        Ok(())
    }
}

/// At most this many rules named [`RULE_NAME`] are removed: names aren't unique, so another program may have added
/// one with ours (#1530).
pub const MAX_REMOVALS: usize = 16;

/// Calls `remove` while `present` says a rule is there, at most [`MAX_REMOVALS`] times; one still there then fails.
pub fn remove_all(
    mut present: impl FnMut() -> SysResult<bool>,
    mut remove: impl FnMut() -> SysResult<()>,
) -> SysResult<()> {
    for _ in 0..MAX_REMOVALS {
        if !present()? {
            return Ok(());
        }
        remove()?;
    }
    if present()? {
        return Err(SystemError(format!(
            "INetFwRules::Remove: a rule named {RULE_NAME} is still there after {MAX_REMOVALS} removals"
        )));
    }
    Ok(())
}

/// Why a [`System`] call failed, with its cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemError(pub String);

impl fmt::Display for SystemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SystemError {}

/// A result of a [`System`] call.
pub type SysResult<T> = Result<T, SystemError>;

/// The machine: every observation preflight makes, every change a [`Step`] names, curl and the console.
pub trait System {
    // Observations, one per `Observed` field.
    fn is_elevated(&mut self) -> SysResult<bool>;
    fn installation_type(&mut self) -> SysResult<InstallationType>;
    fn build(&mut self) -> SysResult<u32>;
    fn program_files_dir(&mut self) -> SysResult<String>;
    fn program_data_dir(&mut self) -> SysResult<String>;
    /// Which of the installer's objects exist, given the two directories' paths.
    fn existing(&mut self, install_dir: &str, data_dir: &str) -> SysResult<Existing>;
    /// The install directory's parent's owner and writers.
    fn install_parent_security(&mut self, parent: &str) -> SysResult<Security>;
    /// The `--source` folder's and every object's below it, not entering a reparse point.
    fn source_security(&mut self, source: &str) -> SysResult<Vec<(String, Security)>>;
    /// Every reparse point below `--source`.
    fn source_reparse_points(&mut self, source: &str) -> SysResult<Vec<String>>;
    /// A recorded directory's owner, `None` if it doesn't exist.
    fn recorded_dir_owner(&mut self, path: &str) -> SysResult<Option<Principal>>;
    /// The manifest's text, `None` if there is none.
    fn read_manifest(&mut self, path: &str) -> SysResult<Option<String>>;
    /// The data directory as itself, never followed: whether it is a reparse point, and its security.
    fn kept_dir(&mut self, path: &str) -> SysResult<Option<(bool, Security)>>;
    /// The uninstaller's marker, looked at as itself, never followed, read from the handle that looked.
    fn kept_marker(&mut self, path: &str) -> SysResult<Marker>;
    /// The directory and every object below it, not entering a reparse point, and the reparse points.
    fn kept_tree(&mut self, dir: &str) -> SysResult<Walk>;
    /// The virtual display's facts.
    fn vdd(&mut self) -> SysResult<Vdd>;
    /// The catalog's signature, verified with no user interface; made only on a `trust` run.
    fn catalog(&mut self, path: &str) -> SysResult<Catalog>;
    /// Whether LocalMachine `TrustedPublisher` holds that thumbprint, read alone, so `check` on an Off install and the
    /// uninstaller's lines ask it of any recorded one without the device enumeration.
    fn trusted(&mut self, thumbprint: &str) -> SysResult<bool>;

    // What `check` and the uninstaller's lines read; `None` when the object doesn't exist.
    fn service_config(&mut self) -> SysResult<Option<ServiceConfig>>;
    fn rule_state(&mut self) -> SysResult<Option<RuleState>>;
    /// Each profile's enabled state and the local policy's modify state, printed after an install.
    fn firewall_state(&mut self) -> SysResult<FirewallState>;
    /// The Uninstall key's version and install directory.
    fn uninstall_key(&mut self) -> SysResult<Option<(String, String)>>;
    /// A file's or directory's owner and writers, not following a reparse point.
    fn security(&mut self, path: &str) -> SysResult<Option<Security>>;
    /// A file's SHA-256, in lowercase hex.
    fn file_sha256(&mut self, path: &str) -> SysResult<Option<String>>;

    // Changes, one per `Step` variant.
    fn create_dir(&mut self, path: &str, access: DirAccess) -> SysResult<()>;
    fn set_dir_access(&mut self, path: &str, access: DirAccess) -> SysResult<()>;
    fn write_manifest(&mut self, path: &str, text: &str) -> SysResult<()>;
    fn write_file(&mut self, from: &str, to: &str) -> SysResult<()>;
    fn delete_file(&mut self, path: &str) -> SysResult<Deleted>;
    fn remove_dir(&mut self, path: &str) -> SysResult<Deleted>;
    fn remove_tree(&mut self, path: &str) -> SysResult<Deleted>;
    fn enable_openh264(&mut self, target: &str) -> SysResult<()>;
    fn create_service(&mut self, command_line: &str) -> SysResult<()>;
    fn reconfigure_service(&mut self, command_line: &str) -> SysResult<()>;
    fn set_service_sid(&mut self) -> SysResult<()>;
    fn start_service(&mut self) -> SysResult<()>;
    fn stop_service(&mut self) -> SysResult<()>;
    fn delete_service(&mut self) -> SysResult<Deleted>;
    fn add_rule(&mut self, program: &str, scope: &Scope) -> SysResult<()>;
    fn update_rule(&mut self, scope: &Scope) -> SysResult<()>;
    fn remove_rule(&mut self) -> SysResult<()>;
    /// The key shows `version`; `commit` is the build the manifest records with it.
    fn write_uninstall_key(
        &mut self,
        version: &str,
        commit: &str,
        install_dir: &str,
    ) -> SysResult<()>;
    fn delete_uninstall_key(&mut self) -> SysResult<()>;
    fn delete_manifest(&mut self, path: &str) -> SysResult<()>;
    fn delete_at_restart(&mut self, path: &str) -> SysResult<()>;
    /// The kept marker, owned by Administrators: a plain file there is replaced, a directory or a reparse point
    /// refused, and nothing is written when the directory that would hold it is gone (#2049).
    fn write_kept_marker(&mut self, path: &str, text: &str) -> SysResult<()>;
    /// Sets the kept data directory's protected access list again, as `set_dir_access` does.
    fn adopt_data_dir(&mut self, path: &str) -> SysResult<()>;
    /// Adds the catalog's signer certificate alone, as a new entry.
    fn add_trust(&mut self, catalog: &str, thumbprint: &str) -> SysResult<TrustEntry>;
    /// An entry already gone is not an error.
    fn remove_trust(&mut self, thumbprint: &str) -> SysResult<()>;
    fn create_vdd_dir(&mut self) -> SysResult<()>;
    fn write_vdd_settings(&mut self, from: &str) -> SysResult<()>;
    /// Returns the new device's instance ID, and whether its registration succeeded.
    fn create_vdd_device(&mut self, inf: &str) -> SysResult<CreatedDevice>;
    fn install_vdd_package(&mut self, inf: &str) -> SysResult<InstalledPackage>;
    /// The three removals answer `AtRestart` when Windows asks for a restart (3010).
    fn remove_vdd_device(&mut self, instance_id: &str) -> SysResult<Deleted>;
    fn delete_vdd_package(&mut self, name: &str) -> SysResult<Deleted>;
    /// A file or folder that is a reparse point is left.
    fn remove_vdd_settings(&mut self) -> SysResult<Deleted>;
    /// Makes the protected copy of this program and returns the copy's path (`stage-uninstall`).
    fn stage_uninstall(&mut self) -> SysResult<String>;

    /// Runs `%SystemRoot%\System32\curl.exe` with `args`.
    fn fetch(&mut self, args: &[String]) -> SysResult<()>;
    /// Whether the console is a terminal.
    fn is_terminal(&mut self) -> bool;
    /// One line from the console, `None` at end of input.
    fn read_line(&mut self) -> SysResult<Option<String>>;
    /// Prints one line to the console.
    fn print(&mut self, line: &str);
}
