//! Preflight and the step lists.
//!
//! [`observe`] reads the machine through [`System`]; [`install`] and [`upgrade`] make no OS call: they turn what was
//! read and the operator's options into a first install's, an upgrade's or a reconfigure's steps, or into a
//! [`Refusal`] before any step.

use std::fmt;

use crate::args::{self, ArgsError, Scope};
use crate::manifest::{Manifest, ManifestError, Record, is_instance_id, is_published_name};
#[rustfmt::skip]
use crate::names::{DATA_DIR_NAME, INSTALL_DIR_NAME, PORT, RULE_NAME, SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME, UNINSTALL_KEY_NAME};
#[rustfmt::skip]
use crate::system::{Deleted, DirAccess, FirewallState, InstallationType, ModifyState, Observed, Principal, RECOVERY, RecordedDir, RuleState, SERVICE_ACCOUNT, Security, ServiceConfig, Step, SysResult, System, SystemError, TCP, Vdd};
#[rustfmt::skip]
use crate::system::{Below, Catalog, DisplayAdapter, Kept, Marker, TrustEntry, VddSource};
#[rustfmt::skip]
use crate::vdd::{self, CAT, DISPLAY_MODE_ARG, HARDWARE_ID, INF_ORIGINAL_NAME, MODE, SETTINGS_DIR, SETTINGS_FILE, SIGNER_THUMBPRINT};

/// The lowest Windows build the installer runs on.
pub const MIN_BUILD: u32 = 26100;
/// The manifest's file name in the install directory.
pub const MANIFEST_NAME: &str = "setup-manifest.txt";
/// The marker in the data directory, which an uninstall without `-Purge` writes last (#2049), and its first line.
pub const KEPT_MARKER_NAME: &str = "setup-kept.txt";
pub const KEPT_MARKER_HEADER: &str = "jdv-setup-kept\t1";

/// This build's commit, as the build's `JDV_SHA` gives it, else `unknown`: what the manifest records with the version.
pub const BUILD_COMMIT: &str = match option_env!("JDV_SHA") {
    Some(sha) => sha,
    None => "unknown",
};

/// The marker's text: the first line, then this build's version and commit, tab-separated.
pub fn kept_marker_text() -> String {
    format!(
        "{KEPT_MARKER_HEADER}\n{}\t{BUILD_COMMIT}\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// What the installer copies from `--source`: six files and three trees, the virtual display driver's among them
/// whatever the choice.
#[rustfmt::skip]
const SHIPPED: [&str; 9] = ["jdvd.exe", "jdv-agent.exe", "jdv-setup.exe", "uninstall.ps1", "LICENSE.txt", "NOTICE.txt", "web", "licenses", VDD_DIR];
/// The driver's folder in the zip and in the install directory.
const VDD_DIR: &str = "vdd";
/// The Basic Display Adapter's service, and the instance-ID prefix of the Microsoft Remote Display Adapter: two of
/// the adapters [`other_adapter`] lets pass (the prefix unverified until a machine records it with an RDP session
/// connected).
const BASIC_DISPLAY: &str = "BasicDisplay";
const REMOTE_DISPLAY_PREFIX: &str = r"SWD\REMOTEDISPLAYENUM\";

/// The SHA-256 of Cisco's `openh264-2.6.0-win64.dll`, decompressed: the pin. An upgrade compares the
/// recorded hash with it.
pub const OPENH264_PIN: &str = "2076cb5675ec6c1a4c70e7a2a322552f547b6eeed649d6dfcd9e02a543b24691";

/// The operator's options, as given, and the build being installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub source: String,
    /// The build being installed: `jdv-setup`'s own version and commit ([`BUILD_COMMIT`]).
    pub version: String,
    pub commit: String,
    /// The OpenH264 answer: `-OpenH264`, else the recorded answer, else the question's.
    pub openh264: bool,
    /// `-RemoteAddress`; `None` is refused on a first install and is the recorded value on an upgrade.
    pub remote_address: Option<String>,
    /// `-JdvdArgs`; `None` adds nothing on a first install and keeps the recorded value on an upgrade. The recorded
    /// value holds `--self-signed-ok` once `-SelfSignedOk` was given, so new arguments need the switch again.
    pub jdvd_args: Option<String>,
    /// `-VirtualDisplay`: `Some(true)` is `trust`, `Some(false)` Off; not given is Off on a first install.
    pub vdd_trust: Option<bool>,
    /// `-SelfSignedOk`: the operator accepts `jdvd`'s built-in self-signed certificate on every address.
    pub self_signed_ok: bool,
}

/// Why preflight stops the run before any change, each naming itself.
#[derive(Debug, Clone, PartialEq, Eq)]
#[rustfmt::skip]
pub enum Refusal {
    NotElevated,
    ServerCore,
    BuildTooOld(u32),
    /// The service, either directory, the firewall rule or the Uninstall key, present without the installer's manifest.
    Exists(String),
    /// An object a principal other than SYSTEM, Administrators or TrustedInstaller can write.
    Writer { path: String, principal: Principal },
    /// An object owned by such a principal, who can rewrite its access list.
    Owner { path: String, principal: Principal },
    /// A directory the manifest records, owned by neither Administrators nor SYSTEM (an upgrade's refusal).
    RecordedOwner { path: String, principal: Principal },
    /// A reparse point at or below `--source`.
    ReparsePoint(String),
    /// A file or tree the installer copies that `--source` doesn't hold.
    Missing(String),
    /// `-JdvdArgs` or `-RemoteAddress` refused, or a command line with no certificate and no `-SelfSignedOk`.
    Args(ArgsError),
    /// Why a new `trust` stops; its message adds that `-VirtualDisplay Off` installs without it.
    Vdd(String),
    /// A change of the choice or the pin while the manifest records virtual display items and the machine's were not read (#1712).
    VddUnread,
    /// A new `trust` while the manifest records the settings folder and it exists: an earlier run left it.
    VddLeft,
    /// The manifest at `manifest` records no service, build or Uninstall key (`lacks`): what an earlier run left, not an installation (#1712).
    NotInstalled { manifest: String, lacks: &'static str },
    /// A data directory with the uninstaller's marker that fails its check (#2049).
    NotAdopted { dir: String, cause: String },
}

#[rustfmt::skip]
impl From<ArgsError> for Refusal { fn from(e: ArgsError) -> Self { Self::Args(e) } }

use crate::access::principal_name as name;

impl fmt::Display for Refusal {
    #[rustfmt::skip]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const OURS: &str = "SYSTEM, Administrators or TrustedInstaller";
        match self {
            Self::NotElevated => f.write_str("not elevated: run the installer as an administrator"),
            Self::ServerCore => f.write_str("Server Core isn't supported: use Windows Server 2025 with Desktop Experience"),
            Self::BuildTooOld(b) => write!(f, "Windows build {b} is below {MIN_BUILD}"),
            Self::Exists(what) => write!(f, "{what} already exists without the installer's manifest"),
            Self::Writer { path, principal } => write!(f, "{path} is writable by {}, not only by {OURS}", name(principal)),
            Self::Owner { path, principal } => write!(f, "{path} is owned by {}, not by {OURS}", name(principal)),
            Self::RecordedOwner { path, principal } => write!(f, "{path} is owned by {}, not by Administrators or SYSTEM", name(principal)),
            Self::ReparsePoint(p) => write!(f, "{p} is a reparse point in --source"),
            Self::Missing(p) => write!(f, "{p} is missing from --source"),
            Self::Args(e) => e.fmt(f),
            Self::Vdd(cause) => write!(f, "virtual display: {cause}; -VirtualDisplay Off installs without it"),
            Self::VddUnread => f.write_str("virtual display: the manifest records its items and the machine's were not read, so its choice and pin stay"),
            Self::VddLeft => write!(f, "virtual display: directory {SETTINGS_DIR} exists, left by an earlier run: run with -VirtualDisplay Off to remove it, then -VirtualDisplay Trust; if Off leaves it (a reparse point, or files that aren't the installer's), remove it by hand"),
            Self::NotAdopted { dir, cause } => write!(f, "directory {dir} holds the uninstaller's marker but isn't adopted: {cause}"),
            Self::NotInstalled { manifest, lacks } => write!(f, "the manifest at {manifest} records no {lacks}: an earlier run left it, and it is not an installation to upgrade. First remove what it records, with the zip's jdv-setup.exe, elevated: jdv-setup.exe uninstall --manifest \"{manifest}\""),
        }
    }
}

impl std::error::Error for Refusal {}

#[rustfmt::skip]
fn trim(path: &str) -> &str { path.trim_end_matches(['\\', '/']) }
/// `dir\name`.
#[rustfmt::skip]
fn join(dir: &str, name: &str) -> String { format!(r"{}\{name}", trim(dir)) }

/// Everything preflight reads, `--source` included; elevation first, since a later read may need it.
#[rustfmt::skip]
pub fn observe(sys: &mut dyn System, source: &str) -> SysResult<Observed> {
    let source = trim(source);
    let (elevated, installation_type, build) = (sys.is_elevated()?, sys.installation_type()?, sys.build()?);
    let (program_files_dir, program_data_dir) = (sys.program_files_dir()?, sys.program_data_dir()?);
    let install_dir = join(&program_files_dir, INSTALL_DIR_NAME);
    let data_dir = join(&program_data_dir, DATA_DIR_NAME);
    let existing = sys.existing(&install_dir, &data_dir)?;
    let manifest = match sys.read_manifest(&join(&install_dir, MANIFEST_NAME))? {
        Some(text) => Some(Manifest::parse(&text, &program_files_dir, &program_data_dir).map_err(|e| SystemError(e.to_string()))?),
        None => None,
    };
    let kept = if existing.data_dir && manifest.is_none() { kept(sys, &data_dir)? } else { None };
    let mut recorded_dirs = Vec::new();
    for record in manifest.iter().flat_map(|m| &m.records) {
        if let Record::Dir(path) = record {
            recorded_dirs.push(RecordedDir { path: path.clone(), owner: sys.recorded_dir_owner(path)? });
        }
    }
    // Read only for an installation the manifest records, so a first install's refusal stays as it was. A service
    // installed before its SID type was set has none, which a reconfigure that changes nothing else sets.
    let ours = manifest.is_some();
    let service = if ours && existing.service { sys.service_config()? } else { None };
    let service_lacks_sid = service.as_ref().is_some_and(|s| !s.unrestricted_sid);
    let rule = if ours && existing.rule { sys.rule_state()? } else { None };
    let key = if ours && existing.uninstall_key { sys.uninstall_key()? } else { None };
    let install_parent = sys.install_parent_security(&program_files_dir)?;
    let (source_list, source_reparse_points) = (sys.source_security(source)?, sys.source_reparse_points(source)?);
    // What a run again compares, hashed only where nothing below `--source` is a link, which the plan refuses.
    let mut hashes = Vec::new();
    if ours && source_reparse_points.is_empty() {
        let files = shipped(&source_list, source, &install_dir).into_iter().filter(|(_, _, dir)| !dir).flat_map(|(from, to, _)| [from, to]);
        for path in files.chain([join(&install_dir, "openh264.dll")]) {
            let hash = sys.file_sha256(&path)?;
            hashes.push((path, hash));
        }
    }
    Ok(Observed {
        elevated, installation_type, build, existing, service_lacks_sid, install_parent, source: source_list, source_reparse_points,
        program_files_dir, program_data_dir, recorded_dirs, manifest, kept, service, rule, key, hashes,
        vdd: None, vdd_source: None, // read by `observe_vdd`, never for an Off run
    })
}

/// A kept data directory: the directory itself; only if it passes [`dir_ours`], its marker; only with one, one walk.
#[rustfmt::skip]
fn kept(sys: &mut dyn System, data_dir: &str) -> SysResult<Option<Kept>> {
    let Some((reparse_point, security)) = sys.kept_dir(data_dir)? else { return Ok(None) };
    let below = match dir_ours(reparse_point, &security) {
        true => Some(match sys.kept_marker(&join(data_dir, KEPT_MARKER_NAME))? {
            Marker::Absent => Below { marker: Marker::Absent, objects: Vec::new(), reparse_points: Vec::new() },
            marker => { let (objects, reparse_points) = sys.kept_tree(data_dir)?; Below { marker, objects, reparse_points } }
        }),
        false => None,
    };
    Ok(Some(Kept { reparse_point, security, below }))
}

/// The check of a kept data directory itself: no reparse point, owned by Administrators, and every allow entry
/// (inherit-only ones included) naming SYSTEM or Administrators.
#[rustfmt::skip]
fn dir_ours(reparse_point: bool, s: &Security) -> bool {
    let ours = |p: &Principal| matches!(p, Principal::System | Principal::Administrators);
    !reparse_point && s.owner == Principal::Administrators && s.writers.iter().all(|w| ours(&w.principal)) && s.readers.iter().all(ours)
}

/// Reads the virtual display's facts into `obs`. Call it only when the choice can be `trust`, the virtual display's
/// question can be asked or the manifest records virtual display items: never for an Off run, and never before
/// the arguments are parsed (#1712). With `trust`, also `--source`'s `vdd\`: each file's SHA-256, then the catalog's
/// signature, only if the catalog is the pinned file.
#[rustfmt::skip]
pub fn observe_vdd(sys: &mut dyn System, obs: &mut Observed, source: &str, trust: bool) -> SysResult<()> {
    obs.vdd = Some(sys.vdd()?);
    if !trust { return Ok(()); }
    let dir = join(source, VDD_DIR);
    let sha256 = vdd::FILES.iter().map(|f| sys.file_sha256(&join(&dir, f.name))).collect::<SysResult<Vec<_>>>()?;
    let pinned = vdd::FILES.iter().zip(&sha256).any(|(f, h)| *f == CAT && h.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(CAT.sha256)));
    let catalog = if pinned { Some(sys.catalog(&join(&dir, CAT.name))?) } else { None };
    obs.vdd_source = Some(VddSource { sha256, catalog });
    Ok(())
}

/// An adapter that rules the virtual display out: a present Display-class device that is not served by the Basic
/// Display Adapter's service, the driver's own (hardware ID `Root\MttVDD`) or the Remote Display Adapter (by
/// instance-ID prefix), each compared without case. A new `trust` is refused on it, and the question isn't asked.
#[rustfmt::skip]
pub fn other_adapter(v: &Vdd) -> Option<&DisplayAdapter> {
    v.adapters.iter().find(|a| !(a.service.eq_ignore_ascii_case(BASIC_DISPLAY) || a.hardware_ids.iter().any(|h| h.eq_ignore_ascii_case(HARDWARE_ID))
        || a.instance_id.to_ascii_uppercase().starts_with(REMOTE_DISPLAY_PREFIX)))
}

/// Preflight for `trust`, each refusal naming its cause: for a `new` one only, no adapter [`other_adapter`] finds;
/// then no virtual display device, driver package or settings folder the manifest doesn't record; each file of
/// `--source`'s `vdd\` at its pin; and the catalog's signature valid on this machine, by the pinned signer.
/// A `new` one also stops at a settings folder the manifest records: `CreateVddDir` would fail on
/// it after `AddTrust` had granted trust. A re-pin's folder is recorded and in use, and its removal comes first.
#[rustfmt::skip]
fn trust_check(obs: &Observed, source: &str, new: bool) -> Result<(), Refusal> {
    let refuse = |cause: String| Err(Refusal::Vdd(cause));
    let (Some(src), Some(v)) = (&obs.vdd_source, &obs.vdd) else { return refuse("its facts were not read".into()) };
    if let Some(a) = other_adapter(v).filter(|_| new) {
        return refuse(format!("this machine has a display adapter other than the Basic Display Adapter ({})", if a.name.is_empty() { &a.instance_id } else { &a.name }));
    }
    let recorded = |r: &Record| obs.manifest.iter().any(|m| m.records.contains(r));
    let unrecorded = v.devices.iter().map(|d| (Record::VddDevice(d.instance_id.clone()), format!("device {} with hardware ID {HARDWARE_ID}", d.instance_id)))
        .chain(v.packages.iter().map(|p| (Record::VddPackage(p.clone()), format!("driver package {p} ({INF_ORIGINAL_NAME})"))))
        .chain(v.dir_exists.then(|| (Record::VddDir(SETTINGS_DIR.into()), format!("directory {SETTINGS_DIR}"))))
        .find(|(r, _)| !recorded(r));
    if let Some((_, what)) = unrecorded { return refuse(format!("{what} exists and the manifest doesn't record it")); }
    if new && v.dir_exists { return Err(Refusal::VddLeft); }
    for (i, file) in vdd::FILES.iter().enumerate() {
        let path = join(&join(source, VDD_DIR), file.name);
        match src.sha256.get(i).and_then(|h| h.as_deref()) {
            None => return refuse(format!("{path} is missing from --source")),
            Some(h) if !h.eq_ignore_ascii_case(file.sha256) => return refuse(format!("{path} has SHA-256 {h}, not its pin {}", file.sha256)),
            Some(_) => {}
        }
    }
    match &src.catalog {
        Some(Catalog { status: Ok(()), signer_thumbprint: Some(t) }) if t == SIGNER_THUMBPRINT => Ok(()),
        Some(Catalog { status: Err(status), .. }) => refuse(format!("{}'s signature isn't valid on this machine: {status}", CAT.name)),
        Some(c) => refuse(format!("{}'s signer is {}, not the pinned {SIGNER_THUMBPRINT}", CAT.name, c.signer_thumbprint.as_deref().unwrap_or("unknown"))),
        None => refuse(format!("{}'s signature was not read", CAT.name)),
    }
}

/// The trust step, left out when the certificate is there already (it is then recorded `found`), then the driver's
/// steps, from the install directory's `vdd\` copy: trust, then the settings folder and file, the device, the package.
#[rustfmt::skip]
fn vdd_steps(install_dir: &str, trusted: bool) -> Vec<Step> {
    let at = |name: &str| join(&join(install_dir, VDD_DIR), name);
    let trust = (!trusted).then(|| Step::AddTrust { catalog: at(CAT.name), thumbprint: SIGNER_THUMBPRINT.into() });
    trust.into_iter().chain([Step::CreateVddDir, Step::WriteVddSettings { from: at(vdd::SETTINGS.name) },
        Step::CreateVddDevice { inf: at(vdd::INF.name) }, Step::InstallVddPackage { inf: at(vdd::INF.name) }]).collect()
}

/// The service's command line; on a `trust` run `--display-mode 1920x1080` follows the installer's other
/// arguments and comes before the operator's.
#[rustfmt::skip]
fn command_line(install_dir: &str, data_dir: &str, tokens: &[String], trust: bool) -> String {
    let mode = if trust { vec![DISPLAY_MODE_ARG.to_owned(), MODE.to_owned()] } else { Vec::new() };
    args::command_line(install_dir, data_dir, &[mode.as_slice(), tokens].concat())
}

/// Refuses an object that a principal other than SYSTEM, Administrators or TrustedInstaller can write: by an entry
/// that isn't inherit-only, or as its owner unless an OWNER RIGHTS entry withholds write-DAC.
#[rustfmt::skip]
pub fn refuse_writable(path: &str, s: &Security) -> Result<(), Refusal> {
    let ours = |p: &Principal| !matches!(p, Principal::Other(_));
    if !ours(&s.owner) && !s.owner_rights_withhold_write_dac {
        return Err(Refusal::Owner { path: path.into(), principal: s.owner.clone() });
    }
    match s.writers.iter().find(|w| !w.inherit_only && !ours(&w.principal)) {
        Some(w) => Err(Refusal::Writer { path: path.into(), principal: w.principal.clone() }),
        None => Ok(()),
    }
}

/// Preflight (a scope not given is refused: `-RemoteAddress`, or `Any` in so many words), then the first install's
/// steps, in this order: the install directory, the manifest, the shipped files
/// and trees, the data directory (or a kept one adopted, its marker deleted), OpenH264 and the virtual display when
/// chosen, the service and its SID type, the rule, the Uninstall key, and the service's start. Each directory is
/// created by one step that carries its security descriptor.
#[rustfmt::skip]
pub fn install(obs: &Observed, opts: &Options) -> Result<Vec<Step>, Refusal> {
    machine_check(obs)?;
    let tokens = args::certified(args::parse_jdvd_args(opts.jdvd_args.as_deref().unwrap_or(""))?, opts.self_signed_ok)?;
    let scope = args::parse_scope(opts.remote_address.as_deref().ok_or(ArgsError::NoScope)?)?;
    let install_dir = join(&obs.program_files_dir, INSTALL_DIR_NAME);
    let data_dir = join(&obs.program_data_dir, DATA_DIR_NAME);
    let e = obs.existing;
    // A kept data directory that fails its own check, or holds no marker, gets the plain `Exists` refusal.
    let adopt = obs.kept.as_ref().and_then(|k| k.below.as_ref()).filter(|b| e.data_dir && b.marker != Marker::Absent);
    if let Some((_, what)) = [
        (e.service, format!("service {SERVICE_NAME}")),
        (e.install_dir, format!("directory {install_dir}")),
        (e.data_dir && adopt.is_none(), format!("directory {data_dir}")),
        (e.rule, format!("firewall rule {RULE_NAME}")),
        (e.uninstall_key, format!("Uninstall key {UNINSTALL_KEY_NAME}")),
    ].into_iter().find(|(there, _)| *there) {
        return Err(Refusal::Exists(what));
    }
    if let Some(kept) = adopt { adopt_check(kept, &data_dir)?; }
    let shipped = source_check(obs, opts)?;
    let trust = opts.vdd_trust == Some(true);
    if trust { trust_check(obs, trim(&opts.source), true)?; }

    let mut steps = vec![
        Step::CreateDir { path: install_dir.clone(), access: DirAccess::Install },
        Step::WriteManifest { path: join(&install_dir, MANIFEST_NAME) },
    ];
    for (from, to, is_dir) in shipped {
        steps.push(if is_dir { Step::CreateDir { path: to, access: DirAccess::Install } } else { Step::WriteFile { from, to } });
    }
    match adopt { // the manifest records the directory before the marker goes
        Some(_) => steps.extend([Step::AdoptDataDir { path: data_dir.clone() }, Step::DeleteFile { path: join(&data_dir, KEPT_MARKER_NAME) }]),
        None => steps.push(Step::CreateDir { path: data_dir.clone(), access: DirAccess::Data }),
    }
    if opts.openh264 {
        steps.push(Step::EnableOpenH264 { target: join(&install_dir, "openh264.dll") });
    }
    if trust { steps.extend(vdd_steps(&install_dir, obs.vdd.as_ref().is_some_and(|v| v.trusted))); }
    steps.extend([
        Step::CreateService { command_line: command_line(&install_dir, &data_dir, &tokens, trust) },
        Step::SetServiceSid,
        Step::AddRule { program: join(&install_dir, "jdvd.exe"), scope },
        Step::WriteUninstallKey { version: opts.version.clone(), commit: opts.commit.clone(), install_dir },
        Step::StartService,
    ]);
    Ok(steps)
}

/// The check below a kept data directory that passed [`dir_ours`] and holds a marker (#2049): the marker a plain
/// file of at most 1024 bytes whose first line is the uninstaller's; no reparse point below the directory; and
/// [`refuse_writable`]'s rule for everything below.
#[rustfmt::skip]
fn adopt_check(kept: &Below, data_dir: &str) -> Result<(), Refusal> {
    let refuse = |cause: String| Err(Refusal::NotAdopted { dir: data_dir.into(), cause });
    let marker = join(data_dir, KEPT_MARKER_NAME);
    match &kept.marker {
        Marker::Text(t) if t.len() <= 1024 && t.lines().next() == Some(KEPT_MARKER_HEADER) => {}
        Marker::Text(_) => return refuse(format!("{marker} isn't the uninstaller's marker")),
        Marker::NotAFile | Marker::Absent => return refuse(format!("{marker} is a directory or a reparse point, not a file")),
    }
    if let Some(p) = kept.reparse_points.first() { return refuse(format!("{p} is a reparse point")); }
    let mut below = kept.objects.iter().filter(|(p, _)| !p.eq_ignore_ascii_case(data_dir));
    below.try_for_each(|(p, s)| refuse_writable(p, s).or_else(|r| refuse(r.to_string())))
}

/// Preflight's checks of the machine itself: elevated, not Server Core, and a build of at least [`MIN_BUILD`].
#[rustfmt::skip]
fn machine_check(obs: &Observed) -> Result<(), Refusal> {
    if !obs.elevated { return Err(Refusal::NotElevated); }
    if obs.installation_type == InstallationType::ServerCore { return Err(Refusal::ServerCore); }
    if obs.build < MIN_BUILD { return Err(Refusal::BuildTooOld(obs.build)); }
    Ok(())
}

/// The parent's and `--source`'s checks ([`refuse_writable`], and no reparse point in `--source`), then what
/// `--source` holds of SHIPPED, by path (so a directory comes before what is in it), each as its source, its target
/// in the install directory and whether it is a directory.
#[rustfmt::skip]
fn source_check(obs: &Observed, opts: &Options) -> Result<Vec<(String, String, bool)>, Refusal> {
    refuse_writable(&obs.program_files_dir, &obs.install_parent)?;
    obs.source.iter().try_for_each(|(path, security)| refuse_writable(path, security))?;
    if let Some(p) = obs.source_reparse_points.first() { return Err(Refusal::ReparsePoint(p.clone())); }
    let (source, install_dir) = (trim(&opts.source), join(&obs.program_files_dir, INSTALL_DIR_NAME));
    let shipped = shipped(&obs.source, source, &install_dir);
    if let Some(name) = SHIPPED.iter().find(|n| !shipped.iter().any(|(_, to, _)| to.eq_ignore_ascii_case(&join(&install_dir, n)))) {
        return Err(Refusal::Missing(join(source, name)));
    }
    Ok(shipped)
}

/// What `source` (the listing of `--source`, at `dir`) holds of SHIPPED, by path, each as its source, its target in
/// `install_dir` and whether it is a directory.
#[rustfmt::skip]
fn shipped(source: &[(String, Security)], dir: &str, install_dir: &str) -> Vec<(String, String, bool)> {
    let mut shipped: Vec<(&str, &str)> = source.iter().filter_map(|(p, _)| {
        let rel = p.strip_prefix(dir)?.strip_prefix('\\')?;
        let top = rel.split('\\').next()?;
        SHIPPED.iter().any(|s| s.eq_ignore_ascii_case(top)).then_some((p.as_str(), rel))
    }).collect();
    shipped.sort_unstable();
    shipped.into_iter().map(|(from, rel)| {
        let below = |(p, _): &(String, Security)| p.strip_prefix(from).is_some_and(|r| r.starts_with('\\'));
        (from.to_owned(), join(install_dir, rel), source.iter().any(below))
    }).collect()
}

/// Whether `path` is `root` or lies below it on a component boundary, compared case-insensitively.
fn under(path: &str, root: &str) -> bool {
    let (p, r) = (path.to_ascii_uppercase(), trim(root).to_ascii_uppercase());
    p == r
        || p.strip_prefix(&r)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// Preflight, then an upgrade's steps (another recorded build) or a reconfigure's (the same build, no file
/// written), the service stopped first and started last. Options not given keep their recorded values, and
/// `-RemoteAddress Any` resets the scope; with no scope recorded and none given, the run is refused. The command
/// line gains the installer's `--listen` where the recorded arguments have none, and is refused with no certificate
/// and no `-SelfSignedOk`, recorded or given. A recorded directory owned by neither Administrators nor SYSTEM
/// refuses before any step; the others get their access list again, or the first install's one-call create if now
/// missing.
/// The service is reconfigured in place, never deleted, and given its SID type.
///
/// The same build again repairs what the machine lacks, whatever the manifest records: a shipped file missing or
/// unlike the zip's is written again; a service that is gone is created (with no stop first), one set otherwise
/// reconfigured; a rule that is gone is added, one changed beyond its scope removed and added again; the key is written.
/// A reconfigure that changes nothing and finds nothing to repair, its SID type already unrestricted, has no step.
///
/// The virtual display: a choice not given is the recorded one. Off to `trust` is the first install's preflight and
/// steps; `trust` to Off is the removal of what the manifest records, which an explicit Off over a recorded Off
/// redoes for what an undo left; `trust` kept has no step under the recorded
/// catalog pin, and under another the recorded driver's removal, the new files, the removal of an `added` certificate
/// of an earlier pin, then the first install's steps. The caller reads the facts first ([`observe_vdd`]).
#[rustfmt::skip]
pub fn upgrade(obs: &Observed, manifest: &Manifest, opts: &Options) -> Result<Vec<Step>, Refusal> {
    upgrade_from(obs, manifest, opts, &vdd::PAST_SIGNER_THUMBPRINTS)
}

/// [`upgrade`], given the signer thumbprints earlier builds pinned (`vdd::PAST_SIGNER_THUMBPRINTS`), so a test can name one.
#[rustfmt::skip]
pub fn upgrade_from(obs: &Observed, manifest: &Manifest, opts: &Options, past: &[&str]) -> Result<Vec<Step>, Refusal> {
    machine_check(obs)?;
    // #1712: a manifest an unreadable rollback kept, or a killed install left, is not an installation. Going on would
    // run every step up to `ReconfigureService`, a new `trust`'s `AddTrust` among them, and fail there.
    let has = |is: fn(&Record) -> bool| manifest.records.iter().any(is);
    let needs = [(has(|r| matches!(r, Record::Service(_))), "service"), (has(|r| matches!(r, Record::Build { .. })), "build"), (has(|r| matches!(r, Record::Key(_))), "Uninstall key")];
    if let Some((_, lacks)) = needs.into_iter().find(|(has, _)| !has) {
        return Err(Refusal::NotInstalled { manifest: join(&join(&obs.program_files_dir, INSTALL_DIR_NAME), MANIFEST_NAME), lacks });
    }
    for d in &obs.recorded_dirs {
        if let Some(p) = d.owner.as_ref().filter(|p| !matches!(p, Principal::Administrators | Principal::System)) {
            return Err(Refusal::RecordedOwner { path: d.path.clone(), principal: p.clone() });
        }
    }
    // What the manifest records: the last record of each kind.
    let (mut was_build, mut was_args, mut was_scope, mut was_h264, mut was_trust, mut was_pin) = (None, "", None, None, false, None);
    for r in &manifest.records {
        match r {
            Record::Build { version, commit } => was_build = Some((version.as_str(), commit.as_str())),
            Record::JdvdArgs(s) => was_args = s,
            Record::RemoteAddress(s) => was_scope = Some(s.as_str()),
            Record::OpenH264 { on, sha256 } => was_h264 = Some((*on, sha256.as_deref())),
            Record::Vdd { trust, catalog_sha256 } => (was_trust, was_pin) = (*trust, catalog_sha256.as_deref()),
            _ => {}
        }
    }
    let was_tokens = args::parse_jdvd_args(was_args)?;
    let tokens = args::certified(opts.jdvd_args.as_deref().map_or(Ok(was_tokens.clone()), args::parse_jdvd_args)?, opts.self_signed_ok)?;
    // A manifest that records no scope wants one given, as a first install does.
    let was_scope = was_scope.map(args::parse_scope).transpose()?;
    let scope = opts.remote_address.as_deref().map(args::parse_scope).transpose()?.or_else(|| was_scope.clone()).ok_or(ArgsError::NoScope)?;
    let shipped = source_check(obs, opts)?;
    // `redo`: the choice changes, or `trust` is kept under another catalog pin, which is another build.
    let trust = opts.vdd_trust.unwrap_or(was_trust);
    let repin = trust && was_trust && !was_pin.is_some_and(|pin| pin.eq_ignore_ascii_case(CAT.sha256));
    let redo = trust != was_trust || repin;
    // Unread, a removal would skip the device and the package and still record the change (#1712).
    let items = |r: &Record| matches!(r, Record::VddCert { .. } | Record::VddDir(_) | Record::VddFile(_) | Record::VddDevice(_) | Record::VddPackage(_));
    // `left`: an explicit Off over a recorded Off, with an item an undo left still recorded. A certificate
    // recorded `found` is not one: no removal touches it, and its record stays under Off.
    let left = opts.vdd_trust == Some(false) && !was_trust && manifest.records.iter().any(|r| items(r) && !matches!(r, Record::VddCert { added: false, .. }));
    if (redo || left) && obs.vdd.is_none() && manifest.records.iter().any(items) { return Err(Refusal::VddUnread); }
    if trust && redo { trust_check(obs, trim(&opts.source), !was_trust)?; }
    // `vdd_undo`'s removal of what is recorded, but the pin's own certificate on a `trust` run; a certificate's goes after the new files.
    let (certs, driver): (Vec<Step>, Vec<Step>) = (redo || left).then(|| vdd_undo(manifest, obs.vdd.as_ref(), past)).into_iter().flatten()
        .filter(|s| !(trust && matches!(s, Step::RemoveTrust { thumbprint } if thumbprint == SIGNER_THUMBPRINT)))
        .partition(|s| matches!(s, Step::RemoveTrust { .. }));
    let redo = redo || !(certs.is_empty() && driver.is_empty()); // leftovers the gates let go: a run; none: nothing to change
    // #13: dev builds share a version, so the build is its version and its commit. A build without `JDV_SHA`
    // records `unknown`, compared as any commit: over a known commit it writes the files again, and over
    // `unknown` with the same version it is the same build, so running the same installer again stays a reconfigure.
    let is_upgrade = was_build != Some((opts.version.as_str(), opts.commit.as_str())) || repin;
    let install_dir = join(&obs.program_files_dir, INSTALL_DIR_NAME);
    let data_dir = join(&obs.program_data_dir, DATA_DIR_NAME);
    let (target, manifest_path) = (join(&install_dir, "openh264.dll"), join(&install_dir, MANIFEST_NAME));
    let exists = |path: &str| obs.recorded_dirs.iter().any(|d| d.owner.is_some() && d.path.eq_ignore_ascii_case(path));
    // A run again repairs what is gone or changed: a file unlike the zip's, the service, the rule or the key.
    let hash = |p: &str| obs.hashes.iter().find(|(q, _)| q.eq_ignore_ascii_case(p)).and_then(|(_, h)| h.as_deref());
    let same = |p: &str, want: &str| hash(p).is_some_and(|h| h.eq_ignore_ascii_case(want));
    let repairs: Vec<Step> = shipped.iter().filter(|(from, to, is_dir)| !is_upgrade && !is_dir && hash(from).is_some_and(|h| !same(to, h)))
        .map(|(from, to, _)| Step::WriteFile { from: from.clone(), to: to.clone() }).collect();
    let line = command_line(&install_dir, &data_dir, &tokens, trust);
    let service_off = obs.service.as_ref().is_none_or(|s| !service_differs(s, &line).is_empty());
    let program = join(&install_dir, "jdvd.exe");
    let rule_off = obs.rule.as_ref().map(|r| rule_differs(r, &program, &scope));
    let key_off = obs.key.as_ref().is_none_or(|(v, d)| v != &opts.version || !d.eq_ignore_ascii_case(&install_dir));
    let rule = match rule_off.as_deref() {
        None => vec![Step::AddRule { program, scope: scope.clone() }],
        Some([] | ["remote addresses"]) => vec![Step::UpdateRule { scope: scope.clone() }],
        Some(_) => vec![Step::RemoveRule, Step::AddRule { program, scope: scope.clone() }],
    };
    let rule_off = rule_off.is_none_or(|d| !d.is_empty());

    let mut steps = [obs.service.as_ref().map(|_| Step::StopService).into_iter().collect(), driver].concat();
    if is_upgrade {
        for (from, to, is_dir) in shipped {
            if !is_dir {
                steps.push(Step::WriteFile { from, to });
            } else if !exists(&to) {
                steps.push(Step::CreateDir { path: to, access: DirAccess::Install });
            }
        }
        let written = |p: &str| steps.iter().any(|s| matches!(s, Step::WriteFile { to, .. } if to.eq_ignore_ascii_case(p)));
        let lacked: Vec<Step> = manifest.records.iter().filter_map(|r| match r {
            Record::File(p) if !written(p) && ![&target, &manifest_path].iter().any(|t| t.eq_ignore_ascii_case(p)) => {
                Some(Step::DeleteFile { path: p.clone() })
            }
            _ => None,
        }).collect();
        steps.extend(lacked);
    }
    let mut created = false;
    for d in &obs.recorded_dirs {
        let access = if under(&d.path, &data_dir) { DirAccess::Data } else { DirAccess::Install };
        let made = |s: &Step| matches!(s, Step::CreateDir { path, .. } if path.eq_ignore_ascii_case(&d.path));
        if d.owner.is_some() {
            steps.push(Step::SetDirAccess { path: d.path.clone(), access });
        } else if !steps.iter().any(made) {
            steps.push(Step::CreateDir { path: d.path.clone(), access });
            created = true;
        }
    }
    steps.extend(repairs.iter().cloned()); // after the directories they are in
    let h264 = match (opts.openh264, was_h264) {
        (true, Some((true, Some(pin)))) if pin.eq_ignore_ascii_case(OPENH264_PIN) && same(&target, pin) => None,
        (true, _) => Some(Step::EnableOpenH264 { target }),
        (false, Some((true, _))) => Some(Step::DeleteFile { path: target }),
        (false, _) => None,
    };
    let repair = !repairs.is_empty() || service_off || rule_off || key_off;
    if !(is_upgrade || created || h264.is_some() || tokens != was_tokens || Some(&scope) != was_scope.as_ref() || redo || obs.service_lacks_sid || repair) {
        return Ok(Vec::new());
    }
    steps.extend(h264.into_iter().chain(certs));
    if trust && redo { steps.extend(vdd_steps(&install_dir, obs.vdd.as_ref().is_some_and(|v| v.trusted))); }
    // A service deleted since is created again, with the first install's settings.
    steps.push(match obs.service { Some(_) => Step::ReconfigureService { command_line: line }, None => Step::CreateService { command_line: line } });
    steps.push(Step::SetServiceSid);
    steps.extend(rule);
    steps.extend([
        Step::WriteUninstallKey { version: opts.version.clone(), commit: opts.commit.clone(), install_dir },
        Step::StartService,
    ]);
    Ok(steps)
}

/// The change list: one line per step.
pub fn change_list(steps: &[Step]) -> String {
    steps.iter().map(|s| format!("{s}\n")).collect()
}

/// The uninstall list, from the manifest only, refusing what [`Manifest::parse`] refuses, for which it
/// takes the two parents. Stop and delete the service; remove the rule; delete `openh264.dll`; each recorded file,
/// then each recorded directory once empty, deepest first; the data directory with `purge`; the key; the manifest
/// and the install directory; without `purge`, the marker in the kept data directory, last.
/// After the rule comes the virtual display's removal ([`vdd_undo`]), gated on `seen`: the machine as [`vdd_now`] read it.
/// Unread (`None`) with a device or a package recorded, the list ends by keeping the manifest instead, and its run
/// fails ([`left`]): both stay, recorded, for an uninstall that can read the machine.
#[rustfmt::skip]
pub fn uninstall(manifest: &Manifest, purge: bool, program_files: &str, program_data: &str, seen: Option<&Vdd>) -> Result<Vec<Step>, ManifestError> {
    let m = Manifest::parse(&manifest.to_text()?, program_files, program_data)?;
    Ok(undo(&m, purge, &join(program_files, INSTALL_DIR_NAME), &join(program_data, DATA_DIR_NAME), seen))
}

/// What the machine shows of the virtual display now, for a removal's gate (#1712): read only when `m` records a
/// device or a package, so a run with neither never depends on the enumeration (`None`). Unread, nothing is shown to
/// be the installer's: the error says both are left, for the caller to report, and the removal then gets `None`.
#[rustfmt::skip]
pub fn vdd_now(sys: &mut dyn System, m: &Manifest) -> SysResult<Option<Vdd>> {
    if !m.records.iter().any(|r| matches!(r, Record::VddDevice(_) | Record::VddPackage(_))) { return Ok(None); }
    sys.vdd().map(Some).map_err(|e| SystemError(format!("the virtual display's device and package, if any, are left: {e}")))
}

/// What an uninstall that kept the manifest at `path` says last: the device and the package `m`
/// records, left on the machine, and how to remove them once it can be read. The installed copy is gone by then.
#[rustfmt::skip]
pub fn left(m: &Manifest, path: &str) -> String {
    let items: Vec<String> = m.records.iter().filter_map(|r| match r {
        Record::VddDevice(id) => Some(format!("device {id}")), Record::VddPackage(n) => Some(format!("driver package {n}")), _ => None,
    }).collect();
    format!("{} left on this machine and still recorded: its devices and driver packages couldn't be read. Once they can, remove them with the zip's jdv-setup.exe, elevated: jdv-setup.exe uninstall --manifest \"{path}\"", items.join(" and "))
}

/// The virtual display items `m` records, removed device first and certificate last, each only while provably the
/// installer's (#1712): the device and the package while `seen` lists them, so by hardware ID `Root\MttVDD` and store
/// INF `mttvdd.inf` (`None`: the machine unread, so both stay); the settings file and folder; a certificate only when
/// recorded `added` under the pin or one of `past`: never `found`, never recorded both ways, never other hex digits.
#[rustfmt::skip]
fn vdd_undo(m: &Manifest, seen: Option<&Vdd>, past: &[&str]) -> Vec<Step> {
    let device = |id: &str| seen.is_some_and(|v| v.devices.iter().any(|d| d.instance_id.eq_ignore_ascii_case(id)));
    let package = |name: &str| seen.is_some_and(|v| v.packages.iter().any(|p| p.eq_ignore_ascii_case(name)));
    let found = |t: &str| m.records.iter().any(|r| matches!(r, Record::VddCert { thumbprint, added: false } if thumbprint == t));
    let mut steps: Vec<(u8, Step)> = m.records.iter().filter_map(|r| match r {
        Record::VddDevice(id) if device(id) => Some((0, Step::RemoveVddDevice { instance_id: id.clone() })),
        Record::VddPackage(n) if package(n) => Some((1, Step::DeleteVddPackage { name: n.clone() })),
        Record::VddDir(_) | Record::VddFile(_) => Some((2, Step::RemoveVddSettings)),
        Record::VddCert { thumbprint: t, added: true } if (t == SIGNER_THUMBPRINT || past.contains(&t.as_str())) && !found(t) => Some((3, Step::RemoveTrust { thumbprint: t.clone() })),
        _ => None,
    }).collect();
    steps.sort_by_key(|(order, _)| *order);
    steps.dedup(); // the folder's record and the file's are one step
    steps.into_iter().map(|(_, step)| step).collect()
}

/// `seen`: what the machine shows now, which gates the virtual display's removal, after the service's stop. Unread
/// with a device or a package recorded, the manifest and its directory stay ([`Step::KeepManifest`]).
#[rustfmt::skip]
fn undo(m: &Manifest, purge: bool, install_dir: &str, data_dir: &str, seen: Option<&Vdd>) -> Vec<Step> {
    let has = |f: &dyn Fn(&Record) -> bool| m.records.iter().any(f);
    let recorded = |dir: &str| has(&|r| matches!(r, Record::Dir(p) if p.eq_ignore_ascii_case(dir)));
    let mut steps = Vec::new();
    if has(&|r| matches!(r, Record::Service(_))) { steps.extend([Step::StopService, Step::DeleteService]); }
    if has(&|r| matches!(r, Record::Rule(_))) { steps.push(Step::RemoveRule); }
    steps.extend(vdd_undo(m, seen, &vdd::PAST_SIGNER_THUMBPRINTS));
    if has(&|r| matches!(r, Record::OpenH264 { on: true, .. })) { steps.push(Step::DeleteFile { path: join(install_dir, "openh264.dll") }); }
    let ours = |p: &&String| !under(p, data_dir) && !p.eq_ignore_ascii_case(install_dir);
    steps.extend(m.records.iter().filter_map(|r| if let Record::File(p) = r { Some(p) } else { None }).filter(ours).map(|p| Step::DeleteFile { path: p.clone() }));
    let mut dirs: Vec<_> = m.records.iter().filter_map(|r| if let Record::Dir(p) = r { Some(p) } else { None }).filter(ours).collect();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.len()));
    steps.extend(dirs.into_iter().map(|p| Step::RemoveDir { path: p.clone() }));
    if purge && recorded(data_dir) { steps.push(Step::RemoveTree { path: data_dir.into() }); }
    if has(&|r| matches!(r, Record::Key(_))) { steps.push(Step::DeleteUninstallKey); }
    let path = join(install_dir, MANIFEST_NAME);
    if seen.is_none() && has(&|r| matches!(r, Record::VddDevice(_) | Record::VddPackage(_))) { steps.push(Step::KeepManifest { path }); return steps; }
    steps.push(Step::DeleteManifest { path });
    if recorded(install_dir) { steps.push(Step::RemoveDir { path: install_dir.into() }); }
    if !purge && recorded(data_dir) { steps.push(Step::WriteKeptMarker { path: join(data_dir, KEPT_MARKER_NAME) }); }
    steps
}

/// What a run came to: `Restart` when a step waits for a restart (a delete or a removal, or the driver package's
/// install), `Failed` with step and cause.
#[derive(Debug, Clone, PartialEq, Eq)]
#[rustfmt::skip]
pub enum Outcome { Done, Restart, Failed(String) }

impl Outcome {
    #[rustfmt::skip]
    pub fn code(&self) -> i32 { match self { Self::Done => 0, Self::Restart => 3010, Self::Failed(_) => 1 } }
}

/// Applies `steps` in order, rewriting the manifest after each once it exists, up to the first failure; a
/// failed first install (its steps write the manifest) then runs the uninstall list over the manifest, with purge
/// unless the install adopted a kept data directory, which then stays.
/// On an upgrade or reconfigure (a list that reconfigures the service) a failed virtual display step turns the
/// virtual display off instead ([`vdd_off`]). So does a failed `ReconfigureService` on an Off-to-
/// `trust` list (#1835): the manifest recorded no `trust` when the list began, and the driver's
/// steps ran before it, after `AddTrust` or, the certificate found there, without it. On a list that began under
/// `trust` (kept, or a re-pin) and on a plain upgrade that failure removes nothing. Any other failure of an upgrade
/// or reconfigure after its stop starts the service again, the cause saying whether that worked. In any other list
/// a failed settings removal is still followed by the list's certificate removal; and a list that keeps the manifest
/// ends failed.
#[rustfmt::skip]
pub fn run(steps: &[Step], sys: &mut dyn System, manifest: &mut Manifest) -> Outcome {
    let path = steps.iter().find_map(|s| match s {
        Step::WriteManifest { path } | Step::DeleteManifest { path } | Step::KeepManifest { path } => Some(path.clone()),
        Step::WriteUninstallKey { install_dir, .. } => Some(join(install_dir, MANIFEST_NAME)), _ => None,
    }).unwrap_or_default();
    run_at(steps, sys, manifest, path)
}

/// [`run`] with the manifest's path given, since an undo's steps name none.
#[rustfmt::skip]
fn run_at(steps: &[Step], sys: &mut dyn System, manifest: &mut Manifest, path: String) -> Outcome {
    let first = steps.iter().any(|s| matches!(s, Step::WriteManifest { .. }));
    let (mut live, mut restart) = (!first && !path.is_empty(), false); // whether the manifest is on disk
    // The choice recorded as the list begins: the last record, as `upgrade_from` reads it; none is Off.
    let was_trust = manifest.records.iter().rev().find_map(|r| if let Record::Vdd { trust, .. } = r { Some(*trust) } else { None }).unwrap_or(false);
    let reconfigures = steps.iter().any(|s| matches!(s, Step::ReconfigureService { .. })); // an upgrade or reconfigure
    for (i, step) in steps.iter().enumerate() {
        let fail = |e: SystemError| format!("{step}: {e}");
        let Err(mut cause) = apply(sys, step, manifest, live.then_some(path.as_str())).map_err(fail).and_then(|d| {
            restart |= d != Deleted::Done;
            record(step, manifest);
            let wrote = matches!(step, Step::WriteManifest { .. });
            live = wrote || (live && !matches!(step, Step::DeleteManifest { .. }));
            if live && !wrote { apply(sys, &Step::WriteManifest { path: path.clone() }, manifest, None).map_err(fail)?; }
            Ok(())
        }) else { continue };
        let made = matches!(step, Step::AddTrust { .. } | Step::CreateVddDir | Step::WriteVddSettings { .. } | Step::CreateVddDevice { .. } | Step::InstallVddPackage { .. });
        let vdd = made || matches!(step, Step::RemoveTrust { .. } | Step::RemoveVddDevice { .. } | Step::DeleteVddPackage { .. } | Step::RemoveVddSettings);
        // #1835: a new `trust` whose reconfigure failed has its driver, and the certificate it
        // added, with no `--display-mode` to use them: off again. The list's own `AddTrust` isn't asked for: a
        // certificate found there is recorded `found`, and `vdd_undo` never removes one.
        let new_trust = !was_trust && matches!(step, Step::ReconfigureService { .. }) && steps[..i].iter().any(|s| matches!(s, Step::InstallVddPackage { .. }));
        if first {
            let data = steps.iter().find_map(|s| match s { Step::CreateDir { path, access: DirAccess::Data } | Step::AdoptDataDir { path } => Some(path.as_str()), _ => None });
            // An adopted data directory is kept, and its marker written again, so it can be adopted again.
            let adopted = steps.iter().any(|s| matches!(s, Step::AdoptDataDir { .. }));
            // Preflight's read predates the device and the package: the machine is read again (#1712).
            let seen = vdd_now(sys, manifest).unwrap_or_else(|left| { cause = format!("{cause}; {left}"); None });
            let back: Vec<Step> = undo(manifest, !adopted, trim(path.strip_suffix(MANIFEST_NAME).unwrap_or(&path)), data.unwrap_or_default(), seen.as_ref()).into_iter()
                .filter(|s| live || !matches!(s, Step::DeleteManifest { .. } | Step::KeepManifest { .. })).collect();
            // Unread, the rollback ends by keeping the manifest, and the cause says what that leaves.
            if let (Some(Step::KeepManifest { .. }), Outcome::Failed(kept)) = (back.last(), run(&back, sys, manifest)) { cause = format!("{cause}; {kept}"); }
        } else if (vdd || new_trust) && reconfigures {
            cause = vdd_off(sys, manifest, &path, steps.contains(&Step::StopService), cause);
        } else if reconfigures && steps[..i].contains(&Step::StopService) && step != &Step::StartService {
            // Any other failed step of an upgrade or reconfigure, after the stop: the service is started again, as
            // the list's own last step would have, so a failed run doesn't leave jdvd down.
            match run_at(&[Step::StartService], sys, manifest, path.clone()) {
                Outcome::Failed(also) => cause = format!("{cause}; {also}"),
                // The list stopped part way, an upgrade's files among it: a run again finishes it.
                _ => cause.push_str("; the service is started again; run the install again to finish"),
            }
        } else if matches!(step, Step::RemoveVddSettings) {
            // #1712: settings that can't be removed, a file in use among them, don't keep the trust
            // grant. The list's certificate removal still runs; the settings stay recorded, and the run fails here.
            for trust in steps[i + 1..].iter().filter(|s| matches!(s, Step::RemoveTrust { .. })) {
                if let Outcome::Failed(also) = run_at(std::slice::from_ref(trust), sys, manifest, path.clone()) { cause = format!("{cause}; {also}"); }
            }
        }
        if made || new_trust { cause.push_str("; -VirtualDisplay Off installs without the virtual display"); }
        return Outcome::Failed(cause);
    }
    if restart { Outcome::Restart } else { Outcome::Done }
}

/// The undo of a failed virtual display step on an upgrade or reconfigure, and of a new `trust` whose service
/// reconfigure failed (#1835): the choice recorded `off`, on disk before the first step; the removal of what the
/// manifest records ([`vdd_undo`]), gated on what the machine shows now; the service's command line as recorded,
/// without the mode, its SID type, and started again if `stopped`. Each is tried: a failure joins `cause`, and so do
/// a reconfigure that can't be made and a removal that waits for a restart.
#[rustfmt::skip]
fn vdd_off(sys: &mut dyn System, m: &mut Manifest, path: &str, stopped: bool, mut cause: String) -> String {
    put(&mut m.records, Record::Vdd { trust: false, catalog_sha256: None });
    if let Err(e) = apply(sys, &Step::WriteManifest { path: path.into() }, m, None) { cause = format!("{cause}; the choice is not recorded off: {e}"); }
    // Unread, nothing is shown to be the installer's: a device and a package stay, recorded.
    let seen = vdd_now(sys, m).unwrap_or_else(|left| { cause = format!("{cause}; {left}"); None });
    let mut back = vdd_undo(m, seen.as_ref(), &vdd::PAST_SIGNER_THUMBPRINTS);
    let recorded = m.records.iter().find_map(|r| if let Record::JdvdArgs(a) = r { Some(a.as_str()) } else { None }).unwrap_or("");
    match dirs(sys).map_err(text).and_then(|d| Ok((d, args::parse_jdvd_args(recorded).map_err(text)?))) {
        Ok(((dir, data), tokens)) => back.push(Step::ReconfigureService { command_line: command_line(&dir, &data, &tokens, false) }),
        Err(e) => cause = format!("{cause}; the service is not reconfigured: {e}"),
    }
    back.extend([Step::SetServiceSid].into_iter().chain(stopped.then_some(Step::StartService)));
    let mut restart = false;
    for step in back {
        match run_at(&[step], sys, m, path.into()) { Outcome::Failed(also) => cause = format!("{cause}; {also}"), o => restart |= o == Outcome::Restart }
    }
    if restart { cause.push_str("; restart Windows to finish the virtual display's removal"); }
    cause
}

/// The trust step (#1712). The certificate is recorded `added`, on disk, before it is added, so a run that dies
/// after the add still removes it. If an entry appeared since preflight (`CRYPT_E_EXISTS`), that record is rewritten
/// in place to `found`, on disk, and the step fails: the rollback then leaves a certificate the installer didn't add.
#[rustfmt::skip]
fn add_trust(sys: &mut dyn System, catalog: &str, thumbprint: &str, m: &mut Manifest, disk: Option<&str>) -> SysResult<()> {
    let path = disk.ok_or_else(|| SystemError("no manifest on disk to record the certificate in first".into()))?;
    let save = |sys: &mut dyn System, m: &Manifest| sys.write_manifest(path, &m.to_text().map_err(|e| SystemError(e.to_string()))?);
    put(&mut m.records, Record::VddCert { thumbprint: thumbprint.into(), added: true });
    save(sys, m).inspect_err(|_| _ = m.records.pop())?; // not on disk: not added, and not recorded
    if sys.add_trust(catalog, thumbprint)? == TrustEntry::Added { return Ok(()); }
    for r in &mut m.records { if let Record::VddCert { thumbprint: t, added } = r && t == thumbprint { *added = false; } }
    save(sys, m)?;
    Err(SystemError("the certificate appeared in TrustedPublisher since preflight: it is recorded found and left there".into()))
}

/// Records the name Windows gave a new device or package, once it has the form `Manifest::parse` accepts (#1712). A
/// surprise fails the step instead, so the manifest always reads back; what was made under that name is then not
/// recorded, the rollback leaves it, and the failure names it.
#[rustfmt::skip]
fn made(m: &mut Manifest, form: fn(&str) -> bool, name: String, record: fn(String) -> Record) -> SysResult<()> {
    if !form(&name) { return Err(SystemError(format!("Windows named it {name:?}, which the manifest can't record: it is left, to remove by hand"))); }
    put(&mut m.records, record(name));
    Ok(())
}

/// A step that failed (`shown`) after what it made was recorded: the manifest is written to `disk` when it is on disk,
/// for the rollback, and the step fails with `shown`, followed by the write's error when that fails too (#1742).
#[rustfmt::skip]
fn saved_then_failed(sys: &mut dyn System, m: &mut Manifest, disk: Option<&str>, shown: String) -> SysResult<Deleted> {
    match disk.map(|path| apply(sys, &Step::WriteManifest { path: path.into() }, m, None)) {
        Some(Err(e)) => Err(SystemError(format!("{shown}; the manifest is not written: {e}"))),
        _ => Err(SystemError(shown)),
    }
}

/// `disk`: the manifest's path when it is on disk.
#[rustfmt::skip]
fn apply(sys: &mut dyn System, step: &Step, m: &mut Manifest, disk: Option<&str>) -> SysResult<Deleted> {
    let done = |r: SysResult<()>| r.map(|()| Deleted::Done);
    match step {
        Step::CreateDir { path, access } => done(sys.create_dir(path, *access)),
        Step::SetDirAccess { path, access } => done(sys.set_dir_access(path, *access)),
        Step::WriteManifest { path } => done(sys.write_manifest(path, &m.to_text().map_err(|e| SystemError(e.to_string()))?)),
        Step::WriteFile { from, to } => done(sys.write_file(from, to)),
        Step::DeleteFile { path } => sys.delete_file(path), Step::RemoveDir { path } => sys.remove_dir(path),
        Step::RemoveTree { path } => sys.remove_tree(path),
        Step::EnableOpenH264 { target } => done(sys.enable_openh264(target)),
        Step::CreateService { command_line } => done(sys.create_service(command_line)),
        Step::ReconfigureService { command_line } => done(sys.reconfigure_service(command_line)),
        Step::SetServiceSid => done(sys.set_service_sid()),
        Step::StartService => done(sys.start_service()), Step::StopService => done(sys.stop_service()),
        Step::DeleteService => sys.delete_service(), Step::RemoveRule => done(sys.remove_rule()),
        Step::AddRule { program, scope } => done(sys.add_rule(program, scope)),
        Step::UpdateRule { scope } => done(sys.update_rule(scope)),
        Step::WriteUninstallKey { version, commit, install_dir } => done(sys.write_uninstall_key(version, commit, install_dir)),
        Step::DeleteUninstallKey => done(sys.delete_uninstall_key()),
        Step::DeleteManifest { path } => done(sys.delete_manifest(path)),
        // What stays is recorded and nothing else, the directory that holds the manifest with it, so
        // the next uninstall removes just these. Once that is on disk the step fails, naming what is left.
        Step::KeepManifest { path } => {
            m.records.retain(|r| matches!(r, Record::VddDevice(_) | Record::VddPackage(_)) || matches!(r, Record::Dir(d) if join(d, MANIFEST_NAME).eq_ignore_ascii_case(path)));
            sys.write_manifest(path, &m.to_text().map_err(|e| SystemError(e.to_string()))?)?;
            Err(SystemError(left(m, path)))
        }
        Step::DeleteAtRestart { path } => done(sys.delete_at_restart(path)),
        Step::WriteKeptMarker { path } => done(sys.write_kept_marker(path, &kept_marker_text())),
        Step::AdoptDataDir { path } => done(sys.adopt_data_dir(path)),
        // The virtual display's steps. What a call returns is checked and recorded here; the rest is `record`'s.
        Step::AddTrust { catalog, thumbprint } => done(add_trust(sys, catalog, thumbprint, m, disk)),
        Step::RemoveTrust { thumbprint } => done(sys.remove_trust(thumbprint)),
        Step::CreateVddDir => done(sys.create_vdd_dir()), Step::WriteVddSettings { from } => done(sys.write_vdd_settings(from)),
        // A failed registration fails the step once the device is recorded, on disk, for the rollback (#1742).
        Step::CreateVddDevice { inf } => sys.create_vdd_device(inf).and_then(|d| {
            made(m, is_instance_id, d.instance_id, Record::VddDevice)?;
            d.registered.map_or_else(|shown| saved_then_failed(sys, m, disk, shown), |()| Ok(Deleted::Done))
        }),
        // With a restart to come the device starts then, and the wait's result doesn't count. Otherwise a device that
        // didn't start within the wait fails the step, once the package is recorded, on disk, for the rollback (#1712).
        Step::InstallVddPackage { inf } => sys.install_vdd_package(inf).and_then(|p| {
            made(m, is_published_name, p.published_name, Record::VddPackage)?;
            if p.restart { return Ok(Deleted::AtRestart); }
            p.started.map_or_else(|shown| saved_then_failed(sys, m, disk, shown), |()| Ok(Deleted::Done))
        }),
        Step::RemoveVddDevice { instance_id } => sys.remove_vdd_device(instance_id), Step::DeleteVddPackage { name } => sys.delete_vdd_package(name),
        // What is left (a reparse point, a folder that isn't empty) stays recorded, for `check` and the next removal.
        Step::RemoveVddSettings => sys.remove_vdd_settings().inspect(|_| m.records.retain(|x| !matches!(x, Record::VddDir(p) | Record::VddFile(p) if matches!(sys.security(p), Ok(None))))),
    }
}

/// Adds `x`, replacing the record of its kind, or for a file or directory the same record, or for a certificate the
/// record of its thumbprint: another thumbprint's stays until its own removal drops it (#1712).
#[rustfmt::skip]
fn put(r: &mut Vec<Record>, x: Record) {
    let same = |y: &Record| matches!((&x, y), (Record::VddCert { thumbprint: a, .. }, Record::VddCert { thumbprint: b, .. }) if a == b);
    let one = !matches!(x, Record::File(_) | Record::Dir(_) | Record::VddCert { .. });
    r.retain(|y| if one { std::mem::discriminant(y) != std::mem::discriminant(&x) } else { *y != x && !same(y) });
    r.push(x);
}

/// Records what `step` did: what it made, the build, scope and arguments it commits, and what it removed.
#[rustfmt::skip]
fn record(step: &Step, m: &mut Manifest) {
    let r = &mut m.records;
    let off = || Record::OpenH264 { on: false, sha256: None };
    match step {
        Step::CreateDir { path, .. } | Step::AdoptDataDir { path } => put(r, Record::Dir(path.clone())),
        Step::WriteFile { to, .. } => put(r, Record::File(to.clone())),
        Step::EnableOpenH264 { .. } => put(r, Record::OpenH264 { on: true, sha256: Some(OPENH264_PIN.into()) }),
        Step::CreateService { command_line } | Step::ReconfigureService { command_line } => {
            put(r, Record::Service(SERVICE_NAME.into()));
            // `parse_jdvd_args` refuses a quote, so the operator's tokens are all that follows our last quoted path
            // and, on a `trust` run, the mode the installer set.
            let tail = command_line.rsplit_once('"').map_or("", |(_, t)| t.trim());
            let mode = tail.strip_prefix(&format!("{DISPLAY_MODE_ARG} {MODE}"));
            // Without the mode the choice is Off: this is where a reconfigure to Off records it.
            if mode.is_none() { put(r, Record::Vdd { trust: false, catalog_sha256: None }); }
            put(r, Record::JdvdArgs(mode.map_or(tail, str::trim_start).into()));
        }
        Step::AddRule { scope, .. } | Step::UpdateRule { scope } => {
            put(r, Record::Rule(RULE_NAME.into()));
            put(r, Record::RemoteAddress(match scope { Scope::Any => "Any".into(), Scope::List(items) => items.join(",") }));
        }
        Step::WriteUninstallKey { version, commit, .. } => {
            if !r.iter().any(|x| matches!(x, Record::OpenH264 { .. })) { put(r, off()); }
            if !r.iter().any(|x| matches!(x, Record::Vdd { .. })) { put(r, Record::Vdd { trust: false, catalog_sha256: None }); }
            put(r, Record::Key(UNINSTALL_KEY_NAME.into()));
            put(r, Record::Build { version: version.clone(), commit: commit.clone() });
        }
        Step::DeleteFile { path } if path.to_ascii_lowercase().ends_with(r"\openh264.dll") => put(r, off()),
        Step::DeleteFile { path } | Step::RemoveDir { path } | Step::RemoveTree { path } => r.retain(|x| !matches!(x, Record::File(p) | Record::Dir(p) if under(p, path))),
        Step::DeleteService | Step::RemoveRule | Step::DeleteUninstallKey => r.retain(|x| !matches!((step, x),
            (Step::DeleteService, Record::Service(_)) | (Step::RemoveRule, Record::Rule(_)) | (Step::DeleteUninstallKey, Record::Key(_)))),
        // The virtual display's steps: an arm for each, no wildcard (#1712). `apply` recorded the certificate before
        // the add, and the instance ID and the published name as returned, and dropped the records of the settings
        // that are gone.
        Step::AddTrust { .. } | Step::CreateVddDevice { .. } | Step::RemoveVddSettings => {}
        Step::CreateVddDir => {
            // A `found` record under an earlier pin was never the installer's: dropped. No record of the
            // pin's by now: no `AddTrust`, because preflight found it there.
            r.retain(|x| !matches!(x, Record::VddCert { thumbprint: t, added: false } if t != SIGNER_THUMBPRINT));
            if !r.iter().any(|x| matches!(x, Record::VddCert { thumbprint: t, .. } if t == SIGNER_THUMBPRINT)) { put(r, Record::VddCert { thumbprint: SIGNER_THUMBPRINT.into(), added: false }); }
            put(r, Record::VddDir(SETTINGS_DIR.into()));
        }
        Step::WriteVddSettings { .. } => put(r, Record::VddFile(SETTINGS_FILE.into())),
        Step::InstallVddPackage { .. } => put(r, Record::Vdd { trust: true, catalog_sha256: Some(CAT.sha256.into()) }),
        Step::RemoveTrust { thumbprint } => r.retain(|x| !matches!(x, Record::VddCert { thumbprint: t, .. } if t == thumbprint)),
        Step::RemoveVddDevice { instance_id } => r.retain(|x| !matches!(x, Record::VddDevice(id) if id == instance_id)),
        Step::DeleteVddPackage { name } => r.retain(|x| !matches!(x, Record::VddPackage(n) if n == name)),
        Step::SetDirAccess { .. } | Step::SetServiceSid | Step::WriteManifest { .. } | Step::StartService | Step::StopService | Step::DeleteManifest { .. } | Step::DeleteAtRestart { .. } | Step::KeepManifest { .. } | Step::WriteKeptMarker { .. } => {}
    }
}

/// One selftest line, `SELFTEST <name> PASS|FAIL <detail>`, under 220 bytes: the name at most
/// 40 of `[a-z0-9.-]` (anything else becomes `-`), the detail printable ASCII (a control character becomes a space,
/// any other non-ASCII one `?`) of at most 160 characters, a longer one cut to end `...`.
#[rustfmt::skip]
fn selftest(name: &str, result: Result<String, String>) -> String {
    let name: String = name.chars().take(40).map(|c| match c.to_ascii_lowercase() { c @ ('a'..='z' | '0'..='9' | '.' | '-') => c, _ => '-' }).collect();
    let (verdict, detail) = match result { Ok(d) => ("PASS", d), Err(d) => ("FAIL", d) };
    let mut d: String = detail.chars().map(|c| if c.is_control() { ' ' } else if c.is_ascii() { c } else { '?' }).collect();
    if d.len() > 160 { d.truncate(157); d.push_str("..."); }
    format!("SELFTEST {name} {verdict} {d}")
}

#[rustfmt::skip]
fn text(e: impl fmt::Display) -> String { e.to_string() }

/// `%ProgramFiles%\JollyDV` and `%ProgramData%\JollyDV`.
#[rustfmt::skip]
fn dirs(sys: &mut dyn System) -> SysResult<(String, String)> {
    Ok((join(&sys.program_files_dir()?, INSTALL_DIR_NAME), join(&sys.program_data_dir()?, DATA_DIR_NAME)))
}

/// One `SELFTEST install-<item>` line per item `m` records, read from the machine: the service and its settings,
/// the rule, its settings and whether it is enabled, each directory's owner and access, the Uninstall key, and the
/// OpenH264 file's hash when on. It changes nothing; a read that fails is a FAIL.
///
/// The virtual display: the choice (`trust=present`: the pinned certificate is there and the installer didn't add it),
/// then a line per recorded item. One in use (the choice is `trust`; a certificate, the pin's) passes as installed.
/// One not in use is a record a removal left (#1712): FAIL while the machine shows it as the virtual display's, PASS
/// once it doesn't; a certificate found there and not in use has no line.
#[rustfmt::skip]
pub fn check(m: &Manifest, sys: &mut dyn System) -> Vec<String> {
    let (install_dir, data_dir) = match dirs(sys) { Ok(d) => d, Err(e) => return vec![selftest("install-dirs", Err(text(e)))] };
    let (mut version, mut jdvd_args, mut scope, mut trust) = ("", "", "Any", false);
    for r in &m.records {
        match r { Record::Build { version: v, .. } => version = v, Record::JdvdArgs(a) => jdvd_args = a, Record::RemoteAddress(s) => scope = s, Record::Vdd { trust: t, .. } => trust = *t, _ => {} }
    }
    let (seen, added) = (vdd_now(sys, m).map(Option::unwrap_or_default).map_err(text), m.records.contains(&Record::VddCert { thumbprint: SIGNER_THUMBPRINT.into(), added: true }));
    let state = |used: bool, there: bool, what: String| if used == there { Ok(if used { what } else { format!("{what}: recorded, not the virtual display's now") }) }
        else { Err(format!("{what}: {}", if used { "not found" } else { "left over, not in use" })) };
    let left = |sys: &mut dyn System, p: &str| sys.security(p).map_err(text).and_then(|s| state(false, s.is_some(), p.to_owned()));
    let mut lines = Vec::new();
    for r in &m.records {
        let (item, result) = match r {
            Record::Service(_) => ("service".to_owned(), service_state(sys, &install_dir, &data_dir, jdvd_args, trust)),
            Record::Rule(_) => ("rule".to_owned(), rule_state(sys, &install_dir, scope)),
            Record::Dir(p) => (dir_item(p, &install_dir, &data_dir), dir_state(sys, p)),
            Record::Key(_) => ("key".to_owned(), key_state(sys, version, &install_dir)),
            Record::OpenH264 { on: true, sha256 } => {
                ("openh264".to_owned(), h264_state(sys, &join(&install_dir, "openh264.dll"), sha256.as_deref().unwrap_or(OPENH264_PIN)))
            }
            Record::Vdd { trust: true, .. } => ("vdd".to_owned(), Ok("trust".to_owned())),
            Record::Vdd { trust: false, .. } => ("vdd".to_owned(), sys.trusted(SIGNER_THUMBPRINT).map_err(text).map(|there| format!("off trust={}", if there && !added { "present" } else { "absent" }))),
            Record::VddCert { thumbprint: t, added } if *added || (trust && t == SIGNER_THUMBPRINT) => ("vdd-cert".to_owned(), sys.trusted(t).map_err(text).and_then(|there| {
                state(trust && t == SIGNER_THUMBPRINT, there, format!("certificate {t} in TrustedPublisher, recorded {}", if *added { "added" } else { "found" }))
            })),
            Record::VddDevice(id) => ("vdd-device".to_owned(), seen.clone().and_then(|v| match v.devices.iter().find(|d| d.instance_id.eq_ignore_ascii_case(id)) {
                Some(d) if trust && !(d.started && d.problem == 0) => Err(format!("device {id} is not started: problem code {}", d.problem)),
                d => state(trust, d.is_some(), format!("device {id} with hardware ID {HARDWARE_ID}")),
            })),
            Record::VddPackage(n) => ("vdd-package".to_owned(), seen.clone().and_then(|v| state(trust, v.packages.iter().any(|p| p.eq_ignore_ascii_case(n)), format!("driver package {n} ({INF_ORIGINAL_NAME})")))),
            Record::VddDir(p) => ("vdd-dir".to_owned(), if !trust { left(sys, p) } else if seen.as_ref().is_ok_and(|v| v.dir_is_reparse_point) { Err(format!("a reparse point: {p}")) } else { dir_state(sys, p) }),
            Record::VddFile(p) => ("vdd-settings".to_owned(), if trust { h264_state(sys, p, vdd::SETTINGS.sha256) } else { left(sys, p) }),
            // No line of its own: a file is its directory's, a certificate found and not in use is the choice's, the rest are what the lines compare with.
            Record::File(_) | Record::Build { .. } | Record::OpenH264 { on: false, .. } | Record::RemoteAddress(_) | Record::JdvdArgs(_) | Record::VddCert { .. } => continue,
        };
        lines.push(selftest(&format!("install-{item}"), result));
    }
    lines
}

/// The service's settings against the installer's and the command line the manifest's arguments and choice give.
#[rustfmt::skip]
fn service_state(sys: &mut dyn System, install_dir: &str, data_dir: &str, jdvd_args: &str, trust: bool) -> Result<String, String> {
    let want = command_line(install_dir, data_dir, &args::parse_jdvd_args(jdvd_args).map_err(text)?, trust);
    let s = sys.service_config().map_err(text)?.ok_or(format!("service {SERVICE_NAME} not found"))?;
    let differ = service_differs(&s, &want);
    if !differ.is_empty() { return Err(format!("service {SERVICE_NAME}: {} not as installed", differ.join(", "))); }
    Ok(format!("service {SERVICE_NAME}: automatic, {SERVICE_ACCOUNT}, unrestricted SID, command line and recovery as installed"))
}

#[rustfmt::skip]
fn rule_state(sys: &mut dyn System, install_dir: &str, scope: &str) -> Result<String, String> {
    let want = args::parse_scope(scope).map_err(text)?;
    let r = sys.rule_state().map_err(text)?.ok_or(format!("firewall rule {RULE_NAME} not found"))?;
    if !r.enabled { return Err(format!("firewall rule {RULE_NAME} is disabled")); }
    let differ = rule_differs(&r, &join(install_dir, "jdvd.exe"), &want);
    if !differ.is_empty() { return Err(format!("firewall rule {RULE_NAME}: {} not as installed", differ.join(", "))); }
    Ok(format!("firewall rule {RULE_NAME} enabled, remote addresses {scope}"))
}

/// What of the service's settings isn't the installer's, with `want` its command line.
#[rustfmt::skip]
fn service_differs(s: &ServiceConfig, want: &str) -> Vec<&'static str> {
    [
        (s.command_line == want, "command line"), (s.display_name == SERVICE_DISPLAY_NAME, "display name"),
        (s.description == SERVICE_DESCRIPTION, "description"), (s.automatic, "start type"),
        (s.account == SERVICE_ACCOUNT, "account"), (s.recovery == RECOVERY, "recovery"), (s.unrestricted_sid, "SID type"),
    ].into_iter().filter(|(ok, _)| !ok).map(|(_, what)| what).collect()
}

/// What of the rule isn't the installer's, with `program` and `want` its program and scope.
#[rustfmt::skip]
fn rule_differs(r: &RuleState, program: &str, want: &Scope) -> Vec<&'static str> {
    let (s, three) = (&r.settings, 0x7); // domain, private and public, which ALL_PROFILES may read back as
    [
        (r.enabled, "enabled"), (r.program.eq_ignore_ascii_case(program), "program"), (r.scope.same(want), "remote addresses"),
        (s.local_ports == PORT.to_string(), "local port"), (s.service.eq_ignore_ascii_case(SERVICE_NAME), "service"),
        (s.protocol == TCP, "protocol"), (s.profiles & three == three, "profiles"), (s.inbound && s.allow, "direction or action"),
    ].into_iter().filter(|(ok, _)| !ok).map(|(_, what)| what).collect()
}

/// The line a run prints for the rule it set: the port, and the scope as `-RemoteAddress` takes it and the manifest
/// records it.
pub fn scope_line(scope: &Scope) -> String {
    let from = match scope {
        Scope::Any => "Any".to_owned(),
        Scope::List(items) => items.join(","),
    };
    format!("firewall: TCP {PORT} from {from}")
}

/// The firewall's lines an install prints: each profile's state, then the local policy's modify state, a warning
/// unless OK.
pub fn firewall_lines(s: &FirewallState) -> [String; 2] {
    let on = |b: bool| if b { "on" } else { "off" };
    let warn = |why: &str| {
        format!("warning: firewall local policy: {why}, so local rules may not take effect")
    };
    let modify = match s.modify {
        ModifyState::Ok => "firewall local policy: OK".to_owned(),
        ModifyState::GroupPolicyOverride => warn("Group Policy overrides it"),
        ModifyState::InboundBlocked => warn("inbound connections are blocked"),
        ModifyState::Other(n) => warn(&format!("modify state {n}")),
    };
    let (d, p, u) = (on(s.domain), on(s.private), on(s.public));
    [
        format!("firewall profiles: domain {d}, private {p}, public {u}"),
        modify,
    ]
}

/// A recorded directory's item: `dir`, `data-dir`, or either with `.` and the path below it.
#[rustfmt::skip]
fn dir_item(p: &str, install_dir: &str, data_dir: &str) -> String {
    let (root, base) = if under(p, data_dir) { (data_dir, "data-dir") } else { (install_dir, "dir") };
    match p.get(trim(root).len() + 1..) { Some(rel) if !rel.is_empty() => format!("{base}.{}", rel.replace('\\', ".")), _ => base.into() }
}

/// Owned by SYSTEM or Administrators and written by nobody else.
#[rustfmt::skip]
fn dir_state(sys: &mut dyn System, p: &str) -> Result<String, String> {
    let s = sys.security(p).map_err(text)?.ok_or(format!("not found: {p}"))?;
    let ours = |q: &Principal| matches!(q, Principal::System | Principal::Administrators);
    if !ours(&s.owner) { return Err(format!("owned by {}: {p}", name(&s.owner))); }
    if let Some(w) = s.writers.iter().find(|w| !ours(&w.principal)) { return Err(format!("writable by {}: {p}", name(&w.principal))); }
    Ok(format!("owner {}, writable by SYSTEM and Administrators only: {p}", name(&s.owner)))
}

#[rustfmt::skip]
fn key_state(sys: &mut dyn System, version: &str, install_dir: &str) -> Result<String, String> {
    let (v, d) = sys.uninstall_key().map_err(text)?.ok_or(format!("Uninstall key {UNINSTALL_KEY_NAME} not found"))?;
    if v != version || !d.eq_ignore_ascii_case(install_dir) { return Err(format!("Uninstall key {UNINSTALL_KEY_NAME}: {v} in {d}, not {version}")); }
    Ok(format!("Uninstall key {UNINSTALL_KEY_NAME}: {v} in {d}"))
}

#[rustfmt::skip]
fn h264_state(sys: &mut dyn System, path: &str, want: &str) -> Result<String, String> {
    let got = sys.file_sha256(path).map_err(text)?.ok_or(format!("not found: {path}"))?;
    if !got.eq_ignore_ascii_case(want) { return Err(format!("SHA-256 {got} is not the recorded {want}")); }
    Ok(format!("SHA-256 as recorded: {path}"))
}

/// After an uninstall's `run`, one `SELFTEST uninstall-clean PASS|FAIL <item>` line per item `recorded` (the
/// manifest as it was before the run) holds: PASS when the machine no longer has it, or for what is in the data
/// directory when kept without `purge`; FAIL when it is still there or can't be read. It changes nothing.
/// The `vdd-<item>` lines pass with no `Root\MttVDD` device of that instance ID, no `mttvdd.inf` package
/// of that name, no file, no folder (a reparse point left says so) and no `added` certificate; a `found` one passes, left.
#[rustfmt::skip]
pub fn clean(recorded: &Manifest, purge: bool, sys: &mut dyn System) -> Vec<String> {
    let line = |r: Result<String, String>| selftest("uninstall-clean", r);
    let (install_dir, data_dir) = match dirs(sys) { Ok(d) => d, Err(e) => return vec![line(Err(text(e)))] };
    let seen = vdd_now(sys, recorded).map(Option::unwrap_or_default);
    let mut lines = Vec::new();
    for r in &recorded.records {
        let (item, there) = match r {
            Record::Service(n) => (format!("service {n}"), sys.service_config().map(|s| s.is_some())),
            Record::Rule(n) => (format!("firewall rule {n}"), sys.rule_state().map(|s| s.is_some())),
            Record::Key(n) => (format!("Uninstall key {n}"), sys.uninstall_key().map(|s| s.is_some())),
            Record::File(p) | Record::Dir(p) if !purge && under(p, &data_dir) => (format!("kept without -Purge: {p}"), Ok(false)),
            Record::File(p) => (format!("file {p}"), sys.security(p).map(|s| s.is_some())),
            Record::Dir(p) => (format!("dir {p}"), sys.security(p).map(|s| s.is_some())),
            Record::OpenH264 { on: true, .. } => { let p = join(&install_dir, "openh264.dll"); (format!("file {p}"), sys.security(&p).map(|s| s.is_some())) }
            Record::VddDevice(id) => (format!("vdd-device {id}"), seen.clone().map(|v| v.devices.iter().any(|d| d.instance_id.eq_ignore_ascii_case(id)))),
            Record::VddPackage(n) => (format!("vdd-package {n}"), seen.clone().map(|v| v.packages.iter().any(|p| p.eq_ignore_ascii_case(n)))),
            Record::VddDir(p) => (format!("vdd-dir {p}{}", if seen.as_ref().is_ok_and(|v| v.dir_is_reparse_point) { ", left: a reparse point" } else { "" }), sys.security(p).map(|s| s.is_some())),
            Record::VddFile(p) => (format!("vdd-file {p}"), sys.security(p).map(|s| s.is_some())),
            Record::VddCert { thumbprint: t, added: true } => (format!("vdd-cert {t}"), sys.trusted(t)),
            Record::VddCert { thumbprint: t, added: false } => (format!("vdd-cert {t} left: found there, not added by the installer"), Ok(false)),
            Record::Build { .. } | Record::OpenH264 { on: false, .. } | Record::RemoteAddress(_) | Record::JdvdArgs(_) | Record::Vdd { .. } => continue,
        };
        lines.push(line(match there { Ok(false) => Ok(item), Ok(true) => Err(item), Err(e) => Err(format!("{item}: {e}")) }));
    }
    lines
}
