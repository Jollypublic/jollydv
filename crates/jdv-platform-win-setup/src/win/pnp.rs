//! The virtual display's device and package: the observations, the
//! install's two changes and the two removals.
//!
//! The observations read; they change nothing. [`devices`] walks the present devices once
//! ([`SetupDiGetClassDevsW`] with `DIGCF_PRESENT | DIGCF_ALLCLASSES`). It returns those whose hardware IDs hold
//! `Root\MttVDD`, each with whether it is started and its problem code ([`CM_Get_DevNode_Status`]), and the
//! Display-class ones with what the offer checks: name, service, hardware and instance IDs. Its match of the Remote
//! Display Adapter, on the instance-ID prefix `SWD\REMOTEDISPLAYENUM\`, is still unverified;
//! this module reports every instance ID in upper case, so that match and the manifest's need no case folding.
//! [`packages`] asks the driver store where each `oem<n>.inf` in the system's INF folder came from
//! ([`SetupGetInfDriverStoreLocationW`]) and returns those whose original name is `mttvdd.inf`. Each failure is a
//! [`SystemError`] naming the call and its code, as `spec/win32-contract.md` lists them. Two things are no failure
//! (#1712): a property or location longer than its buffer is read once more, with the size the call
//! reports ([`read_resized`]), and a file whose code is known for an orphan, or one that reads 1168 and whose text
//! isn't the driver's or JollyDV's, is skipped with a note ([`skipped_inf`]; #2059).
//!
//! The changes are `devcon install`'s calls, in its order, with no window. [`create_device`] makes a device of the
//! INF's class with the hardware ID alone and registers it. [`install_package`] installs the INF's package on it
//! ([`UpdateDriverForPlugAndPlayDevicesW`], forced and non-interactive) and waits for the device to start; it
//! returns the package's published name whether or not the device started (#1712). That call is `newdev.dll`'s,
//! which [`update_driver`] loads from System32 at run time: imported, its own imports would be looked for in the
//! folder the executable runs from before its first line.

use std::fs;
use std::time::{Duration, Instant};

use windows::Win32::Devices::DeviceAndDriverInstallation::*;
use windows::Win32::Devices::Properties::{DEVPKEY_Device_DriverInfPath, DEVPROPTYPE};
use windows::Win32::Foundation::{
    ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_NOT_FOUND, HWND, MAX_PATH, WIN32_ERROR,
};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::System::Registry::REGSTR_VAL_MAX_HCID_LEN;
use windows::core::{BOOL, Error, GUID, Owned, PCWSTR, s, w};

use super::{os, process};
use crate::system::{
    CreatedDevice, DisplayAdapter, InstalledPackage, SysResult, SystemError, VddDevice,
};
use crate::system::{Deleted, pnputil_exit, read_resized, skipped_inf};
use crate::vdd::{DEVICE_START_WAIT, HARDWARE_ID, INF_ORIGINAL_NAME};

/// How often the start wait reads the device.
const POLL: Duration = Duration::from_secs(5);
/// How long one `pnputil.exe` run may take.
const PNPUTIL_WAIT: Duration = Duration::from_secs(120);

/// A failed call's Win32 code, or SetupAPI's own (`0xE000` and four more digits), which has no Win32 form.
fn code(e: &Error) -> u32 {
    WIN32_ERROR::from_error(e).map_or(e.code().0.cast_unsigned(), |c| c.0)
}

/// `call`'s failure, with its code in decimal and in hex, as SetupAPI's own codes are documented.
fn failed(call: &str, code: u32) -> SystemError {
    SystemError(format!("{call}: error {code} ({code:#010x})"))
}

/// The present devices whose hardware IDs hold [`HARDWARE_ID`], compared without case, whoever installed them, and
/// the present Display-class devices, for the adapter check. A device of both kinds is in both lists.
pub fn devices() -> SysResult<(Vec<VddDevice>, Vec<DisplayAdapter>)> {
    let all = DIGCF_PRESENT | DIGCF_ALLCLASSES;
    // SAFETY: the class GUID is NULL, as DIGCF_ALLCLASSES asks; no enumerator and no window are named.
    let list = unsafe { SetupDiGetClassDevsW(None, PCWSTR::null(), None, all) }
        .map_err(|e| failed("SetupDiGetClassDevsW", code(&e)))?;
    // SAFETY: the call succeeded, so the list is ours to destroy once: on drop, on every path out of here.
    let list = unsafe { Owned::new(list) };
    let (mut vdd, mut adapters) = (Vec::new(), Vec::new());
    for index in 0.. {
        let mut device = SP_DEVINFO_DATA {
            cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: the list is live; `device` is a live element whose `cbSize` is its size, which the call fills.
        match unsafe { SetupDiEnumDeviceInfo(*list, index, &mut device) } {
            Ok(()) => {}
            Err(e) if code(&e) == ERROR_NO_MORE_ITEMS.0 => break,
            Err(e) => return Err(failed("SetupDiEnumDeviceInfo", code(&e))),
        }
        let (class, node) = (device.ClassGuid, device.DevInst);
        let hardware_ids = property(*list, &device, SPDRP_HARDWAREID)?;
        let is_vdd = |id: &String| id.eq_ignore_ascii_case(HARDWARE_ID);
        let is_vdd = hardware_ids.iter().any(is_vdd);
        let is_display = class == GUID_DEVCLASS_DISPLAY;
        if !is_vdd && !is_display {
            continue;
        }
        let instance_id = instance_id(*list, &device)?;
        if is_vdd {
            vdd.push(state(node, instance_id.clone())?);
        }
        if is_display {
            let first = |which| property(*list, &device, which).map(|all| all.into_iter().next());
            // The friendly name, else the description, else the instance ID, so a line always names the device.
            let name = match first(SPDRP_FRIENDLYNAME)? {
                Some(name) => name,
                None => first(SPDRP_DEVICEDESC)?.unwrap_or_else(|| instance_id.clone()),
            };
            let service = first(SPDRP_SERVICE)?.unwrap_or_default();
            adapters.push(DisplayAdapter {
                instance_id,
                name,
                service,
                hardware_ids,
            });
        }
    }
    Ok((vdd, adapters))
}

/// A registry property of a device information list's element.
type Property = SETUP_DI_REGISTRY_PROPERTY;

/// A device's registry property as its strings: a string's one, a list's each, none when the device has no such
/// property. The buffer starts as zeros and holds the longest list of hardware IDs there should be, its two last
/// NULs included: REGSTR_VAL_MAX_HCID_LEN characters, which is longer than a name or a service. A property that is
/// longer still is read once more, into the bytes the call asks for, so one device's can't fail the whole walk.
fn property(list: HDEVINFO, device: &SP_DEVINFO_DATA, which: Property) -> SysResult<Vec<String>> {
    let read = read_resized(2 * REGSTR_VAL_MAX_HCID_LEN, |size| {
        let (mut bytes, mut needed) = (vec![0u8; size as usize], 0);
        let (to, needs) = (Some(bytes.as_mut_slice()), Some(&raw mut needed));
        // SAFETY: the list is live and `device` is one of its elements; the wrapper passes the buffer's own length;
        // `needed` is a live local the call writes; the data's type isn't asked for.
        unsafe { SetupDiGetDeviceRegistryPropertyW(list, device, which, None, to, needs) }
            .map(|()| bytes)
            .map_err(|e| (code(&e), needed))
    });
    let call = format!("SetupDiGetDeviceRegistryPropertyW({})", which.0);
    match read {
        Ok(bytes) => Ok(strings(&bytes)),
        Err(code) if code == ERROR_INVALID_DATA.0 => Ok(Vec::new()),
        Err(code) => Err(failed(&call, code)),
    }
}

/// The strings in UTF-16 text given as little-endian bytes, a NUL after each, up to the first empty one (a list's
/// end) or the end of `bytes`: no NUL is needed, and nothing past `bytes` is read.
fn strings(bytes: &[u8]) -> Vec<String> {
    let (pairs, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
    let each = units.split(|&unit| unit == 0);
    let each = each.take_while(|text| !text.is_empty());
    each.map(String::from_utf16_lossy).collect()
}

/// UTF-16 text up to its first NUL, or all of it when it has none.
fn text(units: &[u16]) -> String {
    let end = units.iter().position(|&unit| unit == 0);
    String::from_utf16_lossy(&units[..end.unwrap_or(units.len())])
}

/// A device's instance ID, in upper case: it names the device's registry key, and key names don't differ by case.
fn instance_id(list: HDEVINFO, device: &SP_DEVINFO_DATA) -> SysResult<String> {
    // An instance ID is shorter than MAX_DEVICE_ID_LEN characters, so it fits here with its NUL.
    let mut id = [0u16; MAX_DEVICE_ID_LEN as usize];
    // SAFETY: the list is live and `device` is one of its elements; the wrapper passes the buffer's own length.
    unsafe { SetupDiGetDeviceInstanceIdW(list, device, Some(&mut id), None) }
        .map_err(|e| failed("SetupDiGetDeviceInstanceIdW", code(&e)))?;
    Ok(text(&id).to_ascii_uppercase())
}

/// Whether the device node is started, and its problem code, which counts only with `DN_HAS_PROBLEM`.
fn state(node: u32, instance_id: String) -> SysResult<VddDevice> {
    let (mut status, mut problem) = (CM_DEVNODE_STATUS_FLAGS(0), CM_PROB(0));
    // SAFETY: both are live locals the call writes; `node` comes from the live list's element; the flags are zero.
    let read = unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, node, 0) };
    if read != CR_SUCCESS {
        // SAFETY: the call takes two values and no pointer.
        let code = unsafe { CM_MapCrToWin32Err(read, ERROR_INVALID_DATA.0) };
        let call = format!("CM_Get_DevNode_Status({instance_id})");
        return Err(failed(&call, code));
    }
    let started = status.0 & DN_STARTED.0 != 0;
    let has_problem = status.0 & DN_HAS_PROBLEM.0 != 0;
    let problem = if has_problem { problem.0 } else { 0 };
    Ok(VddDevice {
        instance_id,
        started,
        problem,
    })
}

/// The published names, `oem<n>.inf` in lower case, of the driver-store packages whose INF is the driver's, whoever
/// installed them: for the preflight's refusal, the removal's guard on the delete and `check`'s line.
pub fn packages() -> SysResult<Vec<String>> {
    let ours = |(name, location): (String, String)| is_driver_inf(&location).then_some(name);
    Ok(staged(MAX_PATH)?.into_iter().filter_map(ours).collect())
}

/// Every `oem<n>.inf` in the system's INF folder that has a driver-store location, by its published name, with that
/// location. An orphan has none and is skipped, as is a file that isn't ours ([`skipped_inf`]): neither is the
/// driver's staged package. `first` is the size of the buffer each location is first read into, in characters.
fn staged(first: u32) -> SysResult<Vec<(String, String)>> {
    let dir = format!(r"{}\INF", os::windows_dir()?);
    let unread = |e| SystemError(format!("read {dir}: {e}"));
    let mut all = Vec::new();
    for entry in fs::read_dir(&dir).map_err(unread)? {
        let name = entry.map_err(unread)?.file_name();
        let Some(name) = name.to_str().and_then(published) else {
            continue;
        };
        if let Some(location) = store_location(&format!(r"{dir}\{name}"), first)? {
            all.push((name, location));
        }
    }
    Ok(all)
}

/// `name` in lower case when it has a published name's form: `oem`, digits and `.inf`, in any case.
fn published(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let digits = lower.strip_prefix("oem")?.strip_suffix(".inf")?;
    let numbered = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    numbered.then_some(lower)
}

/// Whether a driver-store location is the driver's INF: its last name is [`INF_ORIGINAL_NAME`], compared without
/// case. A longer name that only ends in it is another package's.
fn is_driver_inf(location: &str) -> bool {
    let last = location.rsplit('\\').next();
    last.is_some_and(|name| name.eq_ignore_ascii_case(INF_ORIGINAL_NAME))
}

/// The driver store's copy of the INF at `inf`, a full path in the system's INF folder or in the store; `None` for
/// a file [`skipped_inf`] leaves out, which is given the file's own bytes. It is read into `first` characters (the
/// call supports no path longer than MAX_PATH), and once more into the size the call reports when that was short.
/// Any other failure names the file and the code.
fn store_location(inf: &str, first: u32) -> SysResult<Option<String>> {
    let name = wide(inf);
    let read = read_resized(first, |size| {
        let (mut location, mut needed) = (vec![0u16; size as usize], 0);
        let (from, null, needs) = (PCWSTR(name.as_ptr()), PCWSTR::null(), Some(&raw mut needed));
        // SAFETY: `name` ends in a NUL and outlives the call; the two reserved parameters are null; the wrapper
        // passes the buffer's own length; `needed` is a live local the call writes.
        unsafe { SetupGetInfDriverStoreLocationW(from, None, null, &mut location, needs) }
            .map(|()| text(&location))
            .map_err(|e| (code(&e), needed))
    });
    let call = format!("SetupGetInfDriverStoreLocationW({inf})");
    match read {
        Ok(location) => Ok(Some(location)),
        Err(code) => match skipped_inf(code, || fs::read(inf).ok()) {
            // On standard error, so `check`'s standard output stays its lines.
            Some(why) => {
                eprintln!(
                    "note: left out of the virtual display's packages, {why}: {}",
                    failed(&call, code).0
                );
                Ok(None)
            }
            None => Err(failed(&call, code)),
        },
    }
}

/// `text` in UTF-16 with its NUL.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// What `map_err` makes of a failed `call`'s error.
fn failing(call: &str) -> impl Fn(Error) -> SystemError + '_ {
    move |e| failed(call, code(&e))
}

/// The creation: a device of the class `inf` names, with a generated instance ID (`ROOT\<class name>\<nnnn>`) and
/// the one hardware ID, then registered, which makes it a device node that stays until the removal, with or
/// without a driver; [`devices`] lists it by its hardware ID from then on. Returns the instance ID in upper case, with
/// the registration's failure when it failed: a node it left is then recorded, and removed while listed (#1742).
pub fn create_device(inf: &str) -> SysResult<CreatedDevice> {
    let path = wide(inf);
    let (mut class, mut name) = (GUID::zeroed(), [0u16; MAX_CLASS_NAME_LEN as usize]);
    // SAFETY: `path` ends in a NUL and outlives the call; `class` is a live local the call writes; the wrapper passes
    // the name buffer's own length, which holds the longest class name with its NUL; no size is asked for.
    unsafe { SetupDiGetINFClassW(PCWSTR(path.as_ptr()), &mut class, &mut name, None) }
        .map_err(failing(&format!("SetupDiGetINFClassW({inf})")))?;
    // SAFETY: `class` is a live GUID the call reads; no window is named.
    let list = unsafe { SetupDiCreateDeviceInfoList(Some(&class), None) }
        .map_err(failing("SetupDiCreateDeviceInfoList"))?;
    // SAFETY: the call succeeded, so the list is ours to destroy once: on drop, on every path out of here.
    let list = unsafe { Owned::new(list) };
    let mut device = SP_DEVINFO_DATA {
        cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
        ..Default::default()
    };
    let (named, null, flags) = (PCWSTR(name.as_ptr()), PCWSTR::null(), DICD_GENERATE_ID);
    // SAFETY: the list is live; `name` started as zeros and holds the class name the first call wrote, so it ends in
    // a NUL; `class` is that call's GUID; no description and no window are named; `device` is a live element whose
    // `cbSize` is its size, which the call fills.
    unsafe { SetupDiCreateDeviceInfoW(*list, named, &class, null, None, flags, Some(&mut device)) }
        .map_err(failing("SetupDiCreateDeviceInfoW"))?;
    // The multi-string `Root\MttVDD\0\0`: the one hardware ID with its NUL, then the list's.
    let ids = HARDWARE_ID.encode_utf16().chain([0, 0]);
    let ids: Vec<u8> = ids.flat_map(u16::to_le_bytes).collect();
    let set = "SetupDiSetDeviceRegistryPropertyW(SPDRP_HARDWAREID)";
    // SAFETY: the list is live and `device` is its new element; the wrapper passes the buffer's own length.
    unsafe { SetupDiSetDeviceRegistryPropertyW(*list, &mut device, SPDRP_HARDWAREID, Some(&ids)) }
        .map_err(failing(set))?;
    // Read before the registration, which is then the last call: once the device is a node, its ID is returned.
    let instance_id = instance_id(*list, &device)?;
    let register = format!("SetupDiCallClassInstaller(DIF_REGISTERDEVICE, {instance_id})");
    // SAFETY: the list is live and `device` is its element. The pointer is made from a mutable borrow, because the
    // registration may write the element's `DevInst`.
    let registered =
        unsafe { SetupDiCallClassInstaller(DIF_REGISTERDEVICE, *list, Some(&raw mut device)) }
            .map_err(|e| failed(&register, code(&e)).0);
    Ok(CreatedDevice {
        instance_id,
        registered,
    })
}

/// [`UpdateDriverForPlugAndPlayDevicesW`]'s signature.
type UpdateDriver = unsafe extern "system" fn(
    HWND,
    PCWSTR,
    PCWSTR,
    UPDATEDRIVERFORPLUGANDPLAYDEVICES_FLAGS,
    *mut BOOL,
) -> BOOL;

/// `newdev.dll`'s [`UpdateDriverForPlugAndPlayDevicesW`], from System32 with its imports. The library stays loaded
/// for the rest of the process.
fn update_driver() -> SysResult<UpdateDriver> {
    // SAFETY: the name is a NUL-terminated literal; the flag keeps the library and its imports in System32; the file
    // handle the call reserves is none, as it must be.
    let newdev = unsafe { LoadLibraryExW(w!("newdev.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .map_err(failing("LoadLibraryExW(newdev.dll)"))?;
    // SAFETY: the module is loaded and never freed; the name is a NUL-terminated literal.
    let found = unsafe { GetProcAddress(newdev, s!("UpdateDriverForPlugAndPlayDevicesW")) };
    let found = found.ok_or_else(Error::from_thread).map_err(failing(
        "GetProcAddress(UpdateDriverForPlugAndPlayDevicesW)",
    ))?;
    // SAFETY: `found` is newdev.dll's UpdateDriverForPlugAndPlayDevicesW, whose documented signature `UpdateDriver`
    // gives; both are `extern "system"` function pointers of the same size.
    Ok(unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, UpdateDriver>(found) })
}

/// The install: the INF's package on every device with the hardware ID (preflight left only the one just created),
/// whatever driver Windows ranks higher, failing instead of showing a prompt. Then the wait, up to
/// [`DEVICE_START_WAIT`], for the device to be started with problem code 0; there is none when Windows asks for a
/// restart, since the device starts then. Once the install succeeds the package is in the driver store, so its
/// published name comes back whatever the device then shows (#1712).
pub fn install_package(inf: &str) -> SysResult<InstalledPackage> {
    // Read first, while a failure still changes nothing: the device whose driver names the package afterwards.
    let (before, _) = devices()?;
    let (id, path, mut reboot) = (wide(HARDWARE_ID), wide(inf), BOOL(0));
    let (on, from) = (PCWSTR(id.as_ptr()), PCWSTR(path.as_ptr()));
    let flags = INSTALLFLAG_FORCE | INSTALLFLAG_NONINTERACTIVE;
    let update = format!("UpdateDriverForPlugAndPlayDevicesW({inf})");
    let update_driver = update_driver()?;
    // SAFETY: `update_driver` is newdev.dll's, which stays loaded; `id` and `path` end in a NUL and outlive the call;
    // no window is named; `reboot` is a live local the call writes.
    unsafe { update_driver(HWND::default(), on, from, flags, &mut reboot) }
        .ok()
        .map_err(failing(&update))?;
    // The package is in the driver store now, so a failure to read its name says that it is left there.
    let none = format!("no {HARDWARE_ID} device was read before it");
    let device = before.first().ok_or(SystemError(none));
    let named = device.and_then(|device| driver_inf(&device.instance_id));
    let left = "the package is installed and its name unread, so it is left, to remove by hand";
    let published_name = named.map_err(|e| SystemError(format!("{e}: {left}")))?;
    let (restart, end) = (reboot.as_bool(), Instant::now() + DEVICE_START_WAIT);
    let started = loop {
        // A read that fails counts as not started, and is made again: the name comes back either way.
        let read = devices().map_err(|e| e.0);
        let now = read.and_then(|(vdd, _)| all_started(&vdd));
        if now.is_ok() || restart || Instant::now() >= end {
            break now;
        }
        std::thread::sleep(POLL);
    };
    Ok(InstalledPackage {
        published_name,
        restart,
        started,
    })
}

/// `Ok` when the driver's devices are all started with problem code 0, and there is one; else what one shows.
fn all_started(devices: &[VddDevice]) -> Result<(), String> {
    if devices.is_empty() {
        return Err(format!("no {HARDWARE_ID} device is present"));
    }
    let Some(d) = devices.iter().find(|d| !d.started || d.problem != 0) else {
        return Ok(());
    };
    let (id, started, problem) = (&d.instance_id, d.started, d.problem);
    let shown = format!("device {id}: started={started}, problem code {problem}");
    Err(shown)
}

/// The INF a device's driver came from, by its name in the system's INF folder: its package's published name, in
/// lower case as [`packages`] reports it (Microsoft's page writes `Oem<n>.inf`). Its form is the plan's to check.
fn driver_inf(instance_id: &str) -> SysResult<String> {
    // SAFETY: no class GUID and no window are named: an empty list, for a device of any class.
    let list = unsafe { SetupDiCreateDeviceInfoList(None, None) }
        .map_err(failing("SetupDiCreateDeviceInfoList"))?;
    // SAFETY: the call succeeded, so the list is ours to destroy once: on drop, on every path out of here.
    let list = unsafe { Owned::new(list) };
    let id = wide(instance_id);
    let mut device = SP_DEVINFO_DATA {
        cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
        ..Default::default()
    };
    // SAFETY: the list is live; `id` ends in a NUL and outlives the call; no window and no flag is given; `device` is
    // a live element whose `cbSize` is its size, which the call fills.
    unsafe { SetupDiOpenDeviceInfoW(*list, PCWSTR(id.as_ptr()), None, 0, Some(&mut device)) }
        .map_err(failing(&format!("SetupDiOpenDeviceInfoW({instance_id})")))?;
    // A file's name in the INF folder, so shorter than MAX_PATH characters; the buffer starts as zeros.
    let (mut kind, mut name) = (DEVPROPTYPE(0), [0u8; 2 * MAX_PATH as usize]);
    let (key, to) = (&DEVPKEY_Device_DriverInfPath, Some(name.as_mut_slice()));
    // SAFETY: the list is live and `device` is its element; `key` is a constant and `kind` a live local the call
    // writes; the wrapper passes the buffer's own length; no size is asked for, and the flags are zero.
    let read = unsafe { SetupDiGetDevicePropertyW(*list, &device, key, &mut kind, to, None, 0) };
    let call = format!("SetupDiGetDevicePropertyW({instance_id}, DEVPKEY_Device_DriverInfPath)");
    match read {
        Ok(()) => Ok(strings(&name).concat().to_ascii_lowercase()),
        // ERROR_NOT_FOUND (1168): the property doesn't exist, so no driver is installed on the device.
        Err(e) if code(&e) == ERROR_NOT_FOUND.0 => {
            Err(SystemError(format!("{call}: the device has no driver")))
        }
        Err(e) => Err(failed(&call, code(&e))),
    }
}

/// One removal by the in-box `pnputil.exe`: the system directory's tool by its absolute
/// path ([`process::run`]), whose own lines go to the console; [`pnputil_exit`] reads its exit code. It acts on the
/// one name given: which names are the installer's to remove is the plan's to decide, from the observations (#1712).
fn pnputil(args: &[&str]) -> SysResult<Deleted> {
    let run = format!("pnputil.exe {}", args.join(" "));
    let args: Vec<String> = args.iter().map(|&arg| arg.to_owned()).collect();
    pnputil_exit(&run, process::run("pnputil.exe", &args, PNPUTIL_WAIT)?)
}

/// The removal of the device with that instance ID: `pnputil /remove-device <instance ID>`.
pub fn remove_device(instance_id: &str) -> SysResult<Deleted> {
    pnputil(&["/remove-device", instance_id])
}

/// The deletion of the package with that published name from the driver store, uninstalled first from any
/// device still using it: `pnputil /delete-driver <oem<n>.inf> /uninstall`.
pub fn delete_package(name: &str) -> SysResult<Deleted> {
    pnputil(&["/delete-driver", name, "/uninstall"])
}

#[cfg(test)]
mod tests {
    use super::{MAX_PATH, PNPUTIL_WAIT, fs, os, packages, process, published, strings};
    use super::{all_started, create_device, devices, install_package, is_driver_inf};
    use super::{staged, store_location, update_driver};
    use crate::system::VddDevice;
    use crate::vdd::HARDWARE_ID;

    /// On Windows only, and reading only, so nothing on the machine changes: every present Display-class device has
    /// an instance ID and a name, and a service unless it is the driver's own: a `Root\MttVDD` node that a failed
    /// install left without a driver has none (#1712).
    #[test]
    fn the_display_class_list_reads_and_each_adapter_has_a_service() {
        let (_, adapters) = devices().unwrap();
        for adapter in &adapters {
            let named = !adapter.instance_id.is_empty() && !adapter.name.is_empty();
            let ours = |id: &String| id.eq_ignore_ascii_case(HARDWARE_ID);
            let served = adapter.hardware_ids.iter().any(ours) || !adapter.service.is_empty();
            assert!(named && served, "{adapter:?}");
        }
    }

    #[test]
    fn newdev_loads_from_system32_with_the_install_call() {
        assert!(update_driver().is_ok());
    }

    /// Changing nothing: an INF that doesn't exist fails the first call, and the install's own, each named, and the
    /// driver's devices are the same afterwards.
    #[test]
    fn a_missing_inf_fails_each_change_at_its_first_call_and_creates_no_device() {
        let (missing, before) = (r"C:\jdv-no-such-dir\MttVDD.inf", devices().unwrap().0);
        let created = create_device(missing).unwrap_err();
        assert!(created.0.starts_with("SetupDiGetINFClassW("), "{created}");
        let installed = install_package(missing).unwrap_err();
        let update = installed
            .0
            .starts_with("UpdateDriverForPlugAndPlayDevicesW(");
        assert!(update, "{installed}");
        assert_eq!(devices().unwrap().0, before);
    }

    #[test]
    fn the_wait_ends_only_when_every_device_is_started_with_no_problem() {
        let device = |started, problem| VddDevice {
            instance_id: r"ROOT\DISPLAY\0000".to_owned(),
            started,
            problem,
        };
        assert_eq!(all_started(&[device(true, 0)]), Ok(()));
        let stuck = all_started(&[device(true, 0), device(false, 28)]).unwrap_err();
        assert_eq!(
            stuck,
            r"device ROOT\DISPLAY\0000: started=false, problem code 28"
        );
        assert!(all_started(&[device(true, 31)]).is_err() && all_started(&[]).is_err());
    }

    /// Reading only. Both lists are empty on a machine without the driver; what they hold has the recorded forms.
    #[test]
    fn the_driver_device_and_package_lists_read() {
        let (vdd, _) = devices().unwrap();
        let upper = |id: &str| !id.is_empty() && id == id.to_ascii_uppercase();
        let all_upper = vdd.iter().all(|device| upper(&device.instance_id));
        assert!(all_upper, "{vdd:?}");
        for name in packages().unwrap() {
            assert_eq!(published(&name), Some(name.clone()));
        }
    }

    /// Reading only (#1712): a staged package is still listed when its location is first read into
    /// one character, since the read is made again with the size the call reports. So is an INF of the driver store
    /// itself, which every machine has, so the second read is made on a machine with no published INF too.
    #[test]
    fn a_staged_package_is_still_listed_when_its_first_buffer_is_short() {
        assert_eq!(staged(1).unwrap(), staged(MAX_PATH).unwrap());
        let windows = os::windows_dir().unwrap();
        let store = format!(r"{windows}\System32\DriverStore\FileRepository");
        // A package's folder is its INF's name, `_`, the architecture, `_` and a hash.
        let inf = |entry: fs::DirEntry| {
            let dir = entry.file_name().into_string().ok()?;
            let name = dir.split_once(".inf_")?.0.to_owned();
            Some(format!(r"{store}\{dir}\{name}.inf"))
        };
        let mut infs = fs::read_dir(&store).unwrap().flatten().filter_map(inf);
        let inf = infs.find(|inf| fs::metadata(inf).is_ok()).unwrap();
        let read = [1, MAX_PATH].map(|first| store_location(&inf, first));
        let same = read[0] == read[1] && matches!(&read[1], Ok(Some(_)));
        assert!(same, "{inf}: {read:?}");
    }

    /// Reading only, an enumeration that matches no device: the tool is found in the system directory and its exit
    /// code comes back, whatever it is. A tool that isn't there fails at its creation, named.
    #[test]
    fn pnputil_runs_by_its_system_path_and_a_missing_tool_is_a_named_failure() {
        let none = ["/enum-devices", "/instanceid", r"ROOT\JDV-NO-SUCH\0000"].map(String::from);
        let ran = process::run("pnputil.exe", &none, PNPUTIL_WAIT);
        assert!(ran.is_ok(), "{ran:?}");
        let (tool, want) = ("jdv-no-such.exe", "CreateProcessW(jdv-no-such.exe): ");
        let missing = process::run(tool, &[], PNPUTIL_WAIT).unwrap_err().0;
        assert!(missing.starts_with(want), "{missing}");
    }

    fn bytes(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_property_is_its_strings_up_to_the_lists_end() {
        let ids = strings(&bytes("Root\\MttVDD\0MttVDD\0\0past the end\0"));
        assert_eq!(ids, [r"Root\MttVDD", "MttVDD"]);
        assert_eq!(strings(&bytes("BasicDisplay\0\0\0\0")), ["BasicDisplay"]);
        assert_eq!(strings(&bytes("no NUL")), ["no NUL"]);
        assert!(strings(&bytes("\0\0")).is_empty() && strings(&[]).is_empty());
    }

    #[test]
    fn a_package_is_the_drivers_by_the_last_name_of_its_store_location() {
        let store = r"C:\Windows\System32\DriverStore\FileRepository";
        let package = format!(r"{store}\mttvdd.inf_amd64_0123456789abcdef");
        assert!(is_driver_inf(&format!(r"{package}\mttvdd.inf")));
        assert!(is_driver_inf(&format!(r"{package}\MttVDD.inf")));
        assert!(!is_driver_inf(&format!(r"{package}\notmttvdd.inf")));
        assert!(!is_driver_inf(&package) && !is_driver_inf(""));
        assert_eq!(published("OEM13.INF").as_deref(), Some("oem13.inf"));
        for other in ["oem.inf", "oem13.pnf", "oem1a.inf", "xoem1.inf"] {
            assert_eq!(published(other), None, "{other}");
        }
    }
}
