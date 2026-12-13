//! The Windows probe's audio checks (AUD-1 to AUD-4, AUD-6, AUD-7): the seam, its fake, and the Win32 calls behind
//! it; [`read`] tallies a loopback read.
//!
//! The trait, its types and [`FakeAudioProbe`] build on every target, so the probe's crate tests its audio lines on
//! Linux; only `Win32AudioProbe` is `cfg(windows)`. A method fails with the call that failed and its code, as the
//! other probe checks do.

use crate::probe::{Code, Failure};

pub mod read;

/// The two services AUD-1 reads, in [`AudioProbe::services`]' order.
pub const SERVICES: [&str; 2] = ["Audiosrv", "AudioEndpointBuilder"];

/// The format `convert` asks for: 48 kHz stereo 32-bit float, with `AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM` and
/// `AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY`.
#[rustfmt::skip]
pub const CONVERTED: Format = Format { rate: 48_000, channels: 2, float: true };

/// A service as the service control manager reports it (AUD-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Service {
    /// One of [`SERVICES`].
    pub name: &'static str,
    /// `dwCurrentState`, e.g. 1 `SERVICE_STOPPED`, 4 `SERVICE_RUNNING`.
    pub state: u32,
    /// `dwStartType`: 2 `SERVICE_AUTO_START`, 3 `SERVICE_DEMAND_START`, 4 `SERVICE_DISABLED`.
    pub start: u32,
}

/// An endpoint's mix format (AUD-3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    /// Frames a second (`nSamplesPerSec`).
    pub rate: u32,
    pub channels: u16,
    /// IEEE float samples: `WAVE_FORMAT_IEEE_FLOAT`, or `WAVE_FORMAT_EXTENSIBLE` with
    /// `KSDATAFORMAT_SUBTYPE_IEEE_FLOAT`; anything else is integer PCM.
    pub float: bool,
}

/// One read of a loopback stream (AUD-4, AUD-6, AUD-7), every count over the read's length.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Read {
    /// Packets `GetBuffer` gave.
    pub packets: u32,
    /// Packets not flagged `AUDCLNT_BUFFERFLAGS_SILENT` with a sample that is not 0.
    pub non_silent: u32,
    /// Frames over all packets; over the read's length, the rate delivered (AUD-3).
    pub frames: u64,
    /// Packets flagged `AUDCLNT_BUFFERFLAGS_SILENT`.
    pub silent: u32,
    /// Packets flagged `AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY`.
    pub discontinuity: u32,
    /// The largest absolute sample of the packets not flagged `SILENT`, full scale 1.
    pub max_abs: f32,
    /// Event-driven reads: the waits on the event, each with a 10 ms time-out (AUD-6); 0 when polled.
    pub waits: u32,
    /// The waits that timed out: as many as `waits` means the event never fired.
    pub timeouts: u32,
    /// Packets flagged `AUDCLNT_BUFFERFLAGS_TIMESTAMP_ERROR`.
    pub timestamp_error: u32,
    /// The median and the largest lag in microseconds, `QueryPerformanceCounter` at `GetBuffer` minus the packet's
    /// QPC position over 10, of the packets without `TIMESTAMP_ERROR` (AUD-7); `None` when there is none.
    pub lag_us: Option<(u64, u64)>,
}

/// The probe's audio checks. Each call stands alone: it opens what it needs and releases it all before it returns.
pub trait AudioProbe {
    /// [`SERVICES`]' state and start type (AUD-1).
    fn services(&mut self) -> Result<[Service; 2], Failure>;
    /// The default render endpoint's (`eRender`, `eConsole`) friendly name; `GetDefaultAudioEndpoint` fails with
    /// `E_NOTFOUND` when there is none (AUD-1).
    fn default_render(&mut self) -> Result<String, Failure>;
    /// The count of active render endpoints (AUD-1).
    fn render_count(&mut self) -> Result<u32, Failure>;
    /// Initialises shared-mode loopback on the default render endpoint, in its mix format or, with `convert`, in
    /// [`CONVERTED`], and gets its capture client; it gives the mix format either way (AUD-2, AUD-3).
    fn loopback_init(&mut self, convert: bool) -> Result<Format, Failure>;
    /// Reads loopback for `ms`, initialised as [`AudioProbe::loopback_init`] does, polled every 10 ms or, with
    /// `events`, event-driven (AUD-4, AUD-6, AUD-7).
    fn loopback_read(&mut self, convert: bool, events: bool, ms: u32) -> Result<Read, Failure>;
}

/// An [`AudioProbe`] on every target that gives its fields as its answers, for tests and for hosts without the
/// calls.
#[derive(Clone, Debug, PartialEq)]
pub struct FakeAudioProbe {
    pub services: Result<[Service; 2], Failure>,
    pub default_render: Result<String, Failure>,
    pub render_count: Result<u32, Failure>,
    /// `loopback_init(false)`'s answer, and `loopback_init(true)`'s.
    pub init: [Result<Format, Failure>; 2],
    /// `loopback_read`'s answer, whatever its arguments.
    pub read: Result<Read, Failure>,
}

pub use FakeAudioProbe as Fake;

impl FakeAudioProbe {
    /// Every call `Unsupported`, each failure naming the call the Win32 implementation would fail at first.
    #[rustfmt::skip]
    pub fn unsupported() -> Self {
        let no = |call| Failure { call, code: Code::Unsupported };
        Self {
            services: Err(no("OpenSCManagerW")),
            default_render: Err(no("GetDefaultAudioEndpoint")),
            render_count: Err(no("EnumAudioEndpoints")),
            init: [Err(no("Initialize")); 2],
            read: Err(no("loopback_read")),
        }
    }
}

#[rustfmt::skip] // each answer is its field
impl AudioProbe for FakeAudioProbe {
    fn services(&mut self) -> Result<[Service; 2], Failure> { self.services }
    fn default_render(&mut self) -> Result<String, Failure> { self.default_render.clone() }
    fn render_count(&mut self) -> Result<u32, Failure> { self.render_count }
    fn loopback_init(&mut self, convert: bool) -> Result<Format, Failure> { self.init[usize::from(convert)] }
    fn loopback_read(&mut self, _: bool, _: bool, _: u32) -> Result<Read, Failure> { self.read }
}

#[cfg(windows)]
pub use win32::{Win32AudioProbe, Win32AudioProbe as Win32};

#[cfg(windows)]
#[rustfmt::skip] // laid out by hand, as probe.rs's tables are, to keep the diff within CONTRIBUTING's 400 lines
mod win32 {
    use windows::Win32::Devices::FunctionDiscovery::PKEY_Device_FriendlyName;
    use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
    use windows::Win32::Media::Audio::*;
    use windows::Win32::Media::Multimedia::{KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, WAVE_FORMAT_IEEE_FLOAT};
    use windows::Win32::System::Com::StructuredStorage::PropVariantClear;
    use windows::Win32::System::Com::*;
    use windows::Win32::System::Services::*;
    use windows::Win32::System::Variant::VT_LPWSTR;
    use windows::core::{Error, PCWSTR};

    use super::{AudioProbe, CONVERTED, Format, Read, SERVICES, Service};
    use crate::launch::code_of;
    use crate::probe::Failure;

    /// `WAVE_FORMAT_EXTENSIBLE` (mmreg.h), whose constant would take a `windows` feature of its own.
    const WAVE_FORMAT_EXTENSIBLE: u32 = 0xFFFE;
    /// `Initialize`'s buffer, in 100 ns units: 1 s, as Microsoft's "Capturing a Stream" has it.
    const BUFFER: i64 = 10_000_000;

    /// The Win32 [`AudioProbe`].
    #[derive(Debug, Default)]
    pub struct Win32AudioProbe;

    pub(super) fn failed(call: &'static str) -> impl FnOnce(Error) -> Failure {
        move |error| Failure { call, code: code_of(&error) }
    }

    /// A value released by its closure when dropped, on every path.
    pub(super) struct Guard<T, F: FnMut(&mut T)>(pub(super) T, pub(super) F);

    impl<T, F: FnMut(&mut T)> Drop for Guard<T, F> {
        fn drop(&mut self) {
            (self.1)(&mut self.0);
        }
    }

    /// COM on the calling thread, uninitialised when dropped if this call initialised it. Bound first in each
    /// function, so every interface bound after it is released before it.
    pub(super) fn com() -> Result<impl Drop, Failure> {
        // SAFETY: no reserved pointer; a success is balanced by the guard's CoUninitialize on this thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr != RPC_E_CHANGED_MODE {
            hr.ok().map_err(failed("CoInitializeEx"))?; // RPC_E_CHANGED_MODE: usable, not ours to release
        }
        let release = |&mut ours: &mut bool| {
            if ours {
                // SAFETY: balances this thread's successful CoInitializeEx above, after every later interface.
                unsafe { CoUninitialize() }
            }
        };
        Ok(Guard(hr.is_ok(), release))
    }

    /// A service manager's or a service's handle, closed when dropped.
    type Handle = Guard<SC_HANDLE, fn(&mut SC_HANDLE)>;

    /// The handle of a successful open, or the open's failure.
    fn handle(opened: windows::core::Result<SC_HANDLE>, call: &'static str) -> Result<Handle, Failure> {
        // SAFETY: the handle came from a successful open and is closed once, when the guard drops.
        let close: fn(&mut SC_HANDLE) = |h| drop(unsafe { CloseServiceHandle(*h) });
        Ok(Guard(opened.map_err(failed(call))?, close))
    }

    fn service(scm: SC_HANDLE, name: &'static str) -> Result<Service, Failure> {
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let access = SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG;
        // SAFETY: `scm` is open, and `wide` is NUL-terminated UTF-16 that outlives the call.
        let opened = unsafe { OpenServiceW(scm, PCWSTR(wide.as_ptr()), access) };
        let (service, mut status) = (handle(opened, "OpenServiceW")?, SERVICE_STATUS::default());
        // SAFETY: the handle is open with SERVICE_QUERY_STATUS; `status` is a live structure the call writes.
        unsafe { QueryServiceStatus(service.0, &raw mut status) }.map_err(failed("QueryServiceStatus"))?;
        // 8 KiB is the most the call writes (Microsoft's page); the u64s align the structure at its start.
        let (mut config, mut needed) = ([0u64; 1024], 0);
        let head = config.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        // SAFETY: the handle is open with SERVICE_QUERY_CONFIG; `head` is 8,192 writable, aligned bytes.
        let read = unsafe { QueryServiceConfigW(service.0, Some(head), 8192, &raw mut needed) };
        read.map_err(failed("QueryServiceConfigW"))?;
        // SAFETY: the call succeeded, so `config` begins with the structure it wrote.
        let start = unsafe { (*head).dwStartType.0 };
        Ok(Service { name, state: status.dwCurrentState.0, start })
    }

    /// The device enumerator; the caller's COM guard outlives it.
    fn devices() -> Result<IMMDeviceEnumerator, Failure> {
        // SAFETY: COM is initialised on this thread; the interface is released on drop.
        unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }.map_err(failed("CoCreateInstance"))
    }

    /// The default render endpoint (`eRender`, `eConsole`).
    fn endpoint() -> Result<IMMDevice, Failure> {
        // SAFETY: a call on a live interface with two enumerated values.
        unsafe { devices()?.GetDefaultAudioEndpoint(eRender, eConsole) }.map_err(failed("GetDefaultAudioEndpoint"))
    }

    /// The format `mix` points at: a `WAVEFORMATEX` and, for `WAVE_FORMAT_EXTENSIBLE` with `cbSize` 22 or more, a
    /// `WAVEFORMATEXTENSIBLE`; and the bytes of each sample.
    fn format(mix: *const WAVEFORMATEX) -> (Format, usize) {
        // SAFETY: `mix` is a live format from a successful GetMixFormat, read unaligned as it is packed.
        let head = unsafe { mix.read_unaligned() };
        let float = match u32::from(head.wFormatTag) {
            WAVE_FORMAT_IEEE_FLOAT => true,
            WAVE_FORMAT_EXTENSIBLE if head.cbSize >= 22 => {
                // SAFETY: `cbSize` says the extensible structure's extra bytes follow the header in the same block.
                let extensible = unsafe { mix.cast::<WAVEFORMATEXTENSIBLE>().read_unaligned() };
                let sub = extensible.SubFormat; // a copy: the structure is packed
                sub == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT
            }
            _ => false,
        };
        let width = usize::from(head.nBlockAlign) / usize::from(head.nChannels.max(1));
        (Format { rate: head.nSamplesPerSec, channels: head.nChannels, float }, width)
    }

    /// A loopback stream with its capture client, as [`open`] gives it; the caller's COM guard outlives it.
    pub(super) struct Stream {
        pub(super) client: IAudioClient,
        pub(super) capture: IAudioCaptureClient,
        /// The endpoint's mix format (AUD-3).
        pub(super) mix: Format,
        /// The stream's format, [`CONVERTED`] or `mix`, and the bytes of each of its samples.
        pub(super) format: Format,
        pub(super) width: usize,
    }

    /// Initialises shared-mode loopback on the default render endpoint, in its mix format or, with `convert`, in
    /// [`CONVERTED`], and gets its capture client; with `events`, `AUDCLNT_STREAMFLAGS_EVENTCALLBACK` and both
    /// durations 0 (AUD-6).
    pub(super) fn open(convert: bool, events: bool) -> Result<Stream, Failure> {
        // SAFETY: a call on a live interface, with no activation parameters; the client is released on drop.
        let client: IAudioClient = unsafe { endpoint()?.Activate(CLSCTX_ALL, None) }.map_err(failed("Activate"))?;
        // SAFETY: a call on a live client.
        let mix = unsafe { client.GetMixFormat() }.map_err(failed("GetMixFormat"))?;
        // SAFETY: the format came from the successful GetMixFormat above and is freed once, here.
        let mix = Guard(mix, |m: &mut *mut WAVEFORMATEX| unsafe { CoTaskMemFree(Some(m.cast_const().cast())) });
        let block = CONVERTED.channels * 4;
        #[expect(clippy::cast_possible_truncation, reason = "WAVE_FORMAT_IEEE_FLOAT is 3")]
        let converted = WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_IEEE_FLOAT as u16, nChannels: CONVERTED.channels,
            nSamplesPerSec: CONVERTED.rate, nAvgBytesPerSec: CONVERTED.rate * u32::from(block),
            nBlockAlign: block, wBitsPerSample: 32, cbSize: 0,
        };
        let (mut flags, mut asked, mut buffer) = (AUDCLNT_STREAMFLAGS_LOOPBACK, mix.0.cast_const(), BUFFER);
        if convert {
            flags |= AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
            asked = &raw const converted;
        }
        if events {
            (flags, buffer) = (flags | AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0);
        }
        // SAFETY: a live client; `asked` points at `converted` or at the mix format, both alive for the call;
        // a shared stream's periodicity is 0, and no session GUID.
        unsafe { client.Initialize(AUDCLNT_SHAREMODE_SHARED, flags, buffer, 0, asked, None) }
            .map_err(failed("Initialize"))?;
        // SAFETY: a call on an initialised client; the capture client is released on drop.
        let capture: IAudioCaptureClient = unsafe { client.GetService() }.map_err(failed("GetService"))?;
        let (mix, width) = format(mix.0);
        let (format, width) = if convert { (CONVERTED, 4) } else { (mix, width) };
        Ok(Stream { client, capture, mix, format, width })
    }

    impl AudioProbe for Win32AudioProbe {
        fn services(&mut self) -> Result<[Service; 2], Failure> {
            // SAFETY: two NULLs name the local machine's active database; no memory of ours is written.
            let opened = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) };
            let scm = handle(opened, "OpenSCManagerW")?;
            Ok([service(scm.0, SERVICES[0])?, service(scm.0, SERVICES[1])?])
        }

        fn default_render(&mut self) -> Result<String, Failure> {
            let _com = com()?;
            // SAFETY: a call on a live interface; the store is released on drop.
            let store = unsafe { endpoint()?.OpenPropertyStore(STGM_READ) }.map_err(failed("OpenPropertyStore"))?;
            // SAFETY: a live store and a static key.
            let value = unsafe { store.GetValue(&PKEY_Device_FriendlyName) }.map_err(failed("GetValue"))?;
            // SAFETY: the value came from the successful GetValue above and is cleared once, here.
            let value = Guard(value, |v| drop(unsafe { PropVariantClear(v) }));
            // SAFETY: the tag says which member of the union holds the value; a `VT_LPWSTR` value is a
            // NUL-terminated string, alive until the guard clears it. An absent name (`VT_EMPTY`) is an empty one.
            Ok(unsafe {
                let inner = &value.0.Anonymous.Anonymous;
                let text = inner.Anonymous.pwszVal;
                let named = inner.vt == VT_LPWSTR && !text.is_null();
                if named { String::from_utf16_lossy(text.as_wide()) } else { String::new() }
            })
        }

        fn render_count(&mut self) -> Result<u32, Failure> {
            let _com = com()?;
            // SAFETY: a call on a live interface with an enumerated value and a state mask.
            let active = unsafe { devices()?.EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE) }
                .map_err(failed("EnumAudioEndpoints"))?;
            // SAFETY: a call on a live collection.
            unsafe { active.GetCount() }.map_err(failed("GetCount"))
        }

        fn loopback_init(&mut self, convert: bool) -> Result<Format, Failure> {
            let _com = com()?;
            Ok(open(convert, false)?.mix)
        }

        fn loopback_read(&mut self, convert: bool, events: bool, ms: u32) -> Result<Read, Failure> {
            super::read::loopback_read(convert, events, ms)
        }
    }
}

#[cfg(test)]
#[rustfmt::skip] // tables of answers, one per line
mod tests {
    use super::*;

    fn hresult(call: &'static str, hr: u32) -> Failure {
        Failure { call, code: Code::Hresult(hr.cast_signed()) }
    }

    const PCM: Format = Format { rate: 44_100, channels: 6, float: false };

    fn working() -> FakeAudioProbe {
        let service = |name| Service { name, state: 4, start: 2 };
        let read = Read { packets: 1000, non_silent: 990, frames: 480_000, max_abs: 0.5, ..Read::default() };
        FakeAudioProbe {
            services: Ok(SERVICES.map(service)),
            default_render: Ok("Speakers".to_owned()),
            render_count: Ok(1),
            init: [Ok(PCM), Ok(CONVERTED)],
            read: Ok(Read { waits: 1000, timeouts: 3, lag_us: Some((900, 4000)), ..read }),
        }
    }

    fn shown<T>(answer: Result<T, Failure>) -> String {
        answer.map_or_else(|failure| failure.to_string(), |_| "ok".to_owned())
    }

    #[test]
    fn each_method_gives_its_answer() {
        let mut fake = working();
        let services = fake.services().unwrap().map(|s| (s.name, s.state, s.start));
        assert_eq!(services, [("Audiosrv", 4, 2), ("AudioEndpointBuilder", 4, 2)]);
        assert_eq!((fake.default_render().as_deref(), fake.render_count()), (Ok("Speakers"), Ok(1)));
        assert_eq!((fake.loopback_init(false), fake.loopback_init(true)), (Ok(PCM), Ok(CONVERTED)));
        let read = fake.loopback_read(true, true, 10_000).unwrap();
        assert_eq!((read.frames, read.waits, read.timeouts, read.lag_us), (480_000, 1000, 3, Some((900, 4000))));
        assert_eq!(CONVERTED, Format { rate: 48_000, channels: 2, float: true });
        assert_eq!(Read::default().lag_us, None, "an empty read has no lag");
    }

    #[test]
    fn each_failure_is_the_call_and_its_code() {
        let mut fake = working();
        fake.services = Err(Failure { call: "OpenServiceW", code: Code::Win32(1060) });
        fake.default_render = Err(hresult("GetDefaultAudioEndpoint", 0x8007_0490)); // E_NOTFOUND
        fake.render_count = Err(hresult("EnumAudioEndpoints", 0x8007_0005));
        fake.init[1] = Err(hresult("Initialize", 0x8889_0008)); // AUDCLNT_E_UNSUPPORTED_FORMAT
        fake.read = Err(hresult("GetBuffer", 0x8889_0004)); // AUDCLNT_E_DEVICE_INVALIDATED
        assert_eq!(shown(fake.services()), "OpenServiceW 0x00000424");
        assert_eq!(shown(fake.default_render()), "GetDefaultAudioEndpoint 0x80070490");
        assert_eq!(shown(fake.render_count()), "EnumAudioEndpoints E_ACCESSDENIED (0x80070005)");
        assert_eq!(shown(fake.loopback_init(false)), "ok", "only the converted init fails");
        assert_eq!(shown(fake.loopback_init(true)), "Initialize 0x88890008");
        assert_eq!(shown(fake.loopback_read(false, false, 1000)), "GetBuffer 0x88890004");
    }

    #[test]
    fn the_unsupported_fake_fails_every_call() {
        let mut fake = FakeAudioProbe::unsupported();
        assert_eq!(shown(fake.services()), "OpenSCManagerW unsupported");
        assert_eq!(shown(fake.default_render()), "GetDefaultAudioEndpoint unsupported");
        assert_eq!(shown(fake.render_count()), "EnumAudioEndpoints unsupported");
        assert_eq!(shown(fake.loopback_init(true)), "Initialize unsupported");
        assert_eq!(shown(fake.loopback_read(true, false, 10)), "loopback_read unsupported");
    }

    /// Any answer is one AUD-1 prints: a host may lack either service, or deny the query.
    #[cfg(windows)]
    #[test]
    fn services_answers_on_windows() {
        match Win32AudioProbe.services() {
            Ok(services) => assert_eq!(services.map(|s| s.name), SERVICES),
            Err(failure) => assert!(!failure.call.is_empty(), "{failure}"),
        }
    }
}
