//! The Windows stand-in for linux/platform.rs, `crate::platform` on Windows. Its sign-in is a Windows account's
//! (`windows::sign_in`), and a create is the agent's launch into the console session and its channel
//! (`windows::agent_launch`); an attach re-checks the account by the token's SID (`Signin::recheck`).

use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use jdv_platform_win::console_query::{ConsoleQuery, Win32Console};
use jdv_platform_win::lock_plan::Console;
use jdv_platform_win::membership::Recheck;
use jdv_platform_win::sas::{Sas, Win32Sas};
use jdv_platform_win::sas_plan::{Plan, decide};
use jdv_platform_win::sas_policy::{SasPolicy, Win32SasPolicy};
use jdv_platform_win::session_state::{SessionState, Win32SessionState};

use crate::sessions::{Created, Platform};
use crate::tokens::WinAccount;
use crate::windows::agent_launch::Agents;
use crate::windows::lock::{LockOnLeave, Reads};
use crate::windows::sign_in::Signin;

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "jdvd doesn't run sessions on Windows yet",
    )
}

/// The sign-in check: a Windows account's, through `LogonUserW`.
#[derive(Clone)]
pub struct SignInBackend(Arc<Signin>);

impl SignInBackend {
    pub fn system() -> Self {
        Self(Signin::system())
    }

    /// The Windows sign-in `/sign-in` runs.
    pub fn signin(&self) -> &Signin {
        &self.0
    }
}

/// jdvd's end of a session's local channel: the stream its two pipe threads are bridged to.
pub type AgentEnd = tokio::io::DuplexStream;

/// The agent's end as the async stream the agent channel runs on.
pub fn agent_stream(agent: AgentEnd) -> io::Result<tokio::io::DuplexStream> {
    Ok(agent)
}

/// No create starts a teardown, so there is none to wait for.
pub fn join_teardowns() {}

/// The platform whose create launches the agent into the console session, whose attach re-checks the
/// account with the sign-in's lookups, and which locks on leave.
pub struct WinPlatform(Agents, Arc<Signin>, LockOnLeave);

impl WinPlatform {
    /// `rt` is the runtime the agents' channels run on; `openh264`, `display_mode` and `enabled` are jdvd's own
    /// `--openh264-path`, `--display-mode` and `--lock-on-leave`; `service`, whether it runs as the service.
    pub fn new(
        rt: tokio::runtime::Handle,
        openh264: &Path,
        display_mode: Option<jdv_platform_win::display_plan::Mode>,
        (enabled, service): (bool, bool),
    ) -> Self {
        let (agents, reads) = (
            Agents::new(rt, openh264, display_mode),
            Arc::new(Win32Reads(service)),
        );
        Self(agents, Signin::system(), LockOnLeave { enabled, reads })
    }
}

/// Lock on leave's reads as Win32 calls: `session_state`'s query of the console session of the moment and its
/// `DisableCAD`, the attention sequence's library and its policy value, with whether jdvd is a service.
struct Win32Reads(bool);

impl Reads for Win32Reads {
    fn console(&self) -> Option<Console> {
        Win32SessionState.query(Win32Console.current()?).ok()
    }

    fn cad(&self) -> Option<u32> {
        Win32SessionState.cad()
    }

    fn sas(&self) -> Plan {
        decide(Win32Sas.availability(), self.0, Win32SasPolicy.read())
    }
}

impl Platform for WinPlatform {
    /// Never asked: a console host's attach re-checks the account by SID instead (`recheck`), never by a name.
    fn account(&self, _: &str) -> io::Result<(String, u32)> {
        Err(unsupported())
    }

    /// By the SID in the token's record, through the `Policy` seam.
    fn recheck(&self, win: Option<WinAccount>) -> Recheck {
        self.1.recheck(win)
    }

    /// The session of kind `console` belongs to no Windows user, so only `id` and the
    /// agent's path are used.
    fn create(&self, _: &str, _: u32, id: &str, agent: &Path, _: IpAddr) -> io::Result<Created> {
        let made = self.0.create(id, agent)?;
        Ok(Created {
            agent: made.stream,
            kill: made.kill,
            exited: made.exited,
        })
    }

    /// A Windows host has one session, of kind `console`.
    fn console(&self) -> bool {
        true
    }

    /// `WTSGetActiveConsoleSessionId`, asked each time.
    fn console_session(&self) -> Option<u32> {
        Win32Console.current()
    }

    fn lock_on_leave(&self) -> Option<LockOnLeave> {
        Some(self.2.clone())
    }
}
