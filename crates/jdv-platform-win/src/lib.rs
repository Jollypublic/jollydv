//! Windows service, session-0 to console launch, Winlogon, SendSAS
//!
//! Four seams for the Windows host (ADR-001 §1): `service`, `launch`, `desktop` and `sas`. Each holds a trait and a
//! Win32 type named for it (`Win32Service`). `launch` is `cfg(windows)`; `sas` builds everywhere with its fake, and
//! only its Win32 type is `cfg(windows)`, as does `desktop`; `service`, with its event queue and fake, builds on every
//! target and only its Win32 type is `cfg(windows)`. The `probe` module, the Windows probe's data types and its `Probe`
//! trait, makes no OS call and builds on every target; its Win32 implementation is
//! `cfg(windows)`. `launch`, `desktop`, `sas` and `service` make their real calls; `cmdline`, the
//! launch's command-line quoting, `console`, `supervisor`, `leave`, `launch_plan`, `follower`, `account`, `membership`,
//! `budget` and `budget_table` build everywhere. `console_query`, the console session query and the shared clock,
//! builds everywhere with its fakes; only its `Win32Console` and `Win32Clock` are `cfg(windows)`.
//! `sas_plan`, the attention-sequence plan, builds everywhere with no OS call.
//! `display_plan`, the display decision, builds everywhere with no OS call too.
//! `display`, the snapshot that it decides on and the apply and restore of a decision, is
//! `cfg(windows)`.
//! `logon`, the account check, builds everywhere with its fake and `Password`; only its
//! Win32 type is `cfg(windows)`. So does `datadir`, the data directory's check. `net`, the
//! listener's `SO_EXCLUSIVEADDRUSE`, is `cfg(windows)`.
//! `scm`, what jdvd's selftest asks of the service control manager, builds everywhere with its
//! types; only its calls are `cfg(windows)`.
//! `trusted`, the rule for what `jdvd` serves and its own pair, builds everywhere with its seam
//! and fake; only its Win32 type is `cfg(windows)`.
//! `eventlog`, the error line of a stop in the Application event log, builds everywhere with its
//! seam, fake and cut; only its Win32 type is `cfg(windows)`.
//! `dll`, the DLL search restricted before the agent loads OpenH264, is `cfg(windows)`.
//! `domain`, the host's account domain, which says whether a signed-in account is local, builds
//! everywhere with its seam, fake and `is_local`; only its Win32 type is `cfg(windows)`.
//! `policy`, the host's lockout policy and the account lookups by SID, builds everywhere
//! with its seam, fake and decisions; only its Win32 type is `cfg(windows)`.
//! `audio_probe`, the Windows probe's audio checks, builds everywhere with its seam and fake; only
//! its Win32 type is `cfg(windows)`.
//! `session_state`, a session's user name and lock flag and the `DisableCAD` value, builds
//! everywhere with its seam and fake; only its Win32 type is `cfg(windows)`. So does `lock`, the lock request's
//! `LockWorkStation`.
//! `sas_policy`, the `SoftwareSASGeneration` value and the service's crash marker, builds
//! everywhere with its seam and fake; only its Win32 type is `cfg(windows)`. `sas_guard`, the guarded write of that
//! value and its recovery at service start, builds everywhere with no OS call.
// unsafe is allowed in this crate; every unsafe block needs a // SAFETY: comment.

pub mod account_name;
pub mod audio_probe;
pub mod budget_table;
pub mod clipboard;
pub mod clipboard_gate;
pub mod clipboard_text;
pub mod command_line;
pub mod console_query;
pub mod console_tracker;
pub mod data_dir;
pub mod desktop;
#[cfg(windows)]
pub mod display;
pub mod display_plan;
#[cfg(windows)]
pub mod dll;
pub mod domain;
pub mod eventlog;
pub mod followed_desktops;
pub mod follower;
#[cfg(windows)]
pub mod launch;
pub mod launch_plan;
pub mod leave;
pub mod line_grammar;
pub mod lock;
pub mod lock_confirm;
pub mod lock_plan;
pub mod lockout_policy;
pub mod logon;
pub mod membership;
#[cfg(windows)]
pub mod net;
pub mod policy;
pub mod probe;
#[cfg(windows)]
pub mod processes;
pub mod sas;
pub mod sas_guard;
pub mod sas_plan;
pub mod sas_policy;
pub mod sas_trigger;
pub mod scm;
pub mod selftest;
pub mod service;
pub mod session_state;
pub mod supervisor;
pub mod trusted;
pub mod user_file;
pub mod user_file_fs;
pub mod user_file_plan;

// The modules' old paths, kept for their users.
pub use account_name as account;
pub use clipboard_gate as clip_gate;
pub use clipboard_text as clip_text;
pub use command_line as cmdline;
pub use console_tracker as console;
pub use data_dir as datadir;
pub use followed_desktops as desktops;
pub use lockout_policy as budget;
pub use user_file as userfile;
#[cfg(windows)]
pub use user_file_fs as userfile_fs;
pub use user_file_plan as userfile_plan;

/// The UTF-16 text in `buffer` up to its first NUL, or all of it.
#[cfg(windows)]
fn text(buffer: &[u16]) -> String {
    let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..len])
}
