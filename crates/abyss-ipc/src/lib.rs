//! Local, versioned HTTP API of a running Abyss agent.
//!
//! A client opens a fresh Unix stream or named pipe per call. The daemon can restart
//! without invalidating the client or replaying a command. Only the daemon
//! needs the `server` feature. Neither side depends on the VPN runtime.
#![forbid(unsafe_code)]

mod types;
pub use types::{
    DeviceStatus, ExitAction, ExitStatus, ExposeChange, ExposeKind, ExposedService, MapStatus, NamesStatus, Peer,
    Relay, Status,
};

#[cfg(any(unix, windows))]
mod client;
#[cfg(any(unix, windows))]
pub use client::Client;
#[cfg(all(any(unix, windows), feature = "server"))]
pub mod server;

/// Only administrators can create a pipe with the prefix that Windows has,
/// so nobody else can answer in place of the agent.
pub const DEFAULT_SOCKET: &str = if cfg!(windows) {
    r"\\.\pipe\ProtectedPrefix\Administrators\Abyss\agent"
} else if cfg!(target_os = "macos") {
    "/var/run/abyssd/abyssd.sock"
} else {
    "/run/abyssd/abyssd.sock"
};

/// Separate, policy-controlled listener of a Mesh computer. On macOS it is
/// for the local console, distinct from the root-only launchd socket.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub const DESKTOP_SOCKET: &str = if cfg!(windows) {
    r"\\.\pipe\ProtectedPrefix\Administrators\Abyss\desktop"
} else if cfg!(target_os = "macos") {
    "/var/run/abyss-ipc/desktop.sock"
} else {
    "/run/abyss-ipc/desktop.sock"
};

/// Windows keeps pipes apart from files. One that is given as the path of a
/// file, such as that in a state directory, gets a name made from this path.
#[cfg(windows)]
fn pipe(path: &std::path::Path) -> std::ffi::OsString {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    if path.starts_with(r"\\.\pipe") {
        return path.into();
    }
    // FNV-1a, the same in every version of the agent and its clients.
    let hash = path
        .to_string_lossy()
        .to_lowercase()
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
    format!(r"\\.\pipe\abyssd-{hash:016x}").into()
}

pub const MAX_REQUEST: usize = 1 << 20;
pub const MAX_RESPONSE: usize = 16 << 20;

#[cfg(any(unix, windows))]
mod routes {
    pub const HEALTH: &str = "/v1/healthz";
    pub const STATUS: &str = "/v1/status";
    pub const MAP_STATUS: &str = "/v1/status?mesh=1";
    pub const USERS: &str = "/v1/users";
    pub const USE: &str = "/v1/exit/use";
    pub const AUTO: &str = "/v1/exit/auto";
    pub const OFF: &str = "/v1/exit/off";
    pub const IMPORT: &str = "/v1/exit/import";
    pub const EXPOSE: &str = "/v1/expose";
}

/// Do not include socket paths, request bodies, or arbitrary text returned
/// by another process in errors shown in a terminal, a log or a webview.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("The local agent is unavailable")]
    Unavailable,
    #[error("Access to the local agent was denied")]
    Denied,
    #[error("The local agent did not answer in time")]
    Timeout,
    #[error("The local agent does not support this operation")]
    Unsupported,
    #[error("Invalid response from the local agent")]
    InvalidResponse,
    #[error("The request exceeds 1 MiB")]
    RequestTooLarge,
    #[error("The response exceeds 16 MiB")]
    ResponseTooLarge,
    #[error("The agent refused the request")]
    Refused,
    #[error("This agent is not a Mesh computer")]
    NotDevice,
    #[error("No such exit. See abyssd exit list")]
    UnknownExit,
    #[error("Add exits first with abyssd exit import")]
    NoExits,
    #[error(
        "Strict reverse path filtering would drop replies to the agent. Set rp_filter to 2 on the interface with the default IPv4 route"
    )]
    StrictReversePathFilter,
}
