//! Local, versioned HTTP API of a running Abyss agent.
//!
//! A client opens a fresh Unix stream per call. The daemon can restart
//! without invalidating the client or replaying a command. Only the daemon
//! needs the `server` feature. Neither side depends on the VPN runtime.
#![forbid(unsafe_code)]

mod types;
pub use types::{DeviceStatus, ExitAction, ExitStatus, MapStatus, Peer, Relay, Status};

#[cfg(unix)]
mod client;
#[cfg(unix)]
pub use client::Client;
#[cfg(all(unix, feature = "server"))]
pub mod server;

pub const DEFAULT_SOCKET: &str = if cfg!(target_os = "macos") {
    "/var/run/abyssd/abyssd.sock"
} else {
    "/run/abyssd/abyssd.sock"
};

/// Separate, policy-controlled listener of a Linux Mesh computer.
#[cfg(target_os = "linux")]
pub const DESKTOP_SOCKET: &str = "/run/abyss-ipc/desktop.sock";

/// Local console access, distinct from the root-only launchd socket.
#[cfg(target_os = "macos")]
pub const DESKTOP_SOCKET: &str = "/var/run/abyss-ipc/desktop.sock";

pub const MAX_REQUEST: usize = 1 << 20;
pub const MAX_RESPONSE: usize = 16 << 20;

#[cfg(unix)]
mod routes {
    pub const HEALTH: &str = "/v1/healthz";
    pub const STATUS: &str = "/v1/status";
    pub const USERS: &str = "/v1/users";
    pub const USE: &str = "/v1/exit/use";
    pub const AUTO: &str = "/v1/exit/auto";
    pub const OFF: &str = "/v1/exit/off";
    pub const IMPORT: &str = "/v1/exit/import";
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
