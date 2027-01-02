//! Common utilities shared by the service and the CLI.
#![forbid(unsafe_code)]

pub mod egress;
pub mod listen;
mod state;
mod tcp;
pub mod uplink;
pub use state::{StateDir, is_device_certificate};
pub use tcp::TcpMonitor;

/// Unix seconds. A clock before 1970 reads as zero.
pub fn now() -> u64 {
    std::time::UNIX_EPOCH.elapsed().unwrap_or_default().as_secs()
}
