//! Common utilities shared by the service and the CLI.
#![forbid(unsafe_code)]

pub mod egress;
mod state;
pub use state::StateDir;

/// Unix seconds. A clock before 1970 reads as zero.
pub fn now() -> u64 {
    std::time::UNIX_EPOCH.elapsed().unwrap_or_default().as_secs()
}
