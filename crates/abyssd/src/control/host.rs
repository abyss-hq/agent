//! Read once per boot ID. Only refresh RAM, never the process table.
use abyss_protocol::ReportHost;
use std::{env::consts, thread};
use sysinfo::{MemoryRefreshKind, System};

// Limits of NodeReportHost in protocol/v1/report.schema.json.
const MAX_OS: usize = 128;
const MAX_CPUS: u64 = 4096;
const MAX_MEMORY: u64 = (1 << 53) - 1;

pub(super) fn read() -> Option<ReportHost> {
    Some(ReportHost {
        os: os().unwrap_or_else(|| consts::OS.to_owned()),
        arch: match consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        }
        .into(),
        cpus: cpus()?,
        memory: memory()?,
    })
}

/// The distribution and its version, if the system names them sensibly.
fn os() -> Option<String> {
    let name = System::name().ok().filter(|name| !name.trim().is_empty())?;
    let version = System::os_version().unwrap_or_default();
    let os = format!("{name} {version}").trim().to_owned();
    (os.len() <= MAX_OS && !os.contains(char::is_control)).then_some(os)
}

/// CPUs available to the agent, including process affinity limits.
fn cpus() -> Option<u64> {
    let cpus = thread::available_parallelism().ok()?.get() as u64;
    (cpus <= MAX_CPUS).then_some(cpus)
}

/// Total RAM in bytes. Zero means that it could not be read.
fn memory() -> Option<u64> {
    let mut system = System::new().ok()?;
    system.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
    let memory = system.total_memory();
    (1..=MAX_MEMORY).contains(&memory).then_some(memory)
}
