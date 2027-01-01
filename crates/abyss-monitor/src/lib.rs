//! How busy the machine is: its processors, memory, disk and network.
//! Nothing runs in the background. A sample covers all the time since the
//! one before it, so a report that had to wait tells of the whole gap.
#![forbid(unsafe_code)]

pub mod network;

use abyss_protocol::{NodeReportNetwork, NodeReportSpace, ReportMonitor};
use network::Interfaces;
use std::time::{Duration, Instant};
use sysinfo::{MemoryRefreshKind, System};

// Limits of NodeReportMonitor in protocol/v1/report.schema.json.
const MAX_BYTES: u64 = (1 << 53) - 1;
const MAX_LOAD: f64 = 10_000_000.0;

pub struct Monitor {
    system: System,
    interfaces: Interfaces,
    since: Instant,
    shortest: Duration,
}

impl Monitor {
    /// Start counting. None on a system that cannot be asked. No sample
    /// covers less than `shortest`, or a report that follows another one at
    /// once would tell of a moment.
    pub fn new(shortest: Duration) -> Option<Self> {
        let mut system = System::new().ok()?;
        system.refresh_cpu_usage();
        Some(Self {
            system,
            interfaces: Interfaces::new(),
            since: Instant::now(),
            shortest: shortest.max(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL),
        })
    }

    /// What there is to say since the last sample. None when it is too early,
    /// and then the next sample covers this time as well.
    pub fn sample(&mut self) -> Option<ReportMonitor> {
        let passed = self.since.elapsed();
        if passed < self.shortest {
            return None;
        }
        self.since = Instant::now();
        self.system.refresh_cpu_usage();
        self.system.refresh_memory_specifics(MemoryRefreshKind::everything());
        Some(ReportMonitor {
            seconds: (passed.as_secs_f64().round() as u64).max(1),
            cpu: (f64::from(self.system.global_cpu_usage()) * 10.0)
                .round()
                .clamp(0.0, 1000.0) as u64,
            load: System::load_average().map_or(0.0, |load| (load.one * 100.0).round().clamp(0.0, MAX_LOAD)) as u64,
            // Caches give way to programs, so they do not count as used.
            memory: space(self.system.total_memory(), self.system.available_memory())?,
            swap: space(self.system.total_swap(), self.system.free_swap()),
            disk: disk(),
            network: self.interfaces.passed().map(|(received, sent)| NodeReportNetwork {
                received: received.min(MAX_BYTES),
                sent: sent.min(MAX_BYTES),
            }),
            booted: System::boot_time().unwrap_or(0).min(MAX_BYTES),
        })
    }
}

fn space(total: u64, free: u64) -> Option<NodeReportSpace> {
    let total = total.min(MAX_BYTES);
    (total > 0).then(|| NodeReportSpace {
        used: total.saturating_sub(free),
        total,
    })
}

/// The file system of `/`, and that of the system on Windows. Blocks that only root may fill are not free for
/// most programs, so a disk is full here when it is full for them.
fn disk() -> Option<NodeReportSpace> {
    #[cfg(windows)]
    return abyss_win::system_disk()
        .ok()
        .and_then(|(total, free)| space(total, free));
    #[cfg(unix)]
    let stat = rustix::fs::statvfs("/").ok()?;
    #[cfg(unix)]
    space(
        stat.f_blocks.saturating_mul(stat.f_frsize),
        stat.f_bavail.saturating_mul(stat.f_frsize),
    )
}
