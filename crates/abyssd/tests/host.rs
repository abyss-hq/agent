mod panel;

use abyss_protocol::{Report, ReportMonitor, ReportRoles, Snapshot, Traffic};
use abyssd::control::Runtime;

struct Machine;

impl Runtime for Machine {
    async fn apply(&mut self, _: &Snapshot) -> anyhow::Result<()> {
        Ok(())
    }

    fn monitor(&mut self) -> Option<ReportMonitor> {
        Some(ReportMonitor {
            seconds: 60,
            cpu: 134,
            ..Default::default()
        })
    }

    fn collect(&mut self) -> Report {
        // An idle installation must not send stale usage alongside host information.
        Report {
            traffic: Traffic { up: 123, down: 0 },
            online: 1,
            ..Default::default()
        }
    }
}

#[tokio::test]
async fn idle_advertises_capabilities_and_machine_information_without_usage() -> anyhow::Result<()> {
    let reports = panel::reports(
        include_bytes!("../../../protocol/v1/testdata/config.idle.json"),
        &mut Machine,
        1,
    )
    .await?;
    let report = &reports[0];
    assert_eq!(report.seq, 1);
    assert_eq!(report.node_id, None);
    assert_eq!(report.traffic, Traffic::default());
    assert_eq!(report.online, 0);
    assert_eq!(report.by_role, Some(ReportRoles::default()));
    assert_eq!(report.inbounds, Some(vec![]));
    assert!(report.local_controls);
    // How busy a machine is does not depend on what it is assigned.
    assert_eq!(report.monitor.as_ref().map(|m| (m.seconds, m.cpu)), Some((60, 134)));
    assert_eq!(report.roles.as_ref().unwrap().len(), 4);
    let host = report.host.as_ref().expect("machine memory is available");
    assert_eq!(host.cpus, std::thread::available_parallelism()?.get() as u64);
    assert!((1..=4096).contains(&host.cpus));
    assert!(!host.os.is_empty() && host.os.len() <= 128);
    match std::env::consts::ARCH {
        "x86_64" => assert_eq!(host.arch, "amd64"),
        "aarch64" => assert_eq!(host.arch, "arm64"),
        _ => assert!(!host.arch.is_empty()),
    }
    #[cfg(target_os = "linux")]
    if let Ok(info) = std::fs::read_to_string("/proc/meminfo") {
        let kib = info
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))
            .unwrap()
            .split_ascii_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()?;
        assert_eq!(host.memory, kib * 1024);
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/sbin/sysctl")
            .args(["-n", "hw.memsize"])
            .output()?;
        assert!(out.status.success());
        assert_eq!(host.memory, std::str::from_utf8(&out.stdout)?.trim().parse::<u64>()?);
    }
    Ok(())
}
