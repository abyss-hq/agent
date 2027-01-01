//! Restart the existing job without changing its unit, permissions or guard.
use super::release::Version;
use anyhow::{Context, Result, ensure};
use std::{
    path::Path,
    process::{Output, Stdio},
    time::Duration,
};
use tokio::{
    process::Command,
    time::{sleep, timeout},
};

async fn run(path: &Path, args: &[&str]) -> Result<Output> {
    let mut child = Command::new(path);
    child
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .process_group(0)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    timeout(Duration::from_secs(35), child.output())
        .await
        .context("Agent upgrade command timed out")?
        .context("Cannot run the agent upgrade command")
}

pub(super) async fn verify(binary: &Path, version: Version) -> Result<()> {
    let output = run(binary, &["--version"]).await?;
    ensure!(
        output.status.success() && output.stdout == format!("abyssd {version}\n").as_bytes(),
        "The agent binary does not match the expected version"
    );
    Ok(())
}

#[cfg(target_os = "macos")]
const JOB: &str = "system/io.abyssd.daemon";
#[cfg(target_os = "macos")]
const PLIST: &str = "/Library/LaunchDaemons/io.abyssd.daemon.plist";

#[cfg(target_os = "macos")]
async fn launchctl(args: &[&str]) -> Result<Output> {
    run(Path::new("/bin/launchctl"), args).await
}

#[cfg(target_os = "macos")]
async fn job_status() -> Result<(Option<u32>, bool)> {
    let job = launchctl(&["print", JOB]).await?;
    ensure!(job.status.success(), "The Abyss launchd job is unavailable");
    let text = std::str::from_utf8(&job.stdout).context("Cannot read the launchd job")?;
    let field = |name: &str| text.lines().find_map(|s| s.trim().strip_prefix(name));
    ensure!(
        field("path = ") == Some(PLIST) && field("program = ") == Some(super::BINARY),
        "Expected the installed Abyss launchd job"
    );
    let pid = field("pid = ")
        .map(str::parse)
        .transpose()
        .context("Invalid agent PID")?;
    Ok((pid, field("state = ") == Some("running")))
}

#[cfg(target_os = "macos")]
async fn process() -> Result<Option<u32>> {
    let (pid, running) = job_status().await?;
    Ok(pid.filter(|_| running))
}

#[cfg(target_os = "macos")]
async fn reload(restore: bool) -> Result<()> {
    // Keep the job loaded even if the plist on disk changed. Let the old
    // process close its tunnel and sockets before asking launchd to start it.
    let (pid, running) = job_status().await?;
    ensure!(restore || running, "The agent stopped before restart");
    if let Some(pid) = pid {
        ensure!(
            launchctl(&["kill", "SIGTERM", JOB]).await?.status.success(),
            "Cannot stop the agent"
        );
        timeout(Duration::from_secs(15), async {
            while job_status().await?.0 == Some(pid) {
                sleep(Duration::from_millis(200)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("The old agent did not stop")??;
    }
    ensure!(
        launchctl(&["kickstart", JOB]).await?.status.success(),
        "Cannot start the agent"
    );
    Ok(())
}

#[cfg(not(target_os = "macos"))]
async fn systemctl(args: &[&str]) -> Result<Output> {
    run(Path::new("/usr/bin/systemctl"), args).await
}

#[cfg(not(target_os = "macos"))]
async fn process() -> Result<Option<u32>> {
    let job = systemctl(&["show", "--property=ActiveState,MainPID,ExecStart", "abyssd.service"]).await?;
    ensure!(job.status.success(), "The Abyss systemd unit is unavailable");
    let text = std::str::from_utf8(&job.stdout).context("Cannot read the systemd unit")?;
    ensure!(
        text.lines()
            .any(|s| s.starts_with("ExecStart={ path=/usr/local/bin/abyssd ;")),
        "Expected the installed Abyss systemd unit"
    );
    Ok(if text.lines().any(|s| s == "ActiveState=active") {
        text.lines().find_map(|s| s.strip_prefix("MainPID=")?.parse().ok())
    } else {
        None
    })
}

#[cfg(not(target_os = "macos"))]
async fn reload(restore: bool) -> Result<()> {
    // Leave a manually stopped service alone, including during rollback.
    let action = if restore && systemctl(&["is-failed", "abyssd.service"]).await?.status.success() {
        "start"
    } else {
        "try-restart"
    };
    ensure!(
        systemctl(&[action, "abyssd.service"]).await?.status.success(),
        "Cannot restart the agent"
    );
    Ok(())
}

pub(super) async fn running() -> Result<u32> {
    process()
        .await?
        .filter(|&pid| pid != 0)
        .context("Start the installed agent before upgrading")
}

pub(super) async fn restart(old_pid: u32, restore: bool) -> Result<()> {
    reload(restore).await?;
    let pid = timeout(Duration::from_secs(15), async {
        loop {
            if let Some(pid) = process().await?
                && pid != old_pid
                && pid != 0
            {
                return Ok::<_, anyhow::Error>(pid);
            }
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .context("The agent did not start")??;
    for _ in 0..5 {
        sleep(Duration::from_secs(1)).await;
        ensure!(process().await? == Some(pid), "The agent stopped after restart");
    }
    Ok(())
}
