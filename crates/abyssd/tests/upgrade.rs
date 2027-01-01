#![cfg(unix)]

#[path = "../src/upgrade/install.rs"]
mod install;

use abyssd::cli::{Command, Options};
use anyhow::{Result, bail, ensure};
use clap::Parser;
use std::{cell::Cell, fs, path::PathBuf};
use tempfile::TempDir;

#[test]
fn upgrade_and_update_accept_the_same_check_flag() -> Result<()> {
    for name in ["upgrade", "update"] {
        let install = Options::try_parse_from(["abyss", name])?;
        assert!(matches!(install.command, Some(Command::Upgrade { check: false })));
        let check = Options::try_parse_from(["abyss", name, "--check"])?;
        assert!(matches!(check.command, Some(Command::Upgrade { check: true })));
    }
    Ok(())
}

#[tokio::test]
async fn custom_paths_are_rejected_before_loading_configuration_or_creating_state() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("unused");
    for option in ["--state-dir", "--config", "--ca"] {
        let opts = Options::try_parse_from(["abyss", "upgrade", option, path.to_str().unwrap()])?;
        let error = abyssd::run(opts).await.unwrap_err();
        assert!(error.to_string().contains("system installation"));
        assert!(!path.exists());
    }
    Ok(())
}

fn prepare(root: &TempDir) -> Result<(PathBuf, TempDir)> {
    let binary = root.path().join("abyssd");
    fs::write(&binary, b"old")?;
    let stage = tempfile::tempdir_in(root)?;
    fs::write(stage.path().join("abyssd"), b"new")?;
    Ok((binary, stage))
}

#[tokio::test]
async fn successful_restart_keeps_the_new_binary_and_cleans_up_the_backup() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (binary, stage) = prepare(&root)?;
    let dir = stage.path().to_owned();
    let restarted = Cell::new(false);
    install::replace(&binary, stage, async |restore| {
        assert!(!restore);
        assert_eq!(fs::read(&binary)?, b"new");
        assert_eq!(fs::read(dir.join("previous"))?, b"old");
        restarted.set(true);
        Ok(())
    })
    .await?;
    assert!(restarted.get());
    assert_eq!(fs::read(binary)?, b"new");
    assert!(!dir.exists());
    Ok(())
}

#[tokio::test]
async fn missing_candidate_leaves_the_running_agent_alone() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (binary, stage) = prepare(&root)?;
    fs::remove_file(stage.path().join("abyssd"))?;
    let result = install::replace(&binary, stage, async |_| panic!("unexpected restart")).await;
    assert!(result.is_err());
    assert_eq!(fs::read(binary)?, b"old");
    Ok(())
}

#[tokio::test]
async fn failed_restart_restores_the_previous_binary_before_retrying() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (binary, stage) = prepare(&root)?;
    let attempts = Cell::new(0);
    let error = install::replace(&binary, stage, async |restore| {
        assert_eq!(restore, attempts.get() == 1);
        attempts.set(attempts.get() + 1);
        if !restore {
            assert_eq!(fs::read(&binary)?, b"new");
            bail!("simulated failure");
        }
        assert_eq!(fs::read(&binary)?, b"old");
        Ok(())
    })
    .await
    .unwrap_err();
    assert_eq!(attempts.get(), 2);
    assert!(error.to_string().contains("Restored the previous agent"));
    assert_eq!(fs::read(binary)?, b"old");
    Ok(())
}

#[tokio::test]
async fn rollback_reports_a_second_restart_failure_and_keeps_the_old_binary() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (binary, stage) = prepare(&root)?;
    let error = install::replace(&binary, stage, async |restore| {
        ensure!(restore, "simulated install failure");
        bail!("simulated rollback failure");
    })
    .await
    .unwrap_err();
    assert!(error.to_string().contains("service failed to restart"));
    assert_eq!(fs::read(binary)?, b"old");
    Ok(())
}
