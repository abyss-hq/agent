//! Keep the previous inode available until the service is running again.
use anyhow::{Context, Result, bail};
use std::{
    fs::{self, File},
    path::Path,
};
use tempfile::TempDir;

pub(super) async fn replace(binary: &Path, stage: TempDir, restart: impl AsyncFn(bool) -> Result<()>) -> Result<()> {
    let parent = File::open(binary.parent().context("Missing installation directory")?)?;
    let previous = stage.path().join("previous");
    fs::hard_link(binary, &previous).context("Cannot save the previous agent")?;
    File::open(stage.path())?.sync_all()?;
    fs::rename(stage.path().join("abyssd"), binary).context("Cannot replace the installed agent")?;
    let result = async {
        parent.sync_all()?;
        restart(false).await
    }
    .await;
    if let Err(problem) = result {
        if fs::rename(previous, binary).is_err() {
            let _ = stage.keep();
            bail!("Cannot restore the agent. The previous binary remains in /usr/local/bin/.abyssd-*/previous");
        }
        let synced = parent.sync_all();
        restart(true)
            .await
            .context("Restored the previous agent but its service failed to restart")?;
        synced.context("Restored the previous agent but cannot sync the installation directory")?;
        return Err(problem.context("Upgrade failed. Restored the previous agent and restarted its service"));
    }
    Ok(())
}
