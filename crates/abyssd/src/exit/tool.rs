//! Run a system utility by its absolute path, without the caller's
//! environment. The daemon never looks up a program on PATH.
use anyhow::{Context, Result, ensure};
use std::{
    path::Path,
    process::{Output, Stdio},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

const DIRS: [&str; 5] = ["/usr/sbin", "/sbin", "/usr/bin", "/bin", "/run/current-system/sw/bin"];

fn command(name: &str) -> Result<Command> {
    let path = DIRS
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.is_file())
        .with_context(|| format!("The kill switch needs the {name} utility"))?;
    let mut command = Command::new(path);
    command
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    Ok(command)
}

/// What the utility prints as its result.
pub async fn run(name: &str, args: &[&str], input: &str) -> Result<String> {
    Ok(String::from_utf8(work(name, args, input).await?.stdout)?)
}

/// The same with its messages, which pfctl mixes with results.
#[cfg(target_os = "macos")]
pub async fn output(name: &str, args: &[&str], input: &str) -> Result<String> {
    let out = work(name, args, input).await?;
    Ok(String::from_utf8([out.stdout, out.stderr].concat())?)
}

async fn work(name: &str, args: &[&str], input: &str) -> Result<Output> {
    let mut child = command(name)?
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("Cannot run {name}"))?;
    let mut stdin = child.stdin.take().context("no stdin")?;
    let run = async {
        // The utility may refuse the arguments and exit without reading.
        let _ = stdin.write_all(input.as_bytes()).await;
        drop(stdin);
        child.wait_with_output().await
    };
    let out = timeout(Duration::from_secs(5), run)
        .await
        .with_context(|| format!("{name} timed out"))??;
    let error = String::from_utf8_lossy(&out.stderr);
    ensure!(
        out.status.success(),
        "{name}: {}",
        error.lines().next().unwrap_or("failed")
    );
    Ok(out)
}

/// Everything in the text takes effect at once, or nothing does.
#[cfg(target_os = "linux")]
pub async fn nft(rules: &str) -> Result<()> {
    use crabtables::{
        AsyncSocket,
        lang::{compile::compile, parse::parse},
    };
    let (batch, _) = compile(&parse(rules)?)?;
    AsyncSocket::new()?.commit(&batch).await?;
    Ok(())
}
