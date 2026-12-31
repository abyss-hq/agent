//! Commands for the internet exit. The running agent owns the choice, so
//! most of them only talk to its socket.
use super::{ExitAction, Options, notice};
use crate::{exit, settings::Settings};
use anyhow::{Context, Result, ensure};
use clap::builder::styling::AnsiColor;
use std::{
    io::{self, Read, Write},
    path::Path,
    time::Duration,
};
use tokio::time::{Instant, sleep};

const LIMIT: u64 = 1 << 20;

pub async fn exit(options: &Options, action: &ExitAction, socket: Option<&Path>) -> Result<()> {
    match action {
        ExitAction::Protect => {
            exit::protect(&Settings::state_dir(options)).await?;
            return Ok(());
        }
        ExitAction::Recover => {
            let released = exit::recover(&Settings::state_dir(options)).await?;
            let text = if released {
                "The kill switch is released. This computer connects directly"
            } else {
                "No exit was selected"
            };
            return super::success("Internet exit off", text);
        }
        _ => {}
    }
    let settings;
    let socket = match socket {
        Some(path) => path,
        None => {
            settings = Settings::load(options)?;
            settings
                .status_socket
                .as_deref()
                .context("The status socket is disabled")?
        }
    };
    let mut skipped = 0;
    let (path, body) = match action {
        ExitAction::Use { name } => ("/v1/exit/use", name.clone()),
        ExitAction::Auto => ("/v1/exit/auto", String::new()),
        ExitAction::Off => ("/v1/exit/off", String::new()),
        ExitAction::Import => {
            let mut text = String::new();
            io::stdin()
                .lock()
                .take(LIMIT)
                .read_to_string(&mut text)
                .context("Cannot read the list of exits")?;
            ensure!(
                !text.trim().is_empty(),
                "Pass vless:// links or a subscription on stdin"
            );
            skipped = exit::links::read(&text)?.1;
            ("/v1/exit/import", text)
        }
        _ => ("", String::new()),
    };
    if !path.is_empty() {
        request(socket, path, body).await?;
    }
    let mut status = status(socket).await?;
    // The exit is checked before the prompt returns. An answer comes within
    // a second, and the second failed check after at most eleven.
    let deadline = Instant::now() + Duration::from_secs(12);
    while !path.is_empty()
        && status.selected.is_some()
        && !status.running
        && status.error.is_none()
        && Instant::now() < deadline
    {
        sleep(Duration::from_millis(200)).await;
        status = self::status(socket).await?;
    }
    if matches!(action, ExitAction::List { json: true }) {
        writeln!(io::stdout().lock(), "{}", serde_json::to_string_pretty(&status)?)?;
        return Ok(());
    }
    let color = if status.selected.is_some() && !status.running {
        AnsiColor::Yellow
    } else {
        AnsiColor::Green
    };
    let mut text = render(&status);
    if skipped > 0 {
        text += &format!("\nSkipped      {skipped}, only VLESS over TCP with REALITY and Vision works here");
    }
    notice("Internet exit", color, &text, false)
}

#[cfg(unix)]
async fn request(socket: &Path, path: &str, body: String) -> Result<()> {
    super::endpoint::post(socket, path, body).await
}
#[cfg(unix)]
async fn status(socket: &Path) -> Result<exit::Status> {
    let mut data = super::endpoint::read(socket, false).await?;
    serde_json::from_value(data["internet"].take()).context("This agent is not a Mesh computer")
}
#[cfg(not(unix))]
async fn request(_: &Path, _: &str, _: String) -> Result<()> {
    anyhow::bail!("The status socket requires Unix")
}
#[cfg(not(unix))]
async fn status(_: &Path) -> Result<exit::Status> {
    anyhow::bail!("The status socket requires Unix")
}

/// One line for `abyssd status`, more for `abyssd exit`.
pub(super) fn summary(status: &exit::Status) -> String {
    match &status.selected {
        None => "direct, no exit selected".into(),
        Some(name) => {
            let mode = if status.automatic { ", automatic" } else { "" };
            let state = if status.running { "via" } else { "suspended," };
            format!("{state} {name}{mode}")
        }
    }
}

fn render(status: &exit::Status) -> String {
    let mut rows = vec![format!("Traffic      {}", summary(status))];
    rows.push(match (&status.selected, status.kill_switch) {
        (_, true) => "Kill switch  on".into(),
        (None, false) => "Kill switch  off".into(),
        (Some(_), false) => "Kill switch  NOT VERIFIED, see the problem below".into(),
    });
    if let Some(error) = &status.error {
        rows.push(format!("Problem      {error}"));
    }
    if status.exits.is_empty() {
        rows.push("Exits        none, add them with abyssd exit import".into());
    }
    for (at, name) in status.exits.iter().enumerate() {
        let mark = if Some(name) == status.selected.as_ref() {
            "*"
        } else {
            " "
        };
        rows.push(format!("{mark} {:>3}  {name}", at + 1));
    }
    rows.join("\n")
}
