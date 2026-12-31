//! Commands for the internet exit. The running agent owns the choice, so
//! most of them only talk to its socket.
use super::{
    ExitAction, Options, prompt,
    view::{Mark, Page, clean},
};
use crate::{exit, settings::Settings};
use anyhow::{Context, Result, ensure};
use std::{
    io::{self, Read, Write},
    path::Path,
    time::Duration,
};
use tokio::time::{Instant, sleep};

const LIMIT: u64 = abyss_ipc::MAX_REQUEST as u64;

pub async fn exit(options: &Options, action: &ExitAction, socket: Option<&Path>) -> Result<()> {
    match action {
        ExitAction::Protect => {
            exit::protect(&Settings::state_dir(options)).await?;
            return Ok(());
        }
        ExitAction::Recover => {
            let released = exit::recover(&Settings::state_dir(options)).await?;
            let mut page = Page::new(Mark::Good, "This computer connects directly");
            page.row(
                "Kill switch",
                if released {
                    "released"
                } else {
                    "off, no exit was selected"
                },
            );
            return page.print();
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
    #[cfg(unix)]
    return perform(abyss_ipc::Client::at(socket)?, action).await;
    #[cfg(not(unix))]
    anyhow::bail!("The status socket requires Unix")
}

#[cfg(unix)]
async fn perform(client: abyss_ipc::Client, action: &ExitAction) -> Result<()> {
    let mut skipped = 0;
    match action {
        ExitAction::Use { name: Some(name) } => client.exit_use(name).await?,
        ExitAction::Use { name: None } => {
            let known = client.internet().await?;
            let name = prompt::exit(&known.exits, known.selected.as_ref())?
                .context("Name one of the exits that abyssd exit list shows, or its number")?;
            client.exit_use(name).await?
        }
        ExitAction::Auto => client.exit_auto().await?,
        ExitAction::Off => client.exit_off().await?,
        ExitAction::Import => {
            let mut text = String::new();
            io::stdin()
                .lock()
                .take(LIMIT + 1)
                .read_to_string(&mut text)
                .context("Cannot read the list of exits")?;
            ensure!(text.len() as u64 <= LIMIT, "The request exceeds 1 MiB");
            ensure!(
                !text.trim().is_empty(),
                "Pass vless:// links or a subscription on stdin"
            );
            skipped = exit::links::read(&text)?.1;
            client.exit_import(text).await?
        }
        _ => {}
    }
    let changed = !matches!(action, ExitAction::List { .. });
    let mut status = client.internet().await?;
    // The exit is checked before the prompt returns. An answer comes within
    // a second, and the second failed check after at most eleven.
    let deadline = Instant::now() + Duration::from_secs(12);
    let checking = (changed && status.selected.is_some()).then(|| prompt::Spinner::start("Checking the exit"));
    while changed && status.selected.is_some() && !status.running && status.error.is_none() && Instant::now() < deadline
    {
        sleep(Duration::from_millis(200)).await;
        status = client.internet().await?;
    }
    drop(checking);
    if matches!(action, ExitAction::List { json: true }) {
        writeln!(io::stdout().lock(), "{}", serde_json::to_string_pretty(&status)?)?;
        return Ok(());
    }
    let mut page = render(&status);
    if skipped > 0 {
        page.gap();
        page.row("Skipped", skipped);
        page.note("only VLESS over TCP with REALITY and Vision works here");
    }
    page.print()
}

/// Where the internet traffic goes, in one line.
pub(super) fn summary(status: &exit::Status) -> String {
    match &status.selected {
        None => "direct, no exit selected".into(),
        Some(name) => {
            let mode = if status.automatic { ", automatic" } else { "" };
            let state = if status.running { "via" } else { "suspended," };
            format!("{state} {}{mode}", clean(name))
        }
    }
}

fn render(status: &exit::Status) -> Page {
    let mark = match status.selected {
        None => Mark::Off,
        Some(_) => Mark::good(status.running),
    };
    let mut page = Page::new(mark, format_args!("Internet {}", summary(status)));
    page.row(
        "Kill switch",
        match (&status.selected, status.kill_switch) {
            (_, true) => "on",
            (None, false) => "off",
            (Some(_), false) => "NOT VERIFIED, see the problem below",
        },
    );
    if let Some(error) = &status.error {
        page.problem(clean(error));
    }
    page.section("Exits");
    if status.exits.is_empty() {
        page.item(Mark::Off, "none, add them with abyssd exit import");
    }
    for (at, name) in status.exits.iter().enumerate() {
        let mark = if Some(name) == status.selected.as_ref() {
            mark
        } else {
            Mark::Off
        };
        page.item(mark, format_args!("{:>2}  {}", at + 1, clean(name)));
    }
    page
}
