use crate::{VERSION, settings::Settings};
use abyss_core::StateDir;
use abyss_panel::{Client, Credentials, DeviceCredentials, JoinState, Wireguard};
use anyhow::{Context, Result, ensure};
use std::io::{self, BufRead, Read};

const RESTART: &str = if cfg!(target_os = "macos") {
    "sudo launchctl kickstart -k system/io.abyssd.daemon"
} else {
    "sudo systemctl restart abyssd"
};

fn stdin_key() -> Result<String> {
    // A 1024-byte key may be followed by CRLF. Never accept a truncated prefix.
    let mut line = String::new();
    let n = io::stdin()
        .lock()
        .take(1026)
        .read_line(&mut line)
        .context("Cannot read the join key from stdin")?;
    ensure!(n < 1026 || line.ends_with('\n'), "Invalid join key");
    Ok(line.trim().to_owned())
}

fn refuse_device(state: &StateDir) -> Result<()> {
    ensure!(
        DeviceCredentials::load(state).is_err(),
        "this computer is joined as a device of a private network; remove that first: install.sh --uninstall --purge"
    );
    Ok(())
}

pub async fn join_key(state: &StateDir, settings: &Settings, key: &str, if_changed: bool) -> Result<()> {
    refuse_device(state)?;
    let input;
    let token = if key == "-" {
        input = stdin_key()?;
        &input
    } else {
        key
    };
    if if_changed
        && Credentials::load(state).is_ok_and(|c| c.joined_by(token) && settings.http.normalize(&c.url).is_ok())
    {
        println!("machine already joined with this key");
        return Ok(());
    }
    let url = Client::join_key_url(token, settings.http)?;
    let join = if if_changed {
        state.into()
    } else {
        JoinState::explicit(state)
    };
    settings
        .client(&url)?
        .enroll(join, token, &settings.hostname(), VERSION)
        .await
        .map_err(|err| match err.status() {
            Some(403) => anyhow::anyhow!("enrollment refused (http 403): unknown, expired or spent join key"),
            _ => err.into(),
        })?;
    println!("machine joined");
    Ok(())
}

pub async fn join(
    state: &StateDir,
    settings: &Settings,
    device: bool,
    if_changed: bool,
    explicit_url: bool,
) -> Result<()> {
    let old_device = DeviceCredentials::load(state).ok();
    let old_machine = Credentials::load(state).ok();
    let device = device || if_changed && old_device.is_some();
    if device {
        ensure!(
            old_machine.is_none(),
            "this computer is joined as a server; remove that first: install.sh --uninstall --purge"
        );
    } else {
        refuse_device(state)?;
    }
    let old = if device {
        old_device.as_ref().map(|c| c.url.as_str())
    } else {
        old_machine.as_ref().map(|c| c.url.as_str())
    };
    let url = settings
        .panel
        .as_deref()
        .or(old)
        .context("The panel address is not known. Add --url <panel>")?;
    let url = settings.http.normalize(url)?;
    let same = old == Some(url.as_str());
    if same && if_changed && !device {
        println!("This server has already joined this panel.");
        return Ok(());
    }
    let client = settings.client(&url)?;
    let hostname = settings.hostname();
    let join = if explicit_url && !if_changed {
        JoinState::explicit(state)
    } else {
        state.into()
    };
    if device {
        if same && let Some(old) = old_device {
            client.learn_removal(state, &old, VERSION).await;
            if if_changed && !old.removed(state) {
                Wireguard::load(state)
                    .context("Cannot load the saved computer key. Run abyss join --device --url <panel>")?;
                println!("This computer is in a network of this panel already.");
                return Ok(());
            }
        }
        let (_, info) = client
            .try_join_device(join, &hostname, VERSION, |c| super::approve(c, true))
            .await?;
        super::success(
            "Registered computer",
            &format!("{} is in the network {}: {}", info.name, info.network, info.ipv4),
        )?;
    } else {
        client
            .try_join(join, &hostname, VERSION, |c| super::approve(c, false))
            .await?;
        println!("Approved: this server has joined your account.");
    }
    if !if_changed {
        println!("If the agent is running, restart it: {RESTART}");
    }
    Ok(())
}
