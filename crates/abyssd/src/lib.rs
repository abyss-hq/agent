//! Composition root. A node can serve multiple roles, a computer consumes signed maps.
#![forbid(unsafe_code)]
pub mod cli;
pub mod computer;
pub mod control;
pub mod exit;
pub mod expose;
pub mod functions;
mod keys;
mod lists;
pub mod manager;
pub mod names;
pub mod packets;
mod services;
pub mod settings;
#[cfg(unix)]
mod upgrade;
#[cfg(windows)]
mod wintun;
use tokio_util::sync::CancellationToken;

use abyss_core::StateDir;
use abyss_panel::{Credentials, DeviceCredentials};
use abyss_protocol::Snapshot;
use anyhow::{Context, Result};
use cli::{Command, Options, RuntimeStatus};
use reqwest::Url;
use settings::Settings;
use std::{fs, future::Future, path::Path, time::Duration};

pub const VERSION: &str = concat!("abyssd/", env!("CARGO_PKG_VERSION"));

async fn stop() {
    #[cfg(unix)]
    if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        tokio::select! {
            _ = sig.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        return;
    }
    #[cfg(windows)]
    return tokio::select! {
        () = abyss_win::service::stopped() => {}
        _ = tokio::signal::ctrl_c() => {}
    };
    #[cfg(not(windows))]
    let _ = tokio::signal::ctrl_c().await;
}

fn snapshot(path: &Path) -> Result<Snapshot> {
    let bytes = fs::read(path).context("Cannot read the snapshot")?;
    Ok(Snapshot::decode(&bytes)?)
}

async fn interruptible(task: impl Future<Output = Result<()>>) -> Result<()> {
    tokio::select! {
        result = task => result,
        _ = stop() => anyhow::bail!("interrupted"),
    }
}

/// Run a parsed daemon command, including configuration loading and shutdown.
pub async fn run(opts: Options) -> Result<()> {
    match &opts.command {
        Some(Command::Upgrade { check }) => {
            #[cfg(unix)]
            return upgrade::run(&opts, *check).await;
            #[cfg(not(unix))]
            {
                let _ = check;
                anyhow::bail!("To update the agent on Windows, repeat the command that has installed it")
            }
        }
        Some(Command::Completions { shell }) => return cli::completions(*shell),
        Some(Command::Unit { device, guard }) if *device || *guard => return cli::unit(*device, *guard),
        #[cfg(target_os = "linux")]
        Some(Command::PermitNames) => return cli::permit_names(),
        // An explicit socket also works for users without access to the
        // daemon's config or credentials.
        Some(Command::Status {
            socket: Some(path),
            users,
            json,
        }) => {
            let result = cli::status(None, Some(Path::new(path)), *users, *json).await;
            // A removed device has no daemon left to answer. Read its
            // signed removal only when the requested socket was unavailable.
            if result.is_err()
                && let Ok(settings) = Settings::load(&opts)
            {
                cli::check_removal(&settings)?;
            }
            return result;
        }
        _ => {}
    }
    #[cfg(windows)]
    if let Some(Command::Service { action }) = opts.command {
        return cli::service(action.context("Windows itself starts the service")?);
    }
    if let Some(Command::Exit { action, socket }) = &opts.command {
        return cli::exit(&opts, action, socket.as_deref().map(Path::new)).await;
    }
    if let Some(Command::Expose { .. }) = &opts.command {
        return cli::expose(&opts).await;
    }
    let settings = Settings::load(&opts)?;
    match &opts.command {
        Some(Command::Check { snapshot: path }) => {
            let config = snapshot(path)?;
            return cli::ready("Valid Node API v1 snapshot", "Devices", config.users_in_force().len());
        }
        Some(Command::Unit { .. }) => {
            let device = settings.state_dir.is_dir()
                && StateDir::open(&settings.state_dir).is_ok_and(|state| DeviceCredentials::load(&state).is_ok());
            return cli::unit(device, false);
        }
        Some(Command::Status { json, users, .. }) => {
            return cli::status(Some(&settings), settings.status_socket.as_deref(), *users, *json).await;
        }
        _ => {}
    }
    // Somebody else would become the owner of a new directory, which the
    // service then refuses.
    #[cfg(windows)]
    anyhow::ensure!(
        settings.state_dir != settings::default_state() || abyss_win::acl::elevated(),
        cli::ELEVATE
    );
    let state = StateDir::open(&settings.state_dir).context("Cannot open private state_dir")?;
    state.cleanup_interrupted_writes()?;
    match opts.command {
        Some(Command::Functions { action }) => cli::functions(&state, action.as_ref()),
        Some(Command::Enroll { .. }) => interruptible(cli::join_key(&state, &settings, "-", false)).await,
        Some(Command::Join {
            key: Some(key),
            if_changed,
            ..
        }) => interruptible(cli::join_key(&state, &settings, &key, if_changed)).await,
        Some(Command::Join {
            device,
            if_changed,
            panel,
            ..
        }) => interruptible(cli::join(&state, &settings, device, if_changed, panel.is_some())).await,
        command => {
            let snapshot = if let Some(Command::Run { ref snapshot, .. }) = command {
                snapshot.as_deref()
            } else {
                None
            };
            if snapshot.is_none()
                && !matches!(command, Some(Command::Device))
                && let Ok(token) = std::env::var("ABYSS_JOIN_TOKEN")
                && !token.trim().is_empty()
            {
                anyhow::ensure!(token.trim() != "-", "invalid join key");
                interruptible(cli::join_key(&state, &settings, token.trim(), true)).await?;
            }
            let device = matches!(command, Some(Command::Device))
                || (command.is_none() && DeviceCredentials::load(&state).is_ok());
            let (signal, wait) = tokio::sync::oneshot::channel();
            let daemon = serve(state, settings, device, snapshot, async {
                let _ = wait.await;
            });
            tokio::pin!(daemon);
            tokio::select! {
                result = &mut daemon => result,
                _ = stop() => {
                    let _ = signal.send(());
                    tokio::time::timeout(Duration::from_secs(4),daemon).await.context("shutdown timed out")?
                }
            }
        }
    }
}

async fn serve(
    state: StateDir,
    settings: Settings,
    device: bool,
    path: Option<&Path>,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    let mut status = RuntimeStatus::new(settings.log_level.clone());
    status.discreet = settings.monitor == Some(false);
    let exposed = expose::Exposed::load(&state).unwrap_or_else(|err| {
        eprintln!("No program is exposed: {err:#}");
        expose::Exposed::empty(&state)
    });
    let directory = settings.run.acme_directory.as_deref().unwrap_or_default();
    status.set_exposed(exposed.with_directory(directory));
    let endpoint = || {
        let path = settings.status_socket.as_deref();
        path.map(|p| cli::Server::bind(&state, p, status.clone())).transpose()
    };
    let options = |status| manager::Options {
        listen: settings.run.listen,
        edge_port: settings.run.edge_port,
        lab_private: settings.allow_private_destinations,
        monitor: settings.monitor.unwrap_or(!device),
        acme_directory: settings
            .run
            .acme_directory
            .clone()
            .filter(|url| path.is_none() || !url.is_empty()),
        status,
    };
    let cancel = CancellationToken::new();
    if device {
        // The first answer on the socket already includes the exit.
        let exit = exit::Exit::start(&state).await;
        status.set_exit(Some(exit.handle.clone()));
        let result = async {
            let _endpoint = endpoint()?;
            let credentials = DeviceCredentials::load(&state)?;
            exit.handle.add_names(Url::parse(&credentials.url)?.host_str());
            let panel = settings.client(&credentials.url)?;
            let primary = computer::run(
                &state,
                panel.clone(),
                credentials.clone(),
                status.clone(),
                cancel.cancelled(),
            );
            let server = services::personal(
                &state,
                &credentials,
                &panel,
                options(status.companion()),
                cancel.clone(),
            );
            services::together(cancel.clone(), stop, primary, server).await
        }
        .await;
        status.set_exit(None);
        exit.stop().await;
        return result;
    }
    let _endpoint = endpoint()?;
    let listen = settings.run.listen;
    let options = options(status.clone());
    if let Some(path) = path {
        use control::Runtime;
        let mut requests = options.status.node_requests();
        let mut runtime = manager::Manager::new(state.clone(), options, None)?;
        runtime
            .apply(&snapshot(path)?)
            .await
            .context("Cannot apply the local snapshot")?;
        cli::ready("Local snapshot active", "Listener", listen)?;
        let mut maintain = tokio::time::interval(Duration::from_secs(2));
        maintain.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(stop);
        let result = loop {
            tokio::select! {
                _ = &mut stop => break Ok(()),
                _ = requests.serve(|| runtime.refresh_status()) => {}
                _ = maintain.tick() => {
                    if let Err(err) = runtime.maintain().await {
                        break Err(err);
                    }
                }
            }
        };
        runtime.shutdown().await;
        result?;
    } else {
        let creds = Credentials::load(&state)
            .context("This machine has not joined an account. Run abyss join --url <panel>")?;
        let panel = settings.client(&creds.url)?;
        let mut runtime = manager::Manager::new(state.clone(), options, Some(panel.clone()))?;
        let companion = status.companion();
        let mesh = services::network(
            &state,
            &creds,
            &panel,
            &companion,
            status.network_device(),
            cancel.clone(),
        );
        let primary = control::run(panel.clone(), &state, creds.clone(), &mut runtime, cancel.cancelled());
        let result = services::together(cancel.clone(), stop, primary, mesh).await;
        runtime.shutdown().await;
        result?;
    }
    Ok(())
}
