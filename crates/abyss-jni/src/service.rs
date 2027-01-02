//! Control plane of one Android installation. Requests are serialized by
//! the service, while approval, map polling and packet I/O run independently.
use crate::{
    enrollment::{Enrollment, Profile, panel, subscription},
    tun::{Config, Handoff, Pump, Routes},
};
use abyss_core::StateDir;
use abyss_ipc::DeviceStatus;
use abyss_panel::{DeviceCredentials, HttpPolicy, Wireguard};
use abyssd::{
    VERSION,
    cli::RuntimeStatus,
    computer,
    exit::{Action, Exit},
    packets::{Port, Route},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{io, path::Path, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status {},
    MapStatus {},
    Join { url: String, name: String },
    Cancel {},
    Forget {},
    ClearExits {},
    Import { text: String },
    Select { name: String },
    Automatic {},
    Direct {},
    Connect {},
    Disconnect {},
    Network { online: bool, addresses: Vec<String> },
    Attach { config: Config },
    Dismiss {},
}

type Result<T> = std::result::Result<T, &'static str>;

struct Mesh {
    status: RuntimeStatus,
    stop: CancellationToken,
    task: JoinHandle<Result<()>>,
}

impl Mesh {
    fn start(state: StateDir, credentials: DeviceCredentials, host: computer::Embedded) -> Result<Self> {
        let (client, origin) = panel(&credentials.url, true).map_err(|_| "identity")?;
        let status = RuntimeStatus::default();
        let stop = CancellationToken::new();
        let cancelled = stop.clone().cancelled_owned();
        let runtime = status.clone();
        let task = tokio::spawn(async move {
            let _origin = origin;
            computer::run_with_port(&state, client, credentials, runtime, Some(host), cancelled)
                .await
                .map_err(|err| match err.downcast_ref::<abyss_panel::Error>() {
                    Some(abyss_panel::Error::DeviceRemoved) => "removed",
                    _ => "identity",
                })
        });
        Ok(Self { status, stop, task })
    }

    async fn stop(mut self) {
        self.stop.cancel();
        if timeout(Duration::from_secs(3), &mut self.task).await.is_err() {
            self.task.abort();
            let _ = self.task.await;
        }
    }
}

pub struct Service {
    state: StateDir,
    profile: Profile,
    credentials: Option<DeviceCredentials>,
    removed: bool,
    invalid_identity: bool,
    enrollment: Option<Enrollment>,
    importing: Option<JoinHandle<Result<String>>>,
    import_count: u64,
    handoff: Handoff,
    pump: Pump,
    exit: Exit,
    port: Port,
    route: watch::Receiver<Option<Route>>,
    mesh: Option<Mesh>,
    online: bool,
    addresses: Vec<String>,
    requested: bool,
    exit_online: bool,
    problem: Option<&'static str>,
}

impl Service {
    pub async fn open(dir: &Path) -> io::Result<Self> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let state = StateDir::open(dir)?;
        state.cleanup_interrupted_writes()?;
        let handoff = Handoff::new(dir)?;
        let profile = Profile::read(&state);
        let credentials = DeviceCredentials::load(&state).ok();
        let removed = credentials.as_ref().is_some_and(|c| c.removed(&state));
        // A persisted grant without its matching local key cannot start
        // Mesh. Detect this before asking the user for Android VPN consent.
        let credentials = credentials
            .filter(|c| removed || (Wireguard::load(&state).is_ok() && HttpPolicy::Loopback.normalize(&c.url).is_ok()));
        let problem = if credentials.is_none() && state.read("credentials.json")?.is_some() {
            Some("identity")
        } else {
            None
        };
        let (out, replies) = mpsc::channel(4096);
        let (port, route) = Port::new(out.clone());
        let (internet, incoming) = Port::new(out);
        let pump = Pump::new(
            Routes {
                mesh: route.clone(),
                exit: incoming,
            },
            replies,
        );
        let exit = Exit::embedded(&state, internet).await;
        Ok(Self {
            state,
            profile,
            credentials,
            removed,
            invalid_identity: problem.is_some(),
            enrollment: None,
            importing: None,
            import_count: 0,
            handoff,
            pump,
            exit,
            port,
            route,
            mesh: None,
            online: false,
            addresses: Vec::new(),
            requested: false,
            exit_online: false,
            problem,
        })
    }

    fn registered(&self) -> bool {
        self.credentials.is_some() && !self.removed
    }

    fn desired(&self) -> Option<Config> {
        let internet = self.exit.handle.status().selected.is_some();
        if !self.requested || !self.registered() && !internet {
            return None;
        }
        // Keep the last authenticated address on the OS interface during
        // a handover. The packet pump still needs a live, matching route.
        // Losing registration must withdraw it even with an active exit.
        let address = if self.registered() {
            self.route
                .borrow()
                .as_ref()
                .and_then(|route| route.address)
                .or_else(|| self.pump.config().and_then(|config| config.address))
        } else {
            None
        };
        Some(Config { address, internet })
    }

    async fn stop_mesh(&mut self) {
        if let Some(mesh) = self.mesh.take() {
            mesh.stop().await;
        }
    }

    async fn reconcile(&mut self, network_changed: bool) -> Result<()> {
        let desired = self.desired();
        if desired.is_none() {
            self.requested = false;
            self.pump.detach();
        }
        let online = self.requested && self.online;
        let exit_online = online
            && self.pump.config().is_some_and(|config| config.internet)
            && desired.is_some_and(|config| config.internet);
        if exit_online != self.exit_online || network_changed && exit_online {
            self.exit
                .handle
                .network_changed(exit_online)
                .await
                .map_err(|_| "exit")?;
            self.exit_online = exit_online;
        }
        if network_changed || !online || !self.registered() {
            self.stop_mesh().await;
        }
        if online
            && self.mesh.is_none()
            && !self.removed
            && let Some(credentials) = self.credentials.clone()
        {
            let host = computer::Embedded {
                port: self.port.clone(),
                addresses: self.addresses.clone(),
            };
            self.mesh = Some(Mesh::start(self.state.clone(), credentials, host)?);
        }
        Ok(())
    }

    async fn finish_join(&mut self, cancel: bool) -> Result<()> {
        if let Some(job) = self.enrollment.take() {
            match job.finish(cancel).await {
                Ok(profile) => {
                    self.stop_mesh().await;
                    self.credentials = Some(DeviceCredentials::load(&self.state).map_err(|_| "identity")?);
                    self.profile = profile;
                    self.removed = false;
                    self.invalid_identity = false;
                    self.problem = None;
                }
                Err(_) if cancel => {}
                Err(code) => return Err(code),
            }
        }
        Ok(())
    }

    async fn collect(&mut self) -> Result<()> {
        if self.enrollment.as_ref().is_some_and(Enrollment::finished) {
            self.finish_join(false).await?;
        }
        if self.importing.as_ref().is_some_and(JoinHandle::is_finished)
            && let Some(task) = self.importing.take()
        {
            let text = task.await.map_err(|_| "subscription")??;
            self.exit.handle.act(Action::Import(text)).await.map_err(|_| "import")?;
            self.import_count += 1;
        }
        if self.mesh.as_ref().is_some_and(|m| m.task.is_finished())
            && let Some(mesh) = self.mesh.take()
        {
            let error = mesh.task.await.unwrap_or(Err("identity")).err().unwrap_or("identity");
            // A signed removal ends Mesh only, never a selected internet exit.
            self.removed = error == "removed";
            if !self.removed {
                self.invalid_identity = true;
                self.credentials = None;
            }
            return Err(error);
        }
        Ok(())
    }

    async fn act(&mut self, command: Command) -> Result<()> {
        let action = match command {
            Command::Status {} | Command::MapStatus {} | Command::Dismiss {} => return Ok(()),
            Command::Join { url, name } => {
                if self.enrollment.is_some() || self.importing.is_some() || self.registered() {
                    return Err("busy");
                }
                self.enrollment =
                    Some(Enrollment::start(self.state.clone(), &url, name, self.requested).map_err(|_| "address")?);
                return Ok(());
            }
            Command::Cancel {} => {
                if let Some(task) = self.importing.take() {
                    task.abort();
                }
                return self.finish_join(true).await;
            }
            Command::Forget {} => {
                if self.requested || self.enrollment.is_some() {
                    return Err("busy");
                }
                let _lock = self.state.lock().map_err(|_| "storage")?;
                for file in [
                    "credentials.json",
                    "map.json",
                    "wireguard.json",
                    "install_id",
                    "display.json",
                ] {
                    self.state.remove(file).map_err(|_| "storage")?;
                }
                self.credentials = None;
                self.profile = Profile::default();
                self.invalid_identity = false;
                self.removed = false;
                return Ok(());
            }
            Command::ClearExits {} => {
                if self.requested || self.importing.is_some() {
                    return Err("busy");
                }
                return self.exit.handle.clear_exits().await.map_err(|_| "storage");
            }
            Command::Import { text } => {
                if self.importing.is_some() || self.enrollment.is_some() {
                    return Err("busy");
                }
                if text.len() > abyss_ipc::MAX_REQUEST {
                    return Err("too_large");
                }
                self.importing = Some(tokio::spawn(subscription(text, self.requested)));
                return Ok(());
            }
            Command::Select { name } => {
                // Android sends a displayed name, never a CLI list position.
                // A concurrently replaced list could have lost a numeric name.
                if !self.exit.handle.status().exits.contains(&name) {
                    return Err("exit");
                }
                Action::Use(name)
            }
            Command::Automatic {} => Action::Auto,
            Command::Direct {} => Action::Off,
            Command::Connect {} => {
                if !self.registered() && self.exit.handle.status().selected.is_none() {
                    return Err("not_configured");
                }
                self.requested = true;
                return Ok(());
            }
            Command::Disconnect {} => {
                self.requested = false;
                return Ok(());
            }
            Command::Network { online, addresses } => {
                self.online = online;
                self.addresses = addresses;
                return Ok(());
            }
            Command::Attach { config } => {
                let fd = self.handoff.accept().map_err(|_| "tunnel")?;
                // A new signed map may have arrived while Android was
                // creating the interface. Never revive the old address.
                if self.desired() != Some(config) {
                    return Err("tunnel");
                }
                self.pump.attach(config, fd).map_err(|_| "tunnel")?;
                if self.problem == Some("tunnel") {
                    self.problem = None;
                }
                return Ok(());
            }
        };
        self.exit.handle.act(action).await.map_err(|_| "exit")
    }

    /// Only public display fields cross JNI. Neither the raw daemon report
    /// nor a request/error string is ever serialized into the reply.
    pub async fn command(&mut self, command: Command) -> Value {
        if !matches!(
            command,
            Command::Status {} | Command::MapStatus {} | Command::Attach { .. } | Command::Network { .. }
        ) {
            self.problem = None;
        }
        let map_visible = matches!(command, Command::MapStatus {});
        let changed = matches!(command, Command::Network { .. });
        if let Err(code) = self.act(command).await {
            self.problem = Some(code);
        }
        if let Err(code) = self.collect().await {
            self.problem = Some(code);
        }
        if let Err(code) = self.reconcile(changed).await {
            self.problem = Some(code);
        }

        let mut device = match &self.mesh {
            Some(mesh) => mesh.status.device_status().await,
            None => DeviceStatus::default(),
        };
        let desired = self.desired();
        let attached = self.pump.config();
        let mesh_ready = self.online
            && self.route.borrow().is_some()
            && desired.is_some_and(|cfg| cfg.address.is_some())
            && attached == desired
            && device.map.as_ref().is_some_and(|map| !map.ended && map.error.is_none());
        if map_visible
            && mesh_ready
            && let Some(mesh) = &self.mesh
        {
            mesh.status.probe_map();
        }
        if !mesh_ready {
            device.peers.iter_mut().for_each(|p| {
                p.path.clear();
                p.relay = None;
            });
            device.relays.iter_mut().for_each(|r| {
                r.connected = false;
                r.entrance_index = None;
            });
        }
        let mut internet = self.exit.handle.status();
        internet.running &= self.exit_online && attached == desired;
        internet.error = internet.error.map(|_| "unavailable".to_owned());
        device.internet = Some(internet);
        let approval = self.enrollment.as_ref().map(|job| job.approval.borrow());
        json!({
            "version": VERSION, "profile": self.profile, "registered": self.registered(), "removed": self.removed,
            "invalid_identity": self.invalid_identity,
            "joining": self.enrollment.is_some(), "approval": approval.as_deref().and_then(Option::as_ref),
            "import_count": self.import_count, "importing": self.importing.is_some(), "requested": self.requested, "online": self.online,
            "desired": desired, "attached": attached, "mesh_ready": mesh_ready, "device": device, "problem": self.problem,
            "mtu": abyss_device::MTU, "ipv4": desired.map(Config::ipv4), "ipv6": Config::IPV6,
        })
    }

    pub async fn close(mut self) {
        if let Some(task) = self.importing.take() {
            task.abort();
        }
        let _ = self.finish_join(true).await;
        self.pump.detach();
        self.stop_mesh().await;
        self.exit.stop().await;
    }
}
