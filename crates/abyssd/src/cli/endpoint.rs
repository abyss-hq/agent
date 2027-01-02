//! Adapt the agent's live state to the shared local API.
use super::{Registration, RuntimeStatus};
use abyss_core::StateDir;
use abyss_ipc::{ExitAction, ExposeChange, server};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{path::Path, time::Instant};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub struct Server {
    _listener: server::Server,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    _desktop: Option<server::Server>,
}

#[derive(Clone)]
pub(super) struct Handler {
    start: Instant,
    status: RuntimeStatus,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    policy: super::desktop::Policy,
}

impl Server {
    pub fn start(state: &StateDir, dir: &Path, status: RuntimeStatus) -> Result<Self> {
        Self::bind(state, &dir.join("status.sock"), status)
    }

    pub fn bind(state: &StateDir, path: &Path, status: RuntimeStatus) -> Result<Self> {
        let start = Instant::now();
        let _lock = state.lock()?;
        let mut base = serde_json::to_value(Registration::read(state)?)?;
        base["started_at"] = json!(OffsetDateTime::now_utc().format(&Rfc3339)?);
        base["version"] = json!(crate::VERSION);
        status.set_info(base);
        let handler = Handler {
            start,
            status,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            policy: super::desktop::Policy::default(),
        };
        let listener = server::Server::bind(path, handler.clone())?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let desktop = if path == Path::new(abyss_ipc::DEFAULT_SOCKET) && handler.status.exit().is_some() {
            super::desktop::bind(handler).unwrap_or_else(|_| {
                eprintln!("The desktop socket could not be opened");
                None
            })
        } else {
            None
        };
        #[cfg(windows)]
        let desktop = if path == Path::new(abyss_ipc::DEFAULT_SOCKET) && handler.status.exit().is_some() {
            let desktop = server::Server::bind_desktop(Path::new(abyss_ipc::DESKTOP_SOCKET), handler);
            desktop
                .inspect_err(|_| eprintln!("The desktop pipe could not be opened"))
                .ok()
        } else {
            None
        };
        Ok(Self {
            _listener: listener,
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            _desktop: desktop,
        })
    }
}

impl server::Handler for Handler {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn authorize(&self, peer: &server::Peer, permission: server::Permission) -> bool {
        self.policy.check(peer, permission).await.unwrap_or(false)
    }

    /// As with polkit on Linux, everybody at this computer can look, and
    /// administrators can change something.
    #[cfg(windows)]
    async fn authorize(&self, peer: &server::Peer, permission: server::Permission) -> bool {
        permission == server::Permission::View || peer.administrator
    }

    fn probe_map(&self) {
        self.status.probe_map();
    }

    async fn status(&self) -> Value {
        let status = &self.status;
        status.refresh_mesh().await;
        status.refresh_node().await;
        let runtime = status.snapshot(self.start).await;
        let other = status.companion.borrow().clone();
        let mut info = status.info.borrow().clone();
        if let Some(other) = other {
            // The desktop and the owner of a personal device must never
            // receive other users, listener settings or keys through status.
            if info["kind"] == "device" {
                other.refresh_node().await;
                let sample = other.info.borrow();
                let roles = sample
                    .get("roles")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter(|row| row["listen"].as_str().is_some_and(|s| !s.is_empty()))
                    .filter_map(|row| row["role"].as_str())
                    .filter(|role| matches!(*role, "exit_node" | "relay" | "forwarder" | "edge"))
                    .collect::<Vec<_>>();
                info["server_functions"] = json!(roles);
            } else {
                other.refresh_mesh().await;
                let sample = other.info.borrow();
                if let Some(address) = sample.get("address").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    info["mesh_address"] = json!(address);
                    for (key, from) in [("mesh_name", "name"), ("names", "names"), ("exposed", "exposed")] {
                        info[key] = sample[from].clone();
                    }
                    info["mesh_peers"] = json!(sample["peers"].as_array().map_or(0, Vec::len));
                    info["mesh_relays"] = json!(sample["relays"].as_array().map_or(0, Vec::len));
                }
            }
        }
        info["runtime"] = json!(runtime);
        if let Some(exit) = status.exit() {
            info["internet"] = json!(exit.status());
        }
        info
    }

    async fn users(&self) -> Option<Value> {
        if self.status.info.borrow()["kind"] == "device" {
            return None;
        }
        self.status.refresh_node().await;
        Some(json!(&*self.status.users.borrow()))
    }

    async fn exit(&self, action: ExitAction) -> Result<()> {
        let exit = self.status.exit().context("This agent is not a Mesh computer")?;
        exit.act(action).await
    }

    async fn expose(&self, change: ExposeChange) -> Result<()> {
        let exposed = self.status.exposed().context("This agent cannot expose programs")?;
        // The answer comes once the change is on disk. Its effect follows.
        exposed.change(change)
    }
}
