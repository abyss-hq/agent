//! Adapt the agent's live state to the shared local API.
use super::{Registration, RuntimeStatus};
use abyss_core::StateDir;
use abyss_ipc::{ExitAction, server};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{path::Path, time::Instant};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub struct Server {
    _listener: server::Server,
    #[cfg(target_os = "linux")]
    _desktop: Option<server::Server>,
}

#[derive(Clone)]
pub(super) struct Handler {
    start: Instant,
    status: RuntimeStatus,
    #[cfg(target_os = "linux")]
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
            #[cfg(target_os = "linux")]
            policy: super::desktop::Policy::default(),
        };
        let listener = server::Server::bind(path, handler.clone())?;
        #[cfg(target_os = "linux")]
        let desktop = if path == Path::new(abyss_ipc::DEFAULT_SOCKET) && handler.status.exit().is_some() {
            super::desktop::bind(handler).unwrap_or_else(|_| {
                eprintln!("The desktop socket could not be opened");
                None
            })
        } else {
            None
        };
        Ok(Self {
            _listener: listener,
            #[cfg(target_os = "linux")]
            _desktop: desktop,
        })
    }
}

impl server::Handler for Handler {
    #[cfg(target_os = "linux")]
    async fn authorize(&self, peer: &server::Peer, permission: server::Permission) -> bool {
        self.policy.check(peer, permission).await.unwrap_or(false)
    }

    async fn status(&self) -> Value {
        let status = &self.status;
        status.refresh_mesh().await;
        status.refresh_node().await;
        let runtime = status.snapshot(self.start).await;
        let mut info = status.info.borrow().clone();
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
}
