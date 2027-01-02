//! Server functions are an upper bound set on this device. The panel can
//! choose among them but cannot edit this file or bypass it using a cache.
use abyss_core::StateDir;
use abyss_panel::{Credentials, DeviceCredentials};
use abyss_protocol::Snapshot;
use anyhow::{Context, Result, ensure};
use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const FILE: &str = "functions.json";

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum Function {
    #[value(alias = "exit_node", alias = "exit")]
    ExitNode,
    /// Devices of Mesh find each other through it, and it carries their traffic without a direct path
    #[value(alias = "relay-mesh")]
    Lighthouse,
    /// Accepts connections and passes them to another server
    #[value(alias = "transit-node", alias = "forwarding", alias = "forwarder")]
    Transit,
    /// Opens the links of members on the domains of the network
    #[value(alias = "edge")]
    Domains,
    /// What `lighthouse` and `transit` were called together
    #[value(hide = true)]
    Relay,
    All,
}

#[derive(Clone, Debug, Subcommand)]
pub enum Change {
    /// Allow an administrator to assign these functions
    Allow {
        #[arg(required = true)]
        functions: Vec<Function>,
    },
    /// Stop these functions even if the panel still assigns them
    Deny {
        #[arg(required = true)]
        functions: Vec<Function>,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    exit_node: bool,
    relay: bool,
    forwarder: bool,
    edge: bool,
}

impl Permissions {
    const ALL: Self = Self {
        exit_node: true,
        relay: true,
        forwarder: true,
        edge: true,
    };
    pub fn roles(self) -> Vec<String> {
        [
            ("exit_node", self.exit_node),
            ("relay", self.relay),
            ("forwarder", self.forwarder),
            ("edge", self.edge),
        ]
        .into_iter()
        .filter(|(_, ok)| *ok)
        .map(|(role, _)| role.to_owned())
        .collect()
    }
    pub fn any(self) -> bool {
        self != Self::default()
    }

    fn set(&mut self, functions: &[Function], on: bool) {
        for function in functions {
            match function {
                Function::ExitNode => self.exit_node = on,
                Function::Relay => {
                    self.relay = on;
                    self.forwarder = on;
                }
                Function::Lighthouse => self.relay = on,
                Function::Transit => self.forwarder = on,
                Function::Domains => self.edge = on,
                Function::All => *self = if on { Self::ALL } else { Self::default() },
            }
        }
    }

    /// Erase credentials and settings of blocked services before applying
    /// or caching. A single remaining service uses the original v1 shape.
    pub fn restrict(self, snapshot: &mut Snapshot) {
        let Some(node) = snapshot.node.as_mut() else { return };
        let allowed = self.roles();
        if node.roles().iter().all(|role| allowed.contains(role)) {
            return;
        }
        let mut roles = node.roles().to_vec();
        roles.retain(|role| allowed.contains(role));
        if !self.exit_node {
            node.inbound = None;
            snapshot.users.clear();
            snapshot.protected_users.clear();
        }
        if !self.relay {
            node.relay = None;
        }
        if !self.forwarder {
            node.forward = None;
            node.forwards.clear();
        }
        if !self.edge {
            node.edge = None;
        }
        match roles.len() {
            0 => {
                snapshot.node = None;
                snapshot.generation = 0;
            }
            1 => {
                node.role = roles.remove(0);
                node.roles.clear();
                if node.role == "forwarder" && node.forward.is_none() {
                    node.forward = Some(None);
                }
            }
            _ => {
                node.roles = roles;
                node.role.clear();
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    owner: String,
    allowed: Permissions,
}

/// Use separate private state for the other service. Renewing a bearer
/// preserves keys, but moving to a different panel or device never does.
#[derive(Clone)]
pub struct Local {
    state: StateDir,
    owner: String,
    personal: bool,
}

impl Local {
    pub fn network(state: &StateDir, main: &Credentials) -> Self {
        Self::new(state, false, &[&main.url, &main.machine_id])
    }
    pub fn personal(state: &StateDir, main: &DeviceCredentials) -> Self {
        Self::new(
            state,
            true,
            &[&main.url, &main.network_id, &main.device_id, &main.signer],
        )
    }
    fn new(state: &StateDir, personal: bool, parts: &[&str]) -> Self {
        let hash = Sha256::digest(parts.join("\0").as_bytes());
        Self {
            state: state.clone(),
            owner: format!("{hash:x}"),
            personal,
        }
    }
    pub fn service(&self) -> Result<StateDir> {
        let kind = if self.personal { "server" } else { "mesh" };
        Ok(self.state.subdir(&format!("{kind}-{}", self.owner))?)
    }
    fn read(&self) -> Result<Permissions> {
        if let Some(data) = self.state.read(FILE)? {
            let saved: Saved =
                serde_json::from_slice(&data).map_err(|_| anyhow::anyhow!("invalid local function permissions"))?;
            // A personal grant never follows a device to another owner.
            // A local ban survives registration with a different network.
            if saved.owner == self.owner || !self.personal {
                return Ok(saved.allowed);
            }
        }
        Ok(if self.personal {
            Permissions::default()
        } else {
            Permissions::ALL
        })
    }
    pub fn permissions(&self) -> Permissions {
        self.read().unwrap_or_default()
    }

    pub fn change(state: &StateDir, action: Option<&Change>) -> Result<(Permissions, bool)> {
        let _lock = state.lock()?;
        let local = if let Ok(device) = DeviceCredentials::load(state) {
            ensure!(!device.removed(state), "this device has been removed");
            Self::personal(state, &device)
        } else {
            Self::network(state, &Credentials::load(state).context("join a device first")?)
        };
        let mut allowed = local.read()?;
        if let Some(action) = action {
            match action {
                Change::Allow { functions } => allowed.set(functions, true),
                Change::Deny { functions } => allowed.set(functions, false),
            }
            state.write(
                FILE,
                &serde_json::to_vec(&Saved {
                    owner: local.owner,
                    allowed,
                })?,
            )?;
        }
        Ok((allowed, local.personal))
    }
}
