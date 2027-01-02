use serde::{Deserialize, Serialize};

/// The part of /v1/status intended for desktop clients. Fields added by a
/// newer daemon are ignored. Server diagnostics and credentials stay local.
#[cfg_attr(feature = "typescript", derive(ts_rs::TS))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Status {
    Device(Box<DeviceStatus>),
    Machine,
    Unregistered,
}

impl Status {
    /// Keep the presence of an error, leaving diagnostics to the private CLI.
    pub fn for_desktop(mut self) -> Self {
        if let Self::Device(device) = &mut self {
            if let Some(exit) = &mut device.internet {
                exit.error = exit.error.take().map(|_| "unavailable".into());
            }
            if let Some(map) = &mut device.map {
                map.error = map.error.take().map(|_| "unavailable".into());
            }
            if let Some(names) = &mut device.names {
                names.error = names.error.take().map(|_| "unavailable".into());
            }
        }
        self
    }
}

#[cfg_attr(feature = "typescript", derive(ts_rs::TS))]
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DeviceStatus {
    pub version: Option<String>,
    // A registered computer may still be waiting for its first signed map.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub peers: Vec<Peer>,
    #[serde(default)]
    pub relays: Vec<Relay>,
    pub map: Option<MapStatus>,
    // Missing on older agents. Absence is not evidence of a direct connection.
    pub internet: Option<ExitStatus>,
    // Missing on older agents, and where the host owns the DNS.
    pub names: Option<NamesStatus>,
}

/// The name of every device is its own one, a dot and this suffix.
#[cfg_attr(feature = "typescript", derive(ts_rs::TS))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamesStatus {
    pub suffix: String,
    /// A public CA certifies them. Missing on older agents.
    #[serde(default)]
    pub certificates: bool,
    /// Other programs cannot look the names up.
    pub error: Option<String>,
}

#[cfg_attr(feature = "typescript", derive(ts_rs::TS))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MapStatus {
    #[serde(default)]
    pub ended: bool,
    pub error: Option<String>,
}

#[cfg_attr(feature = "typescript", derive(ts_rs::TS))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Peer {
    pub name: String,
    pub address: String,
    // "direct", "relay", or empty when no path is usable.
    pub path: String,
    pub relay: Option<String>,
    #[serde(default)]
    pub degraded: bool,
    pub delay_ms: Option<f64>,
}

#[cfg_attr(feature = "typescript", derive(ts_rs::TS))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Relay {
    pub name: String,
    pub connected: bool,
    // Absent on older agents and disconnected paths. Zero is the main
    // entrance. Other indices follow the signed map, without endpoints.
    pub entrance_index: Option<u16>,
    pub delay_ms: Option<f64>,
}

/// A selected exit can be unreachable while the kill switch is still active.
#[cfg_attr(feature = "typescript", derive(ts_rs::TS))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitStatus {
    pub selected: Option<String>,
    pub automatic: bool,
    pub kill_switch: bool,
    pub running: bool,
    pub error: Option<String>,
    pub exits: Vec<String>,
}

/// How connections to an exposed port reach the program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposeKind {
    /// Requests, with the name of the device that asks.
    Http,
    /// The same with a certificate that browsers know.
    Https,
    /// Bytes.
    Tcp,
}

/// A program of this computer that the Mesh may reach.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposedService {
    /// Of the Mesh address.
    pub port: u16,
    pub kind: ExposeKind,
    /// Where the program listens, on this computer alone.
    pub target: u16,
}

/// Only for the private socket: a desktop client cannot open a computer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposeChange {
    /// In place of what the port had before.
    Open(ExposedService),
    /// One port, or all of them.
    Close(Option<u16>),
}

/// Only operations available through the socket. In particular, recovery
/// and installation are never IPC requests. An import contains credentials,
/// so this type deliberately does not implement Debug or Serialize.
pub enum ExitAction {
    Use(String),
    Auto,
    Off,
    Import(String),
}
