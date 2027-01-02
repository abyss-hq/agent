//! Own all listeners for one assignment. The runtime treats a role set as one
//! configuration, including shared REALITY, Edge and Relay ports.
mod config;
mod ports;
mod shared;
mod status;
mod tls;

use crate::{control::Runtime, keys, lists::Lists};
use abyss_core::StateDir;
use abyss_monitor::Monitor;
use abyss_node::{
    edge::{EdgeConfig, EdgeService},
    forwarder::{ForwardConfig, Forwarder, Protocol},
};
use abyss_panel::{Client, Credentials};
use abyss_protocol::{self as api, Report, ReportMonitor, ReportProfile, ReportRole, Snapshot, SnapshotNode};
use abyss_proxy::{
    self as proxy, Access, Accounts, Egress, Hysteria, Listener, Reality, RelayHandler, Server, Transport, decode_key,
    public_key,
};
use abyss_relay::Relay;
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

/// Reports come once a minute, and at once when something changes.
const SHORTEST_SAMPLE: Duration = Duration::from_secs(10);

pub struct Options {
    pub listen: IpAddr,
    pub edge_port: u16,
    pub lab_private: bool,
    /// Report how busy the machine is.
    pub monitor: bool,
    pub acme_directory: Option<String>,
    pub status: crate::cli::RuntimeStatus,
}

fn access(s: &Snapshot, mut policy: Egress) -> Result<Access> {
    let Some(inbound) = s.node.as_ref().and_then(|n| n.inbound.as_ref()) else {
        return Ok(Access::default());
    };
    let out = &inbound.outbound;
    policy.ip_version = out.ip_version.clone();
    policy.dns.clone_from(&out.dns);
    policy.block_torrents = out.block_torrents;
    policy.block_mail = out.block_mail;
    let users = s
        .users_in_force()
        .iter()
        .map(|u| {
            Ok(proxy::User {
                id: u.id.clone(),
                uuid: u.uuid.parse()?,
                password: (!u.password.is_empty()).then(|| u.password.clone()),
                expires_at: u.expires_at,
            })
        })
        .collect::<Result<_>>()?;
    let entries = inbound
        .entries
        .iter()
        .map(|e| {
            Ok(proxy::Entry {
                via: e.node_id.clone(),
                blocked: e.blocked.iter().cloned().collect(),
                sources: e
                    .addresses
                    .iter()
                    .map(|a| a.parse())
                    .collect::<std::result::Result<_, _>>()?,
            })
        })
        .collect::<Result<_>>()?;
    Ok(Access {
        users,
        entries,
        direct_blocked: inbound.direct_blocked.iter().cloned().collect(),
        egress: policy,
    })
}

fn transport(kind: &str, service: &str, path: &str, mode: &str) -> Result<Transport> {
    Ok(match kind {
        "ws" => Transport::WebSocket { path: path.into() },
        "tcp" => Transport::Tcp,
        "grpc" => Transport::Grpc {
            service: service.into(),
        },
        "xhttp" => Transport::Xhttp {
            path: path.into(),
            mode: mode.into(),
        },
        _ => bail!("unsupported stream transport"),
    })
}

type TlsIdentity = (BTreeSet<String>, BTreeSet<String>);

struct Quic {
    port: u16,
    name: String,
    fingerprint: String,
    server: Option<Hysteria>,
}

#[derive(Default)]
struct Active {
    shape: Option<SnapshotNode>,
    inbound: api::ReportInbound,
    primary: Option<Server>,
    websocket: Option<Server>,
    profiles: BTreeMap<String, Server>,
    quic: BTreeMap<String, Quic>,
    forward: BTreeMap<String, Forwarder>,
    relay: Option<Relay>,
    tls: Option<EdgeService>,
    shared: Option<shared::Shared>,
    tls_identity: Option<TlsIdentity>,
    stale: bool,
    reality: Option<Reality>,
    link: Option<[u8; 32]>,
    error: String,
}

impl Active {
    fn healthy(&self) -> bool {
        [&self.primary, &self.websocket]
            .into_iter()
            .flatten()
            .all(Server::is_running)
            && self.profiles.values().all(Server::is_running)
            && self
                .quic
                .values()
                .all(|q| q.server.as_ref().is_none_or(Hysteria::is_running))
            && self.forward.values().all(|f| !f.is_finished())
    }
}

pub struct Manager {
    state: StateDir,
    opts: Options,
    monitor: Option<Monitor>,
    panel: Option<Client>,
    assigned: Option<String>,
    identity: Option<Credentials>,
    totals: status::Totals,
    applied: bool,
    reported: status::Health,
    live: Active,
    accounts: Accounts,
    lists: Lists,
    relay_bytes: api::Traffic,
    forwarded: api::Traffic,
}

impl Manager {
    pub fn new(state: StateDir, opts: Options, panel: Option<Client>) -> Result<Self> {
        ensure!(
            !opts.lab_private || opts.listen.is_loopback() || panel.is_some(),
            "unsafe private egress"
        );
        ensure!(opts.edge_port > 0, "invalid HTTPS port");
        if panel.is_none() {
            ensure!(
                state.read("credentials.json")?.is_none() && state.read("snapshot.json")?.is_none(),
                "use a separate --state-dir for local snapshots"
            );
            ensure!(opts.acme_directory.is_none(), "ACME requires an enrolled machine");
        }
        let identity = if let Some(api) = &panel {
            let c = Credentials::load(&state)?;
            ensure!(c.url == api.url(), "panel changed");
            Some(c)
        } else {
            None
        };
        Ok(Self {
            identity,
            monitor: opts.monitor.then(|| Monitor::new(SHORTEST_SAMPLE)).flatten(),
            totals: Default::default(),
            applied: false,
            reported: Default::default(),
            state,
            opts,
            panel,
            assigned: None,
            live: Active::default(),
            accounts: Accounts::new(Access::default())?,
            lists: Lists::default(),
            relay_bytes: Default::default(),
            forwarded: Default::default(),
        })
    }

    fn addr(&self, port: u16) -> SocketAddr {
        SocketAddr::new(self.opts.listen, port)
    }

    async fn close_ports(&mut self) {
        self.retire_edge().await;
        self.stop_websocket().await;
        self.stop_primary().await;
        let old = std::mem::take(&mut self.live);
        if let Some(shared) = old.shared {
            shared.stop().await;
        }
        for s in old.profiles.into_values() {
            s.shutdown().await;
        }
        for q in old.quic.into_values() {
            if let Some(s) = q.server {
                s.shutdown().await;
            }
        }
        for f in old.forward.into_values() {
            if let Ok(moved) = f.shutdown().await {
                self.forwarded += moved;
            }
        }
    }

    pub async fn shutdown(&mut self) {
        self.lists.stop().await;
        let _ = self.accounts.replace(Access::default());
        self.close_ports().await;
        self.applied = false;
        self.opts.status.set_users(vec![]);
        self.opts.status.set_node(vec![], 0);
    }

    fn credentials(&self) -> Result<Credentials> {
        let current = Credentials::load(&self.state)?;
        ensure!(
            self.identity.as_ref().is_some_and(|c| c.same_identity(&current)),
            "machine identity changed"
        );
        Ok(current)
    }

    fn check_identity(&self) -> Result<()> {
        if self.identity.is_some() {
            self.credentials()?;
        } else {
            ensure!(
                self.state.read("credentials.json")?.is_none(),
                "state directory is registered"
            );
        }
        Ok(())
    }

    // A changed identity invalidates the entire assignment. An unreadable
    // key affects only listeners that depend on it. Publish the initial
    // public key once all keys required by this assignment are available.
    fn load_keys(&mut self, node: &SnapshotNode) -> Result<Option<&'static str>> {
        if !node.has_role("relay") {
            self.live.link = None;
        }
        let previous = self.live.reality.take().map(|r| r.private);
        let previous = previous.filter(|_| config::needs_reality(node));
        let needs_link = node.has_role("relay") && self.live.link.is_none();
        let needs_reality = config::needs_reality(node) && previous.is_none();
        self.live.reality = previous.and_then(|key| config::reality(node, key));
        if !needs_link && !needs_reality {
            return Ok(None);
        }
        let _guard = self.state.lock()?;
        self.check_identity()?;
        let mut key = previous;
        if needs_reality {
            let Ok(new) = keys::get(&self.state, "reality.key", &node.id) else {
                return Ok(Some("cannot load reality.key"));
            };
            key = Some(new);
        }
        if needs_link {
            let Ok(link) = keys::get(&self.state, "link.key", &node.id) else {
                return Ok(Some("cannot load link.key"));
            };
            self.live.link = Some(link);
        }
        self.live.reality = key.and_then(|key| config::reality(node, key));
        Ok(None)
    }

    async fn reconcile(&mut self, s: &Snapshot) -> Result<()> {
        s.validate()?;
        self.check_identity()?;
        let before = self.assigned.as_deref();
        let next = s.node.as_ref().map(|n| n.id.as_str());
        if next.is_none() || before.is_some() && before != next {
            self.shutdown().await;
            let _ = self.accounts.take_usage();
            self.forwarded = Default::default();
            self.relay_bytes = Default::default();
            self.totals = Default::default();
            let _lock = self.state.lock()?;
            self.check_identity()?;
            self.state.remove_node_data()?;
        }
        self.assigned = next.map(str::to_owned);
        self.totals.generation = s.generation;
        let Some(node) = s.node.as_ref() else {
            self.applied = true;
            return Ok(());
        };
        // On startup the role may have disappeared while the agent was
        // offline. Disabled roles still own their certificates and account.
        let managed = |n: &SnapshotNode| n.edge.is_some() || !config::names(n, true).1.is_empty();
        if !managed(node) && self.live.shape.as_ref().is_none_or(managed) {
            self.retire_edge().await;
            let _guard = self.state.lock()?;
            self.check_identity()?;
            if self.state.remove_edge_data().is_err() {
                eprintln!("cannot remove the certificates of retired domains");
            }
        }
        let disabled = node.status == "disabled";
        if disabled {
            self.shutdown().await;
        }
        let missing = self.load_keys(node)?;
        self.live.inbound.public_key = self
            .live
            .reality
            .as_ref()
            .map(|r| public_key(r.private))
            .unwrap_or_default();
        self.live.inbound.link_key = self.live.link.map(public_key).unwrap_or_default();
        if !node
            .inbound
            .iter()
            .flat_map(|i| &i.profiles)
            .any(|p| p.transport.kind == "hysteria2" && p.transport.server_name.is_empty())
        {
            self.live.inbound.certificate = None;
        }
        let started = if disabled {
            self.live.shape = Some(node.clone());
            self.applied = true;
            Ok(())
        } else {
            self.start(s, node).await
        };
        if self.applied
            && let Some(error) = missing
        {
            self.live.error = error.to_owned();
            bail!(error);
        }
        started
    }

    async fn start(&mut self, s: &Snapshot, node: &SnapshotNode) -> Result<()> {
        let mut policy = Egress::machine()?;
        policy.allow_private = self.opts.lab_private;
        let own = policy.own.clone();
        let grant = access(s, policy)?;
        let rules = node
            .inbound
            .as_ref()
            .map(|i| i.outbound.site_rules.clone())
            .unwrap_or_default();
        let devices = node
            .relay
            .iter()
            .flat_map(|r| &r.devices)
            .map(|d| decode_key(&d.key))
            .collect::<Result<Vec<_>>>()?;
        self.lists
            .install(
                self.state.clone(),
                self.identity.clone(),
                self.accounts.clone(),
                grant,
                rules,
            )
            .await?;
        self.retire(node).await;
        self.live.shape = Some(node.clone());
        self.totals.devices = s
            .users_in_force()
            .iter()
            .map(|u| (u.id.clone(), u.expires_at.unwrap_or(0)))
            .collect();
        // Once credentials and ACLs are in force, failures are isolated
        // to the individual listeners.
        self.applied = true;
        self.activate(node, &own, devices).await
    }
}

impl Runtime for Manager {
    async fn quiesce(&mut self) {
        // Drain the old listeners before the control loop freezes their
        // final usage. Keep the assignment until reconcile retires its keys.
        let inbound = std::mem::take(&mut self.live.inbound);
        let shape = self.live.shape.take();
        self.shutdown().await;
        self.live.inbound = inbound;
        self.live.shape = shape;
    }

    async fn apply(&mut self, snapshot: &Snapshot) -> Result<()> {
        self.applied = false;
        let result = self.reconcile(snapshot).await;
        if result.is_err() && !self.applied {
            self.shutdown().await;
            self.live.error = "cannot apply node configuration".into();
        }
        self.update_status();
        result
    }

    fn monitor(&mut self) -> Option<ReportMonitor> {
        self.monitor.as_mut()?.sample()
    }

    fn status(&self) -> Option<crate::cli::RuntimeStatus> {
        Some(self.opts.status.clone())
    }

    fn refresh_status(&mut self) {
        self.update_status();
    }

    fn reportable(&self) -> bool {
        let missing = |node: &SnapshotNode| {
            config::needs_reality(node) && self.live.inbound.public_key.is_empty()
                || config::websocket_relay(node).is_some() && self.live.inbound.link_key.is_empty()
        };
        self.applied && !self.live.shape.as_ref().is_some_and(missing)
    }

    fn health_changed(&self) -> bool {
        self.reported != self.health()
    }

    async fn maintain(&mut self) -> Result<()> {
        if let Some(tls) = &self.live.tls {
            tls.replace_bearer(self.credentials()?.bearer)?;
        } else {
            self.check_identity()?;
        }
        let result = self.ensure_certificates().await;
        if self.live.error == "waiting for TLS certificate" && self.live.quic.values().all(|q| q.server.is_some()) {
            self.live.error.clear();
        }
        self.update_status();
        ensure!(self.live.healthy(), "listener stopped");
        result
    }

    fn collect(&mut self) -> Report {
        self.reported = self.health();
        let mut report = Report {
            inbound: self.live.inbound.clone(),
            edge: self.reported.edge.clone(),
            block_lists: self.reported.lists.clone(),
            ..Default::default()
        };
        let mut roles = api::ReportRoles::default();

        let has = |role| self.live.shape.as_ref().is_some_and(|n| n.has_role(role));
        let mut vpn = ReportRole {
            online: self.accounts.online().min(1_000_000) as u64,
            ..Default::default()
        };
        for (route, t) in self.accounts.take_usage() {
            vpn.traffic.up += t.up;
            vpn.traffic.down += t.down;
            report.users.push(api::ReportUser {
                id: route.device,
                via: route.via,
                up: t.up,
                down: t.down,
            });
        }
        if has("exit_node") || !report.users.is_empty() {
            roles.exit_node = Some(vpn);
        }
        report.inbound.listening = self.reported.listening;
        report.inbounds = Some(self.reported.profiles.clone());
        if let Some(relay) = &self.live.relay {
            self.relay_bytes += relay.take_usage();
        }
        for f in self.live.forward.values() {
            self.forwarded += f.take_usage();
        }
        let carried = |has: bool, bytes: &mut api::Traffic, online: usize| {
            let traffic = std::mem::take(bytes);
            (has || traffic != api::Traffic::default()).then_some(ReportRole {
                online: online.min(1_000_000) as u64,
                traffic,
            })
        };
        roles.relay = carried(
            has("relay"),
            &mut self.relay_bytes,
            self.live.relay.as_ref().map(Relay::online).unwrap_or_default(),
        );
        roles.forwarder = carried(
            has("forwarder"),
            &mut self.forwarded,
            self.live.forward.values().map(Forwarder::online).sum(),
        );
        for item in [&roles.relay, &roles.forwarder, &roles.exit_node].into_iter().flatten() {
            report.online = (report.online + item.online).min(1_000_000);
            report.traffic += item.traffic;
        }
        report.by_role = Some(roles);
        self.totals.record(&report);
        self.update_status();
        report
    }
}
