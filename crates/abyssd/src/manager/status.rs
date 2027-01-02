//! Local inspection never consumes unreported traffic. The only device
//! identifier returned by /v1/users is the panel's public record ID.
use super::*;
use api::Traffic;
use serde_json::json;

#[derive(Default)]
pub(super) struct Totals {
    pub generation: u64,
    pub devices: BTreeMap<String, u64>,
    users: BTreeMap<String, Traffic>,
    exit: Traffic,
    relay: Traffic,
    forward: Traffic,
}

impl Totals {
    pub fn record(&mut self, report: &Report) {
        for user in &report.users {
            *self.users.entry(user.id.clone()).or_default() += Traffic {
                up: user.up,
                down: user.down,
            };
        }
        if let Some(roles) = &report.by_role {
            for (counter, role) in [
                (&mut self.exit, &roles.exit_node),
                (&mut self.relay, &roles.relay),
                (&mut self.forward, &roles.forwarder),
            ] {
                if let Some(r) = role {
                    *counter += r.traffic;
                }
            }
        }
    }
}

#[derive(Default, PartialEq)]
pub(super) struct Health {
    pub listening: bool,
    pub profiles: Vec<ReportProfile>,
    pub edge: Vec<api::ReportEdge>,
    pub lists: Vec<api::ReportBlockList>,
}

impl Manager {
    // Both the local status and the panel use the snapshot's host order.
    // A reordering alone must not restart issuance or interrupt a link.
    fn edge_report(&self) -> Vec<api::ReportEdge> {
        let Some(edge) = self.live.shape.as_ref().and_then(|n| n.edge.as_ref()) else {
            return vec![];
        };
        let mut report = self.live.tls.as_ref().map(EdgeService::report).unwrap_or_default();
        report.sort_by_key(|r| edge.hosts.iter().position(|name| name == &r.host));
        report
    }

    pub(super) fn health(&self) -> Health {
        let (listening, profiles) = self.readiness();
        Health {
            listening,
            profiles,
            edge: self.edge_report(),
            lists: self.lists.report(),
        }
    }

    pub(super) fn readiness(&self) -> (bool, Vec<ReportProfile>) {
        let mut profiles = Vec::new();
        let Some(node) = self.live.shape.as_ref().filter(|n| n.status != "disabled") else {
            return (false, profiles);
        };
        let running = |server: &Option<Server>| server.as_ref().is_some_and(Server::is_running);
        let primary = running(&self.live.primary);
        let guest = config::guest(node)
            .filter(|_| running(&self.live.websocket))
            .map(|g| g.id);
        let paused = node.inbound.as_ref().is_some_and(|i| i.paused);
        if let Some(i) = &node.inbound {
            profiles.push(ReportProfile {
                id: "primary".into(),
                ready: (primary || guest == Some("primary")) && !paused,
                shared: false,
            });
            for p in &i.profiles {
                let ready = guest == Some(&p.id)
                    || self.live.profiles.get(&p.id).is_some_and(Server::is_running)
                    || self
                        .live
                        .quic
                        .get(&p.id)
                        .and_then(|q| q.server.as_ref())
                        .is_some_and(Hysteria::is_running);
                profiles.push(ReportProfile {
                    id: p.id.clone(),
                    ready,
                    shared: primary && config::shared(node, self.opts.edge_port).any(|s| s.id == p.id),
                });
            }
        }
        for f in config::forwards(node) {
            let ready = self.live.forward.get(&f.id).is_some_and(|server| !server.is_finished());
            profiles.push(ReportProfile {
                ready,
                shared: ready && self.is_led_by_name(&f),
                id: f.id,
            });
        }
        let edge = node.edge.is_some()
            || self.opts.acme_directory.is_some() && self.live.quic.values().any(|q| !q.name.is_empty());
        let active = primary || edge || self.live.websocket.is_some() || profiles.iter().any(|p| p.ready);
        let listening = active
            && self.live.healthy()
            && self.live.error.is_empty()
            && config::primary(node, self.opts.edge_port) == primary
            && self.live.relay.is_some() == node.relay.is_some()
            && (!edge || self.live.shared.is_some())
            && profiles.iter().all(|p| p.ready || paused && p.id == "primary");
        (listening, profiles)
    }

    fn role_listen(&self, node: &SnapshotNode, role: &str, profiles: &[ReportProfile]) -> String {
        let mut addresses = Vec::new();
        let mut listen = |port, udp| addresses.push(format!("{}{}", self.addr(port), if udp { "/udp" } else { "" }));
        let ready = |id: &str| profiles.iter().any(|p| p.id == id && p.ready);
        let shared = |id: &str| profiles.iter().any(|p| p.id == id && p.shared);
        match role {
            "exit_node" => {
                if let Some(i) = &node.inbound {
                    if ready("primary") || i.profiles.iter().any(|p| shared(&p.id)) {
                        listen(i.port, false);
                    }
                    for p in i.profiles.iter().filter(|p| ready(&p.id)) {
                        listen(p.port, p.transport.kind == "hysteria2");
                    }
                }
            }
            "forwarder" => {
                let https = self.opts.edge_port;
                let named = profiles.iter().any(|p| p.shared);
                if named && !config::forwards(node).any(|f| f.network == "tcp" && f.port == https && ready(&f.id)) {
                    listen(https, false);
                }
                for f in config::forwards(node).filter(|f| ready(&f.id)) {
                    listen(f.port, f.network == "udp");
                }
            }
            "relay" => {
                if let Some(r) = &node.relay
                    && self.live.relay.is_some()
                {
                    listen(r.port, false);
                }
            }
            "edge" if self.live.shared.is_some() && self.live.tls.is_some() => listen(self.opts.edge_port, false),
            _ => {}
        }
        addresses.join(", ")
    }

    pub(super) fn update_status(&mut self) {
        // These two counters are kept until collect() freezes the next report.
        if let Some(relay) = &self.live.relay {
            self.relay_bytes += relay.take_usage();
        }
        for f in self.live.forward.values() {
            self.forwarded += f.take_usage();
        }
        let (listening, profiles) = self.readiness();
        let node = self.live.shape.as_ref();
        let roles = node.map(SnapshotNode::roles).unwrap_or_default();
        let mut exit = self.totals.exit;
        let mut relay = self.totals.relay;
        let mut forwarded = self.totals.forward;
        relay += self.relay_bytes;
        forwarded += self.forwarded;
        let mut pending = BTreeMap::new();
        for (r, delta) in self.accounts.pending_usage() {
            exit += delta;
            *pending.entry(r.device).or_default() += delta;
        }
        let conns = self.accounts.connections();
        let now = abyss_core::now();
        let mut users = vec![];
        let mut rows = vec![];
        let mut listen = vec![];
        let (mut served, mut online, mut connections) = (0, 0, 0);
        let mut upstreams = vec![];
        if let Some(n) = node {
            for f in config::forwards(n) {
                let up = f.upstream;
                upstreams.push(match up.address.parse::<IpAddr>() {
                    Ok(ip) => SocketAddr::new(ip, up.port).to_string(),
                    Err(_) => format!("{}:{}", up.address, up.port),
                });
            }
            for role in roles {
                let addr = self.role_listen(n, role, &profiles);
                let (count, active, open, traffic) = match role.as_str() {
                    "exit_node" => {
                        if !addr.is_empty() {
                            for (id, &expires_at) in &self.totals.devices {
                                if expires_at != 0 && expires_at <= now {
                                    continue;
                                }
                                let mut bytes = self.totals.users.get(id).copied().unwrap_or_default();
                                bytes += pending.get(id).copied().unwrap_or_default();
                                users.push(crate::cli::User {
                                    id: id.clone(),
                                    expires_at,
                                    up: bytes.up,
                                    down: bytes.down,
                                    connections: conns.get(id).copied().unwrap_or_default() as u64,
                                });
                            }
                        }
                        (users.len(), conns.len(), conns.values().sum(), exit)
                    }
                    "relay" => match &self.live.relay {
                        Some(hub) => {
                            let stats = hub.stats();
                            (
                                n.relay.as_ref().map_or(0, |r| r.devices.len()),
                                stats.clients,
                                stats.lanes.values().sum(),
                                relay,
                            )
                        }
                        None => (0, 0, 0, relay),
                    },
                    "forwarder" => {
                        let online = self.live.forward.values().map(Forwarder::online).sum();
                        (0, online, online, forwarded)
                    }
                    _ => (0, 0, 0, Traffic::default()),
                };
                served += count;
                online += active;
                connections += open;
                rows.push(
                    json!({"role":role,"listen":addr,"users":count,"online":active,"connections":open,
                    "up":traffic.up,"down":traffic.down}),
                );
                if !addr.is_empty() && !listen.contains(&addr) {
                    listen.push(addr);
                }
            }
        }
        self.totals.users.retain(|id, _| self.totals.devices.contains_key(id));
        let status = &self.opts.status;
        status.set_users(users);
        status.set_node(roles.to_vec(), online as u64);
        let edge = self.edge_report();
        status.set_info(json!({
            "node_id": self.assigned, "idle": self.assigned.is_none() && self.applied,
            "generation": self.totals.generation,
            "role":node.map(|n|&n.role), "roles":rows,"status":node.map(|n|&n.status),
            "start_error":self.live.error, "listen":listen.join(", "),"listening":listening,
            "upstream":upstreams.join(", "), "public_key":self.live.inbound.public_key,"edge":edge,
            "pending_users":pending.len(),"users":served,"connections":connections,"online":online,
            "up":exit.up+relay.up+forwarded.up,"down":exit.down+relay.down+forwarded.down
        }));
    }
}
