//! Constraints which cannot be expressed by the individual field schemas.
use std::collections::HashSet;

use crate::{Error, Inbound, Profile, Relay, Snapshot, SnapshotNode, User, WatchPorts};
use Error::Invalid;

/// The port that forwarding paths share by name.
const HTTPS: u16 = 443;

pub(crate) fn noncanonical(id: &str) -> bool {
    id.bytes().any(|b| b.is_ascii_uppercase())
}

impl Snapshot {
    /// The panel can omit the primary destination when its upstream is
    /// disabled. Treat that as a revoked entrance, including on a restart
    /// from the cache. Keep decode() strict for schema and fixture checks.
    pub fn from_panel(raw: &[u8]) -> Result<Self, Error> {
        let mut doc: serde_json::Value = serde_json::from_slice(raw).map_err(|_| Error::Json)?;
        if let Some(node) = doc.get_mut("node").and_then(serde_json::Value::as_object_mut)
            && node.get("role").and_then(serde_json::Value::as_str) == Some("forwarder")
        {
            node.entry("forward").or_insert(serde_json::Value::Null);
        }
        Self::from_value(doc)
    }

    pub(crate) fn check_consistency(&self) -> Result<(), Error> {
        let Some(node) = &self.node else {
            return if self.users_in_force().is_empty() && self.generation == 0 {
                Ok(())
            } else {
                Err(Invalid("idle snapshot"))
            };
        };
        if self.generation == 0
            || noncanonical(&node.id)
            || (!node.role.is_empty() && !node.roles.is_empty())
            || node.has_role("exit_node") != node.inbound.is_some()
            || node.has_role("relay") != node.relay.is_some()
            || node.has_role("edge") != node.edge.is_some()
            || !node.has_role("forwarder") && (node.primary_forward().is_some() || !node.forwards.is_empty())
        {
            return Err(Invalid("node roles"));
        }
        let users = self.users_in_force();
        if !node.has_role("exit_node") && !users.is_empty() {
            return Err(Invalid("users without an exit node"));
        }
        if let Some(inbound) = &node.inbound {
            let protected = inbound.paused || !inbound.direct_blocked.is_empty();
            if (protected && !self.users.is_empty()) || (!protected && !self.protected_users.is_empty()) {
                return Err(Invalid("direct access policy"));
            }
            inbound.check(users)?;
            inbound.check_shared_port()?;
            if let Some(relay) = &node.relay {
                if users.iter().any(|u| u.uuid.eq_ignore_ascii_case(&relay.uuid)) {
                    return Err(Invalid("relay identity"));
                }
                if !relay.has_websocket()
                    && (inbound.transport.kind == "ws"
                        || inbound.port != relay.port
                        || inbound.target != relay.target
                        || inbound.server_names != relay.server_names
                        || inbound.short_ids != relay.short_ids)
                {
                    return Err(Invalid("shared REALITY listener"));
                }
            }
        }
        node.check_listeners()
    }
}

impl Inbound {
    fn check(&self, users: &[User]) -> Result<(), Error> {
        let passwords = self.profiles.iter().any(|p| p.transport.kind == "hysteria2");
        let mut ids = HashSet::new();
        let mut credentials = HashSet::new();
        for user in users {
            if noncanonical(&user.id)
                || !ids.insert(&user.id)
                || !credentials.insert(user.uuid.to_ascii_lowercase())
                || (passwords && user.password.is_empty())
                || (!user.password.is_empty() && !credentials.insert(user.password.clone()))
            {
                return Err(Invalid("device credentials"));
            }
        }
        let mut entrances = HashSet::new();
        if self.entries.iter().any(|e| {
            !entrances.insert(&e.node_id) || noncanonical(&e.node_id) || e.blocked.iter().any(|id| noncanonical(id))
        }) || self.direct_blocked.iter().any(|id| noncanonical(id))
        {
            return Err(Invalid("entrance policy"));
        }
        let mut lists = HashSet::new();
        let mut total = 0;
        for rule in &self.outbound.site_rules {
            lists.extend(&rule.lists);
            let count = rule.names.len() + rule.exact.len();
            total += count;
            if rule.devices.iter().flatten().any(|id| noncanonical(id)) {
                return Err(Invalid("site rule device id"));
            }
            if count > 20_000 || total > 50_000 || lists.len() > 8 {
                return Err(Invalid("site rule limits"));
            }
        }
        Ok(())
    }
}

/// A REALITY listener by what tells it from others on one port: the kind of
/// its transport, and the gRPC service or the path of XHTTP.
type Told<'a> = (&'a str, &'a str);

/// Whether a connection could be for both. gRPC goes first on a port: its two
/// methods are whole paths, which no app takes for a session of XHTTP.
fn overlap(a: Told<'_>, b: Told<'_>) -> bool {
    let below = |base: &str, path: &str| {
        let rest = path.strip_prefix(base.trim_end_matches('/'));
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    match (a, b) {
        (("tcp", _), ("tcp", _)) => true,
        (("grpc", a), ("grpc", b)) => a == b,
        (("xhttp", a), ("xhttp", b)) => below(a, b) || below(b, a),
        (("grpc", service), ("xhttp", path)) | (("xhttp", path), ("grpc", service)) => ["Tun", "TunMulti"]
            .iter()
            .any(|name| below(&format!("/{service}/{name}"), path)),
        _ => false,
    }
}

impl Inbound {
    /// The profiles that the port of the primary listener serves as well, if
    /// that is the HTTPS port. Only REALITY listeners share it.
    pub fn with_primary(&self) -> impl Iterator<Item = &Profile> {
        let reality = self.transport.kind != "ws";
        self.profiles
            .iter()
            .filter(move |p| reality && p.with_primary && !matches!(p.transport.kind.as_str(), "ws" | "hysteria2"))
    }

    /// Checked whatever the port is, and with a paused primary, which can come back.
    fn check_shared_port(&self) -> Result<(), Error> {
        let t = &self.transport;
        let mut taken: Vec<Told> = vec![(&t.kind, if t.kind == "grpc" { &t.service_name } else { &t.path })];
        for profile in self.with_primary() {
            let t = &profile.transport;
            let own: Told = (&t.kind, if t.kind == "grpc" { &t.service_name } else { &t.path });
            if taken.iter().any(|other| overlap(*other, own)) {
                return Err(Invalid("profiles on a shared port"));
            }
            taken.push(own);
        }
        Ok(())
    }
}

impl Relay {
    /// Whether a server in front of it ends TLS, and devices open a WebSocket.
    pub fn has_websocket(&self) -> bool {
        self.transport == "ws"
    }
}

impl WatchPorts {
    pub(crate) fn valid(&self) -> bool {
        (2..=63).contains(&self.to.saturating_sub(self.from))
    }
}

impl SnapshotNode {
    fn check_listeners(&self) -> Result<(), Error> {
        let mut ports = HashSet::new();
        let mut ids = HashSet::from(["primary"]);
        if let Some(r) = &self.relay {
            if r.watch.as_ref().is_some_and(|w| !w.valid()) || r.token.bytes().all(|b| b == b'A') {
                return Err(Invalid("relay watch or token"));
            }
            ports.insert(("tcp", r.port));
            ports.extend(r.watch.iter().flat_map(|w| w.from..=w.to).map(|p| ("udp", p)));
        }
        if let Some(inbound) = &self.inbound {
            // A relay shares its port with one listener of its own kind. With
            // REALITY that is the primary, which the snapshot has checked.
            let mut shared = self.relay.as_ref().filter(|r| r.has_websocket()).map(|r| r.port);
            let mut shares = |kind: &str, port| kind == "ws" && shared.take_if(|p| *p == port).is_some();
            if !shares(&inbound.transport.kind, inbound.port)
                && !ports.insert(("tcp", inbound.port))
                && self.relay.as_ref().is_some_and(Relay::has_websocket)
            {
                return Err(Invalid("relay port"));
            }
            for profile in &inbound.profiles {
                let proto = if profile.transport.kind == "hysteria2" {
                    "udp"
                } else {
                    "tcp"
                };
                if profile.id == "forward"
                    || !ids.insert(&profile.id)
                    || !shares(&profile.transport.kind, profile.port) && !ports.insert((proto, profile.port))
                {
                    return Err(Invalid("profile port or id"));
                }
            }
        }
        if let Some(f) = self.primary_forward() {
            if !ports.insert(("tcp", f.port)) {
                return Err(Invalid("forward port"));
            }
            ids.insert("forward");
        }
        if self.forwards.len() + usize::from(self.primary_forward().is_some()) > 16 {
            return Err(Invalid("forward count"));
        }
        for f in &self.forwards {
            if !ids.insert(&f.id) || !ports.insert((&f.network, f.port)) {
                return Err(Invalid("forward port or id"));
            }
        }
        self.check_forward_names()
    }

    /// A connection to the HTTPS port has one destination at most.
    fn check_forward_names(&self) -> Result<(), Error> {
        let mut taken = HashSet::new();
        if let Some(relay) = self.relay.as_ref().filter(|r| r.port == HTTPS) {
            taken.extend(&relay.server_names);
        }
        if let Some(inbound) = &self.inbound {
            let reality = |kind: &str, port| !matches!(kind, "ws" | "hysteria2") && port == HTTPS;
            if reality(&inbound.transport.kind, inbound.port)
                || inbound.profiles.iter().any(|p| reality(&p.transport.kind, p.port))
            {
                taken.extend(&inbound.server_names);
            }
        }
        let primary = self.primary_forward().map(|f| ("tcp", &f.server_names));
        let others = self.forwards.iter().map(|f| (f.network.as_str(), &f.server_names));
        for (network, names) in primary.into_iter().chain(others) {
            if !names.is_empty() && network != "tcp" || !names.iter().all(|name| taken.insert(name)) {
                return Err(Invalid("forward names"));
            }
        }
        Ok(())
    }
}
