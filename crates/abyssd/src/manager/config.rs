use abyss_protocol::{ForwardPath, Inbound, Outbound, Profile, Relay, SnapshotNode};
use abyss_proxy::Reality;
use std::collections::BTreeSet;

pub(super) fn forwards(node: &SnapshotNode) -> impl Iterator<Item = ForwardPath> + '_ {
    node.primary_forward()
        .into_iter()
        .map(|f| ForwardPath {
            id: "forward".into(),
            network: "tcp".into(),
            port: f.port,
            upstream: f.upstream.clone(),
            server_names: f.server_names.clone(),
        })
        .chain(node.forwards.iter().cloned())
}

/// The names that lead to a path on the HTTPS port. Those of an edge have
/// other links there.
pub(super) fn names_of<'a>(node: &'a SnapshotNode, path: &'a ForwardPath) -> impl Iterator<Item = &'a String> {
    let taken = |name: &&String| node.edge.iter().any(|edge| edge.hosts.contains(name));
    path.server_names.iter().filter(move |name| !taken(name))
}

/// Another list of names closes no connection of a path.
pub(super) fn same_path(a: &ForwardPath, b: &ForwardPath) -> bool {
    (&a.id, &a.network, a.port, &a.upstream) == (&b.id, &b.network, b.port, &b.upstream)
}

/// The relay on the primary listener.
pub(super) fn reality_relay(node: &SnapshotNode) -> Option<&Relay> {
    node.relay.as_ref().filter(|r| !r.has_websocket())
}

/// The relay behind a server that ends TLS for it.
pub(super) fn websocket_relay(node: &SnapshotNode) -> Option<&Relay> {
    node.relay.as_ref().filter(|r| r.has_websocket())
}

/// A listener of the exit node that has its port together with that relay.
pub(super) struct Guest<'a> {
    pub id: &'a str,
    pub path: &'a str,
    pub paused: bool,
}

pub(super) fn guest(node: &SnapshotNode) -> Option<Guest<'_>> {
    let port = websocket_relay(node)?.port;
    let inbound = node.inbound.as_ref()?;
    if inbound.transport.kind == "ws" && inbound.port == port {
        return Some(Guest {
            id: "primary",
            path: &inbound.transport.path,
            paused: inbound.paused,
        });
    }
    let mut profiles = inbound.profiles.iter();
    let profile = profiles.find(|p| p.transport.kind == "ws" && p.port == port)?;
    Some(Guest {
        id: &profile.id,
        path: &profile.transport.path,
        paused: false,
    })
}

/// Whether another listener than that of the relay over WebSocket has it.
pub(super) fn is_own(node: &SnapshotNode, id: &str) -> bool {
    guest(node).is_none_or(|g| g.id != id)
}

/// The profiles that the primary listener serves too, as it has the HTTPS port.
pub(super) fn shared(node: &SnapshotNode, https: u16) -> impl Iterator<Item = &Profile> {
    let inbound = node.inbound.iter().filter(move |i| i.port == https);
    inbound.flat_map(Inbound::with_primary)
}

/// Whether somebody is served there. A pause of the primary leaves its guests.
pub(super) fn primary(node: &SnapshotNode, https: u16) -> bool {
    reality_relay(node).is_some()
        || node.inbound.as_ref().is_some_and(|i| !i.paused) && is_own(node, "primary")
        || shared(node, https).next().is_some()
}

pub(super) fn needs_reality(node: &SnapshotNode) -> bool {
    node.has_role("exit_node") || reality_relay(node).is_some()
}

/// Whether anything but an edge needs the HTTPS port.
pub(super) fn uses_port(node: &SnapshotNode, port: u16, live: &super::Active) -> bool {
    if forwards(node).any(|f| f.network == "tcp" && (f.port == port || !f.server_names.is_empty())) {
        return true;
    }
    let relay = |r: &Relay| live.link.is_some() && r.port == port;
    if websocket_relay(node).is_some_and(relay) {
        return true;
    }
    if live.reality.is_none() {
        return false;
    }
    reality_relay(node).is_some_and(relay)
        || node.inbound.as_ref().is_some_and(|i| {
            (reality_relay(node).is_none() && i.port == port && (!i.paused || shared(node, port).next().is_some()))
                || i.profiles
                    .iter()
                    .any(|p| p.transport.kind != "hysteria2" && p.port == port)
        })
}

pub(super) fn names(node: &SnapshotNode, managed: bool) -> (BTreeSet<String>, BTreeSet<String>) {
    let hosts = node.edge.iter().flat_map(|e| e.hosts.iter().cloned()).collect();
    let certs = node
        .inbound
        .iter()
        .flat_map(|i| &i.profiles)
        .filter(|p| managed && p.transport.kind == "hysteria2" && !p.transport.server_name.is_empty())
        .map(|p| p.transport.server_name.clone())
        .collect();
    (hosts, certs)
}

pub(super) fn reality(node: &SnapshotNode, private: [u8; 32]) -> Option<Reality> {
    if let Some(i) = &node.inbound {
        return Some(Reality {
            private,
            short_ids: i.short_ids.clone(),
            names: i.server_names.clone(),
            target: i.target.clone(),
            max_time_diff_sec: i.max_time_diff_sec,
        });
    }
    reality_relay(node).map(|r| Reality {
        private,
        short_ids: r.short_ids.clone(),
        names: r.server_names.clone(),
        target: r.target.clone(),
        max_time_diff_sec: 0,
    })
}

// A single assignment's REALITY key is stable. Listeners retain their
// sessions on site rule, membership, entrance and pause changes.
fn same_settings(old: &Inbound, new: &Inbound, transport: &str) -> bool {
    let outbound = |i: &Inbound| Outbound {
        site_rules: Vec::new(),
        ..i.outbound.clone()
    };
    outbound(old) == outbound(new)
        && (matches!(transport, "hysteria2" | "ws")
            || old.server_names == new.server_names
                && old.short_ids == new.short_ids
                && old.target == new.target
                && old.max_time_diff_sec == new.max_time_diff_sec)
}

fn same_relay(old: Option<&Relay>, new: Option<&Relay>) -> bool {
    let settings = |r: &Relay| Relay {
        devices: Vec::new(),
        ..r.clone()
    };
    old.map(settings) == new.map(settings)
}

pub(super) fn same_websocket(old: &SnapshotNode, new: &SnapshotNode) -> bool {
    let settings = |node| guest(node).map(|g| (g.id, g.path));
    let same_guest = match (&old.inbound, &new.inbound) {
        (Some(a), Some(b)) if settings(new).is_some() => same_settings(a, b, "ws"),
        _ => true,
    };
    same_guest && settings(old) == settings(new) && same_relay(websocket_relay(old), websocket_relay(new))
}

pub(super) fn same_primary(old: &SnapshotNode, new: &SnapshotNode, https: u16) -> bool {
    let same_inbound = match (&old.inbound, &new.inbound) {
        (Some(a), Some(b)) => a.port == b.port && a.transport == b.transport && same_settings(a, b, &b.transport.kind),
        (a, b) => a.is_none() && b.is_none(),
    };
    primary(new, https) && same_inbound && same_relay(reality_relay(old), reality_relay(new))
}

/// Whether its own port goes on as it is. Sharing another one starts and ends
/// without an effect on the connections there.
pub(super) fn same_profile(old: &SnapshotNode, new: &SnapshotNode, p: &Profile) -> bool {
    let same = |old: &Profile| (&old.id, old.port, &old.transport) == (&p.id, p.port, &p.transport);
    old.inbound
        .as_ref()
        .zip(new.inbound.as_ref())
        .is_some_and(|(a, b)| a.profiles.iter().any(same) && same_settings(a, b, &p.transport.kind))
        && is_own(new, &p.id)
}
