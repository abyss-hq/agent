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
        })
        .chain(node.forwards.iter().cloned())
}

/// The relay on the primary listener.
pub(super) fn reality_relay(node: &SnapshotNode) -> Option<&Relay> {
    node.relay.as_ref().filter(|r| !r.has_websocket())
}

/// The relay with a listener of its own, as another server ends TLS for it.
pub(super) fn websocket_relay(node: &SnapshotNode) -> Option<&Relay> {
    node.relay.as_ref().filter(|r| r.has_websocket())
}

pub(super) fn primary(node: &SnapshotNode) -> bool {
    reality_relay(node).is_some() || node.inbound.as_ref().is_some_and(|i| !i.paused)
}

pub(super) fn needs_reality(node: &SnapshotNode) -> bool {
    node.has_role("exit_node") || reality_relay(node).is_some()
}

pub(super) fn uses_port(node: &SnapshotNode, port: u16, live: &super::Active) -> bool {
    if forwards(node).any(|f| f.network == "tcp" && f.port == port) {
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
            (reality_relay(node).is_none() && !i.paused && i.port == port)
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
fn same_settings(old: &Inbound, new: &Inbound, quic: bool) -> bool {
    let outbound = |i: &Inbound| Outbound {
        site_rules: Vec::new(),
        ..i.outbound.clone()
    };
    outbound(old) == outbound(new)
        && (quic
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
    same_relay(websocket_relay(old), websocket_relay(new))
}

pub(super) fn same_primary(old: &SnapshotNode, new: &SnapshotNode) -> bool {
    let same_inbound = match (&old.inbound, &new.inbound) {
        (Some(a), Some(b)) => a.port == b.port && a.transport == b.transport && same_settings(a, b, false),
        (a, b) => a.is_none() && b.is_none(),
    };
    primary(new) && same_inbound && same_relay(reality_relay(old), reality_relay(new))
}

pub(super) fn same_profile(old: &SnapshotNode, new: &SnapshotNode, p: &Profile) -> bool {
    old.inbound
        .as_ref()
        .zip(new.inbound.as_ref())
        .is_some_and(|(a, b)| a.profiles.contains(p) && same_settings(a, b, p.transport.kind == "hysteria2"))
}
