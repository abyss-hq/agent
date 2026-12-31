use std::io;

use abyss_protocol::{Relay as Assignment, Report, ReportEdge, ReportRole, Snapshot, SnapshotNode, Traffic};
use abyss_relay::{Relay, Transport};
use abyss_wire::Key;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use uuid::Uuid;

use crate::active_hosts;

/// What the panel has assigned to this Worker, and what a report counts.
pub struct Machine {
    boot_id: String,
    seq: u64,
    from: u64,
    snapshot: Snapshot,
    relay: Option<Relay>,
    link_key: String,
    carried: Traffic,
}

fn active(snapshot: &Snapshot) -> Option<&SnapshotNode> {
    snapshot.node.as_ref().filter(|n| n.status != "disabled")
}

/// A relay with REALITY needs a port of its own, which a Worker has not.
fn assigned(snapshot: &Snapshot) -> Option<&Assignment> {
    active(snapshot)?.relay.as_ref().filter(|r| r.has_websocket())
}

fn decode(key: &str) -> io::Result<Key> {
    let bytes = URL_SAFE_NO_PAD.decode(key).ok();
    bytes
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "expected 32-byte key"))
}

impl Machine {
    pub fn new(now: u64) -> Self {
        Self {
            boot_id: Uuid::new_v4().to_string(),
            seq: 1,
            from: now,
            snapshot: Snapshot::default(),
            relay: None,
            link_key: String::new(),
            carried: Traffic::default(),
        }
    }

    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// Lanes outlive a change of the devices alone. `link` is the private key
    /// with which this node answers a registration.
    pub fn apply(&mut self, snapshot: Snapshot, link: Key) -> io::Result<()> {
        let node = |s: &Snapshot| s.node.as_ref().map(|n| n.id.clone());
        let same = |a: &Assignment, b: &Assignment| (&a.uuid, &a.token) == (&b.uuid, &b.token);
        let moved = node(&self.snapshot) != node(&snapshot);
        let kept = !moved
            && assigned(&self.snapshot)
                .zip(assigned(&snapshot))
                .is_some_and(|(old, new)| same(old, new));
        if !kept && let Some(old) = self.relay.take() {
            old.shutdown();
            self.carried += old.take_usage();
        }
        if moved {
            self.carried = Traffic::default();
        }
        self.link_key.clear();
        self.snapshot = snapshot;
        let Some(new) = assigned(&self.snapshot) else {
            return Ok(());
        };
        self.link_key = URL_SAFE_NO_PAD.encode(abyss_wire::public_key(link));
        let devices = new
            .devices
            .iter()
            .map(|device| decode(&device.key))
            .collect::<io::Result<Vec<_>>>()?;
        match &self.relay {
            Some(relay) => relay.set_devices(devices),
            None => self.relay = Some(Relay::new(Transport::WebSocket, link, decode(&new.token)?, devices)?),
        }
        Ok(())
    }

    /// The relay behind the path of a WebSocket.
    pub fn relay(&self, credential: Uuid) -> Option<Relay> {
        let ours = assigned(&self.snapshot)?.uuid.parse() == Ok(credential);
        self.relay.clone().filter(|_| ours)
    }

    fn listening(&self) -> bool {
        active(&self.snapshot).is_some_and(|node| {
            node.roles().iter().all(|role| match role.as_str() {
                "edge" => node.edge.is_some(),
                "relay" => self.relay.is_some(),
                _ => false,
            })
        })
    }

    /// The numbers since the last report. Cloudflare owns TLS. Do not invent
    /// expiry times for its certificates.
    pub fn report(&mut self, now: u64) -> Report {
        let mut relay = None;
        if self.snapshot.node.as_ref().is_some_and(|n| n.has_role("relay")) {
            let mut role = ReportRole {
                online: 0,
                traffic: std::mem::take(&mut self.carried),
            };
            if let Some(hub) = &self.relay {
                role.online = hub.online() as _;
                role.traffic += hub.take_usage();
            }
            relay = Some(role);
        }
        let mut report = Report {
            v: 1,
            version: concat!("abyss-cloudflare/", env!("CARGO_PKG_VERSION")).into(),
            boot_id: self.boot_id.clone(),
            seq: self.seq,
            from: self.from,
            to: now.max(self.from),
            node_id: self.snapshot.node.as_ref().map(|n| n.id.clone()),
            generation: self.snapshot.generation,
            roles: Some(["edge", "relay"].map(String::from).into()),
            by_role: Some(Default::default()),
            edge: active_hosts(&self.snapshot)
                .iter()
                .map(|host| ReportEdge {
                    host: host.clone(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        if let Some(role) = &relay {
            report.online = role.online;
            report.traffic = role.traffic;
        }
        report.by_role.get_or_insert_default().relay = relay;
        report.inbound.listening = self.listening();
        report.inbound.link_key.clone_from(&self.link_key);
        self.seq += 1;
        self.from = report.to;
        report
    }
}
