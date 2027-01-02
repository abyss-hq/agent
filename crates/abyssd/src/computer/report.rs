//! Public device status. Only data intended for the local status socket is
//! copied out of the authenticated map.
use super::{Client, DeviceMap, MTU, Runtime, VERSION, now};
use crate::expose::ExposeKind;
use abyss_device::{PeerInfo, RelayInfo};
use abyss_protocol::MapOmissions;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    time::{Duration, SystemTime},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const ZERO: &str = "0001-01-01T00:00:00Z";

fn timestamp(at: Option<u64>) -> String {
    at.and_then(|t| i64::try_from(t).ok())
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| ZERO.to_owned())
}

fn since(age: Option<Duration>) -> String {
    instant(age.and_then(|d| SystemTime::now().checked_sub(d)))
}

fn instant(at: Option<SystemTime>) -> String {
    at.and_then(|t| OffsetDateTime::from(t).format(&Rfc3339).ok())
        .unwrap_or_else(|| ZERO.to_owned())
}

fn direct_reason(peer: &PeerInfo) -> Option<String> {
    if peer.paths.iter().any(|m| m.id == 1 && m.blocked.is_some()) {
        return Some("probes pass, traffic does not".into());
    }
    match peer.direct.state {
        "asleep" => return Some("asleep".into()),
        "looking" | "calling" | "punching" => return Some("looking for a direct path".into()),
        _ => {}
    }
    let message = match peer.direct.reason {
        Some("udp-closed") => "UDP is closed here".into(),
        Some("peer-udp-closed") => format!("UDP is closed at {}", peer.name),
        Some("no-answer") => format!("{} does not answer", peer.name),
        Some("no-way") => "the routers did not let it through".into(),
        _ => format!(
            "direct path lost {} ago",
            crate::cli::span(peer.direct.lost?.as_secs() as i64)
        ),
    };
    Some(message)
}

// Map readers normally poll every three seconds. Allow a missed round
// without keeping a silent peer online indefinitely.
const REPLY_LIFETIME: Duration = Duration::from_secs(15);

/// The short status advertises a path only while it can carry traffic.
/// Details, including a temporary block, remain available for diagnostics.
pub fn peer_status(peer: &PeerInfo, relays: &[RelayInfo]) -> Value {
    let relay = peer
        .relay
        .as_ref()
        .and_then(|name| relays.iter().find(|r| &r.name == name));
    let id = match peer.path {
        "direct" => Some(1),
        "relay" => relay.map(|r| r.id),
        _ => None,
    };
    let active = peer.paths.iter().find(|m| Some(m.id) == id);
    let usable = !peer.degraded
        && active.is_some_and(|path| {
            // The first outbound packet can use a provisional route. A
            // local WELCOME does not prove that the peer is on that route.
            path.last_pong.is_some_and(|age| age < REPLY_LIFETIME)
                && path.down_reason.is_none()
                && path.blocked.is_none()
                && (path.id == 1 || relay.is_some_and(|r| r.entrance.is_some()))
        });
    let mut out = json!({
        "name":peer.name, "address":peer.address,
        "path":if usable {peer.path} else {""},
        "since":if usable {since(peer.age)} else {ZERO.to_owned()},
        "delay_ms":if usable {peer.delay.as_secs_f64()*1000.0} else {0.0},
    });
    if !usable {
        // Without a Relay only the direct path is left, so say how it goes.
        out["reason"] = if !relays.is_empty() {
            json!("no path")
        } else if let Some(reason) = direct_reason(peer) {
            json!(reason)
        } else {
            json!("no direct path and no relay in this network yet")
        };
    } else if let Some(relay) = relay {
        out["relay"] = json!(relay.name);
        if let Some(reason) = direct_reason(peer) {
            out["reason"] = json!(reason);
        }
    }
    if peer.degraded {
        out["degraded"] = json!(true);
        if let Some(age) = peer.traffic.last_rx {
            out["wg_rx_age_ms"] = json!(age.as_millis());
        }
        if let Some(age) = peer.peer_rx {
            out["peer_reported_rx_age_ms"] = json!(age.as_millis());
        }
        if let Some((remaining, reason)) = active.and_then(|m| m.blocked) {
            out["reason"] = json!("no selectable path");
            out["blocked_path"] = json!(relay.map_or_else(|| "direct".to_owned(), |r| format!("relay:{}", r.name)));
            out["block_reason"] = json!(reason);
            out["blocked_until"] = json!(timestamp(Some(now().saturating_add(remaining.as_secs()))));
        }
    }
    out
}

#[derive(Default)]
pub(super) struct Report {
    pub last_ok: Option<u64>,
    pub cache_error: Option<&'static str>,
    pub error: Option<String>,
    pub refused: Option<String>,
    pub unknown: bool,
    pub source: &'static str,
    pub issued: Option<u64>,
    pub expires: Option<u64>,
    omitted: MapOmissions,
    public_key: String,
    fingerprints: HashMap<String, String>,
}

impl Report {
    pub fn accepted(&mut self, source: &'static str, current: &DeviceMap, omitted: MapOmissions) {
        self.source = source;
        self.issued = Some(current.issued_at);
        self.expires = Some(current.expires_at);
        self.cache_error = None;
        self.refused = None;
        self.omitted = omitted;
        // Local status follows WireGuard's padded base64 for our own public
        // key. For peers the reference publishes only 4 bytes of SHA-256.
        self.public_key = URL_SAFE_NO_PAD
            .decode(&current.this.key)
            .map(|key| STANDARD.encode(key))
            .unwrap_or_default();
        self.fingerprints = current
            .peers
            .iter()
            .filter_map(|p| {
                let key = URL_SAFE_NO_PAD.decode(&p.key).ok()?;
                let digest = Sha256::digest(key);
                let short = u32::from_be_bytes(digest[..4].try_into().unwrap());
                Some((p.name.clone(), format!("{short:08x}")))
            })
            .collect();
    }

    pub async fn publish(&self, runtime: &Runtime, client: &Client) {
        let mut peers = vec![];
        let mut relays = vec![];
        let mut notes = vec![];
        let expired = self.expires.is_some_and(|t| t <= now());
        let mut panel = json!({
            "last_ok": timestamp(self.last_ok),
            "unknown": self.unknown,
            "clock_ahead_ms":client.ahead_ms(),
        });
        if let Some(error) = &self.error {
            panel["last_error"] = json!(error);
            notes.push(if self.unknown {
                "the panel does not know this computer; join again".to_owned()
            } else {
                format!("the panel does not answer as it should: {error}")
            });
        }
        if let Some(ms) = client.ahead_ms()
            && ms.unsigned_abs() > 120_000
        {
            let length = crate::cli::span(((ms.unsigned_abs() + 30_000) / 60_000 * 60) as i64);
            let direction = if ms > 0 { "ahead of" } else { "behind" };
            notes.push(format!("this clock is {length} {direction} the panel's"));
        }
        let mut map = json!({
            "source":self.source, "issued_at":timestamp(self.issued),
            "expires_at":timestamp(self.expires), "ended":expired, "left_out":self.omitted.count,
        });
        if let Some(reason) = &self.refused {
            map["refused"] = json!(reason);
            notes.push(format!("the panel's last map was refused: {reason}"));
        }
        if self.omitted.count != 0 {
            map["why_left_out"] = json!(self.omitted.reasons);
            let entries = if self.omitted.count == 1 {
                "entry of the map was"
            } else {
                "entries of the map were"
            };
            notes.push(format!("{} {entries} left out", self.omitted.count));
        }
        if expired {
            let age = crate::cli::span(now().saturating_sub(self.expires.unwrap_or_default()) as i64);
            notes.push(format!(
                "the map ended {age} ago: nobody is reached until the panel sends another"
            ));
        }
        if let Some(reason) = self.cache_error {
            notes.push(reason.to_owned());
        }
        if let Some(reason) = runtime.tunnel_error {
            map["error"] = json!(reason);
            notes.push(format!("there is no tunnel: {reason}"));
        }
        let mut mesh = Value::Null;
        let (mut name, mut address) = ("", "");
        if let Some(current) = &runtime.map {
            name = &current.this.name;
            address = &current.this.ipv4;
            if let Some(vpn) = &runtime.vpn
                && runtime.tun.is_some()
                && let Ok(own) = address.parse()
                && super::uplink::blocked(own).await
            {
                notes.push(format!(
                    "the VPN on {} blocks connections to the Mesh: allow them in its settings",
                    vpn.name
                ));
            }
            if let Some(handle) = runtime.handle()
                && let Ok(details) = handle.details().await
            {
                let router = &details.router;
                let name_of = |id: u8| {
                    if id == 1 {
                        "direct".to_owned()
                    } else {
                        current
                            .relays
                            .iter()
                            .find(|r| r.path == id)
                            .map_or_else(String::new, |r| format!("relay:{}", r.name))
                    }
                };
                let kind_of = |id: u8| match current.relays.iter().find(|r| r.path == id) {
                    _ if id == 1 => "direct",
                    Some(relay) if !relay.url.is_empty() => "websocket",
                    _ => "reality",
                };
                let events = details
                    .events
                    .iter()
                    .map(|(seq, name, e)| {
                        let mut event = json!({
                            "seq":seq,"time":since(Some(e.at.elapsed())),"peer":name,
                            "type":e.kind,"reason":e.reason,"path":name_of(e.id)
                        });
                        if let Some(from) = e.from {
                            event["from"] = json!(name_of(from));
                        }
                        if let Some(to) = e.to {
                            event["to"] = json!(name_of(to));
                        }
                        if let Some(delay) = e.detect {
                            event["detect_ms"] = json!(delay.as_millis());
                        }
                        event
                    })
                    .collect::<Vec<_>>();
                let mut lanes = Vec::new();
                let mut counters = Vec::new();
                for r in &details.relays {
                    let delay = if kind_of(r.id) == "websocket" {
                        r.delay.as_secs_f64() * 1000.0
                    } else if current.relays.len() == 1 {
                        router.rtt_ms
                    } else {
                        // WATCH describes one router observation. With several
                        // Relays we cannot attribute it to a particular one.
                        0.0
                    };
                    let lane_since = instant(r.since);
                    let mut lane = json!({
                        "name":name_of(r.id), "id":r.id,"kind":kind_of(r.id),"relay":r.name,
                        "state":r.state,
                        "since":lane_since,"primary":true,"connects":r.connects,"failures":r.failures,
                        "tx_frames":r.tx_frames,"rx_frames":r.rx_frames,
                        "tx_bytes":r.tx_bytes,"rx_bytes":r.rx_bytes,"drops":r.drops,
                        "extra":r.extra,
                    });
                    if let Some(error) = r.last_error {
                        lane["last_error"] = json!(error);
                    }
                    let mut value = json!({
                        "name":r.name,"connected":r.entrance.is_some(),
                        "since":lane_since,
                        "delay_ms":if r.entrance.is_some() { delay } else { 0.0 },
                    });
                    if let Some(index) = r.entrance {
                        value["entrance_index"] = json!(index);
                    } else if let Some(error) = r.last_error {
                        value["last_error"] = json!(error);
                    }
                    lanes.push(lane);
                    relays.push(value);
                }
                for p in details.peers {
                    let active = p
                        .relay
                        .as_ref()
                        .map_or_else(|| p.path.to_owned(), |r| format!("relay:{r}"));
                    peers.push(peer_status(&p, &details.relays));
                    let paths = p
                        .paths
                        .iter()
                        .map(|m| {
                            let mut info = json!({
                                "id":m.id,"name":name_of(m.id),"state":m.state,"selectable":m.selectable,
                                "kind":kind_of(m.id),
                                "probes_sent":m.probes_sent,"probes_lost":m.probes_lost,
                                "tx_packets":m.tx_packets,"rx_packets":m.rx_packets,"blocked_until":ZERO,
                                "srtt_ms":m.delay.as_secs_f64()*1000.0,"rttvar_ms":m.variance.as_secs_f64()*1000.0,
                                "cost_ms":m.cost.as_secs_f64()*1000.0,"up_since":since(m.up),
                                "last_pong_ago_ms":m.last_pong.map_or(-1, |age|age.as_millis() as i64),
                                "loss":m.loss,"min_up_ms":m.min_up.as_millis(),
                            });
                            if let Some(reason) = m.down_reason {
                                info["down_reason"] = json!(reason);
                            }
                            if let Some((duration, reason)) = m.blocked {
                                let until = timestamp(Some(now() + duration.as_secs()));
                                info["block_reason"] = json!(reason);
                                info["blocked_until"] = json!(until);
                            }
                            info
                        })
                        .collect::<Vec<_>>();
                    let mut direct = json!({
                        "state":p.direct.state,"lost_at":since(p.direct.lost),
                        "next_try":timestamp(p.direct.next_try.map(|d| now().saturating_add(d.as_secs()))),
                    });
                    if let Some(reason) = p.direct.reason {
                        direct["reason"] = json!(reason);
                    }
                    counters.push(json!({
                        "paths":paths,
                        "direct":direct, "switches":p.switches,
                        "name":p.name, "public_key":self.fingerprints.get(&p.name), "active_path":active,
                        "active_since":since(p.age),"degraded":p.degraded,
                        "last_handshake":since(p.traffic.last_handshake),
                        "wg_tx_bytes":p.traffic.sent,"wg_rx_bytes":p.traffic.received,
                        "wg_rx_age_ms":p.traffic.last_rx.map(|age|age.as_millis()),
                        "peer_reported_rx_age_ms":p.peer_rx.map_or(-1, |age|age.as_millis() as i64),
                    }));
                }
                let filter = details.filter;
                let bind = details.bind;
                mesh = json!({
                    "version":VERSION, "public_key":self.public_key, "started_at":since(Some(details.age)),
                    "tun":{"name":runtime.interface,"mtu":MTU,"addresses":[format!("{address}/10")]},
                    "router":{"udp":router.udp,"kind":router.kind,"mapped":router.mapped,
                              "rtt_ms":router.rtt_ms,"at":since(router.age)},
                    "lanes":lanes, "peers":counters,"events":events,
                    "filter":{"rules":filter.rules,"accepted":filter.accepted,"replies":filter.replies,
                              "dropped":filter.dropped,"conntrack":filter.conntrack},
                    "bind":{"unknown_src":bind.unknown_src, "lane_unknown":bind.lane_unknown,
                            "inbound_drops":bind.inbound_drops,"lane_drops":bind.lane_drops,
                            "probes_in":bind.probes_in,"probes_bad":bind.probes_bad,
                            "stripped_obf":bind.stripped_obf,"affinity_dup":bind.affinity_dup},
                });
            }
        }
        // Who may open a port is up to the rules, and the signed map has them.
        let exposed = runtime
            .status
            .exposed()
            .map_or_else(Vec::new, |exposed| exposed.services());
        let (until, problem) = runtime.status.exposed().map_or((None, None), |all| all.certificate());
        let exposed: Vec<_> = exposed
            .iter()
            .map(|service| {
                let peers = runtime.map.iter().flat_map(|map| &map.peers);
                let devices: Vec<_> = peers
                    .filter(|peer| crate::expose::allowed(&peer.accepts, service.port))
                    .map(|peer| &peer.name)
                    .collect();
                let mut one =
                    json!({"port":service.port,"kind":service.kind,"target":service.target,"devices":devices});
                if service.kind == ExposeKind::Https {
                    one["certificate"] = json!({"until":until,"problem":problem});
                }
                one
            })
            .collect();
        let names = runtime
            .system_dns
            .as_ref()
            .filter(|_| runtime.tun.is_some())
            .map(|system| {
                let names = runtime.names.borrow();
                json!({"suffix":names.suffix(), "certificates":names.certified().is_some(), "error":system.problem()})
            });
        runtime.status.set_info(json!({
            "name":name, "address":address, "panel":panel, "map":map,
            "notes":notes, "peers":peers,"relays":relays,"mesh":mesh,
            "names":names, "exposed":exposed,
        }));
    }
}
