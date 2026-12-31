use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use std::collections::HashSet;
use x25519_dalek::{EphemeralSecret, PublicKey};

use crate::{
    DeviceGone, DeviceMap, DeviceMapAWG, DeviceMapAnswer, DeviceMapPeer, DeviceMapRelay, Error, bytes32,
    schema::{valid_dns_name, valid_rule},
    snapshot::noncanonical,
};

#[derive(Clone)]
pub struct MapIdentity {
    pub signer: [u8; 32],
    pub network_id: String,
    pub device_id: String,
    pub public_key: [u8; 32],
}

#[derive(Debug)]
pub enum VerifiedMap {
    Active(Box<DeviceMap>),
    Gone(DeviceGone),
}

impl VerifiedMap {
    pub fn issued_at(&self) -> u64 {
        match self {
            Self::Active(m) => m.issued_at,
            Self::Gone(m) => m.issued_at,
        }
    }
}

const INVALID: Error = Error::Schema("DeviceMap");
const BAD_AWG: Error = Error::Invalid("AmneziaWG settings");

/// Diagnostics never quote entries, endpoints, keys or errors returned by the decoder.
#[derive(Default, Debug)]
pub struct MapOmissions {
    pub count: usize,
    pub reasons: Vec<String>,
}

impl MapOmissions {
    fn record(&mut self, count: usize, why: impl FnOnce() -> String) {
        self.count += count;
        if self.reasons.len() < 20 {
            self.reasons.push(why());
        }
    }

    fn surplus(&mut self, list: &str, count: usize, limit: usize) {
        if count > limit {
            self.record(count - limit, || format!("{list}: there are more than {limit}"));
        }
    }

    fn skip(&mut self, list: &str, index: usize, reason: &'static str) {
        self.record(1, || format!("{list}[{index}]: {reason}"));
    }
}

impl DeviceMapAnswer {
    /// Authenticate the exact bytes supplied by the panel before parsing its
    /// signed JSON. A revision is an opaque cursor, never evidence of freshness.
    fn authenticated(&self, identity: &MapIdentity) -> Result<Value, Error> {
        self.validate()?;
        if self.map.len() > 2 << 20 {
            return Err(INVALID);
        }
        let signer = VerifyingKey::from_bytes(&identity.signer).map_err(|_| Error::Signature)?;
        let sig = URL_SAFE_NO_PAD.decode(&self.signature).map_err(|_| Error::Signature)?;
        let signature = Signature::from_slice(&sig).map_err(|_| Error::Signature)?;
        let message = [b"abyss-map-v1\n".as_slice(), self.map.as_bytes()].concat();
        signer
            .verify_strict(&message, &signature)
            .map_err(|_| Error::Signature)?;
        let doc = crate::map_json::parse(self.map.as_bytes())?;
        if doc["v"] != 1
            || doc["issued_at"].as_u64().is_none_or(|t| t >= 1 << 53)
            || !(doc["gone"].is_null() || doc["gone"].is_boolean())
        {
            return Err(INVALID);
        }
        if doc["network"]["id"] != identity.network_id {
            return Err(Error::Network);
        }
        if doc["self"]["id"] != identity.device_id {
            return Err(Error::Device);
        }
        Ok(doc)
    }

    /// An expired cached map still establishes the lowest acceptable issue time.
    pub fn stored_issued_at(&self, identity: &MapIdentity) -> Result<u64, Error> {
        let doc = self.authenticated(identity)?;
        if doc["gone"] != true && doc["self"]["key"] != URL_SAFE_NO_PAD.encode(identity.public_key) {
            return Err(Error::Device);
        }
        doc["issued_at"].as_u64().filter(|n| *n < 1 << 53).ok_or(INVALID)
    }

    pub fn verify(&self, identity: &MapIdentity, now: u64, last_issued_at: u64) -> Result<VerifiedMap, Error> {
        self.verify_with_omissions(identity, now, last_issued_at)
            .map(|(map, _)| map)
    }

    pub fn verify_with_omissions(
        &self,
        identity: &MapIdentity,
        now: u64,
        last_issued_at: u64,
    ) -> Result<(VerifiedMap, MapOmissions), Error> {
        let mut doc = self.authenticated(identity)?;
        let mut omissions = MapOmissions::default();
        let issued_at = doc["issued_at"].as_u64().ok_or(INVALID)?;
        if issued_at > now.saturating_add(600) {
            return Err(Error::Ahead);
        }
        if issued_at < last_issued_at {
            return Err(Error::Older);
        }
        if doc["gone"] == true {
            return Ok((VerifiedMap::Gone(DeviceGone::from_value(doc)?), omissions));
        }
        let my_key = URL_SAFE_NO_PAD.encode(identity.public_key);
        if doc["self"]["key"] != my_key {
            return Err(Error::Device);
        }
        let expires_at = doc["expires_at"].as_u64().ok_or(INVALID)?;
        if expires_at <= now || expires_at <= issued_at {
            return Err(Error::Expired);
        }
        if expires_at - issued_at > 30 * 86_400 {
            return Err(Error::TooLong);
        }

        // A malformed peer must not prevent a revocation elsewhere in the map.
        let relays = take_list(&mut doc, "relays")?;
        let peers = take_list(&mut doc, "peers")?;
        if let Some(awg) = doc["awg"].as_object_mut() {
            for k in ["i2", "i3", "i4", "i5"] {
                if awg.get(k).is_some_and(|v| v.is_null() || v == "") {
                    awg.remove(k);
                }
            }
        }
        let mut map = DeviceMap::from_value(doc)?;
        map.awg.check()?;
        let mut keys = HashSet::from([my_key]);
        omissions.surplus("relays", relays.len(), 8);
        for (i, mut raw) in relays.into_iter().take(8).enumerate() {
            // The device reader accepts dotted IPv4-mapped IPv6 addresses.
            // Compare all lower-case IP spellings by address.
            if let Some(entries) = raw.get_mut("entrances").and_then(Value::as_array_mut) {
                for entry in entries.iter_mut().take(64) {
                    if let Some(address) = entry["address"].as_str()
                        && !address.bytes().any(|b| b.is_ascii_uppercase())
                        && let Ok(ip) = address.parse::<std::net::IpAddr>()
                    {
                        entry["address"] = Value::String(ip.to_canonical().to_string());
                    }
                }
            }
            let Ok(mut relay) = DeviceMapRelay::from_value(raw) else {
                omissions.skip("relays", i, "it has another form");
                continue;
            };
            if relay.watch.as_ref().is_some_and(|w| !w.valid()) {
                omissions.skip("relays", i, "its watch ports are out of range");
                continue;
            }
            let reality = relay.reality.as_ref();
            if reality.is_none() && relay.websocket().is_none() {
                omissions.skip("relays", i, "its url is not usable");
                continue;
            }
            if noncanonical(&relay.id) || reality.is_some_and(|r| noncanonical(&r.uuid)) {
                omissions.skip("relays", i, "its id or uuid has another form");
                continue;
            }
            if !usable_key(&relay.key) || reality.is_some_and(|r| !usable_key(&r.public_key)) {
                omissions.skip("relays", i, "its key is not usable");
                continue;
            }
            let same = |r: &DeviceMapRelay| r.id == relay.id || r.name == relay.name || r.path == relay.path;
            // The key comes last: a refused relay must not reserve it.
            if map.relays.iter().any(same) || !keys.insert(relay.key.clone()) {
                omissions.skip(
                    "relays",
                    i,
                    "its key is taken, or another relay has its id, name or path",
                );
                continue;
            }
            let mut seen: HashSet<_> = reality.map(|r| (r.address.clone(), r.port)).into_iter().collect();
            relay.entrances.retain(|e| seen.insert((e.address.clone(), e.port)));
            map.relays.push(relay);
        }

        let mut ids = HashSet::from([map.this.id.clone()]);
        let mut names = HashSet::from([map.this.name.clone()]);
        let mut addrs = HashSet::from([map.this.ipv4.clone()]);
        omissions.surplus("peers", peers.len(), 999);
        for (i, raw) in peers.into_iter().take(999).enumerate() {
            let Some(peer) = read_peer(raw) else {
                omissions.skip("peers", i, "it has another form");
                continue;
            };
            if noncanonical(&peer.id) {
                omissions.skip("peers", i, "its id or name has another form");
                continue;
            }
            if !usable_key(&peer.key) {
                omissions.skip("peers", i, "its key is not usable");
                continue;
            }
            if keys.contains(&peer.key)
                || ids.contains(&peer.id)
                || names.contains(&peer.name)
                || addrs.contains(&peer.ipv4)
            {
                omissions.skip(
                    "peers",
                    i,
                    "its key is taken, or another device has its id, name or address",
                );
                continue;
            }
            keys.insert(peer.key.clone());
            ids.insert(peer.id.clone());
            names.insert(peer.name.clone());
            addrs.insert(peer.ipv4.clone());
            map.peers.push(peer);
        }
        Ok((VerifiedMap::Active(Box::new(map)), omissions))
    }
}

impl DeviceMapRelay {
    /// The host, the port and the path of a relay that is reached over WebSocket.
    pub fn websocket(&self) -> Option<(&str, u16, &str)> {
        let rest = self.url.strip_prefix("wss://")?;
        let (authority, path) = rest.split_at(rest.find('/')?);
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, port.parse().ok().filter(|&port| port != 0)?),
            None => (authority, 443),
        };
        valid_dns_name(host).then_some((host, port, path))
    }
}

fn take_list(doc: &mut Value, name: &str) -> Result<Vec<Value>, Error> {
    let list = doc.get_mut(name).and_then(Value::as_array_mut).ok_or(INVALID)?;
    Ok(std::mem::take(list))
}

fn usable_key(encoded: &str) -> bool {
    bytes32(encoded).is_ok_and(|key| {
        key[31] & 0x80 == 0
            && EphemeralSecret::random()
                .diffie_hellman(&PublicKey::from(key))
                .was_contributory()
    })
}

fn read_peer(mut raw: Value) -> Option<DeviceMapPeer> {
    let accepts = raw.get_mut("accepts")?.as_array_mut()?;
    if accepts.len() > 256 || !accepts.iter().all(Value::is_string) {
        return None;
    }
    let mut seen = HashSet::new();
    accepts.retain(|rule| {
        rule.as_str()
            .is_some_and(|s| valid_rule(s) && seen.insert(s.to_owned()))
    });
    DeviceMapPeer::from_value(raw).ok()
}

impl DeviceMapAWG {
    /// Checks that involve multiple fields, after JSON Schema checked bounds.
    fn check(&self) -> Result<(), Error> {
        if self.jmin > self.jmax || self.header_protection_key.bytes().all(|b| b == b'0') {
            return Err(BAD_AWG);
        }
        let mut seen = vec![(1, 4)];
        for spec in [&self.h1, &self.h2, &self.h3, &self.h4] {
            let (min, max) = spec.split_once('-').ok_or(BAD_AWG)?;
            let lo = min.parse::<u32>().map_err(|_| BAD_AWG)?;
            let hi = max.parse::<u32>().map_err(|_| BAD_AWG)?;
            if hi < lo || seen.iter().any(|&(start, end)| lo <= end && hi >= start) {
                return Err(BAD_AWG);
            }
            seen.push((lo, hi));
        }
        let lengths = [self.s1 + 148, self.s2 + 92, self.s3 + 64];
        for (i, &len) in lengths.iter().enumerate() {
            if lengths[..i].contains(&len) || (len - self.s4 - 32).is_multiple_of(16) {
                return Err(BAD_AWG);
            }
        }
        for packet in [&self.i1, &self.i2, &self.i3, &self.i4, &self.i5] {
            let mut len = 0;
            for field in packet.split_terminator('>') {
                let (_, size) = field.split_once(' ').ok_or(BAD_AWG)?;
                len += size.parse::<usize>().map_err(|_| BAD_AWG)?;
                if len > 1280 {
                    return Err(BAD_AWG);
                }
            }
        }
        Ok(())
    }
}
