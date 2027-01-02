//! Names of the devices in the signed map. The agent answers for them itself,
//! at an address inside of the Mesh that no device gets. A name below the
//! suffix never leaves this computer, known or not.
use abyss_protocol::DeviceMap;
use std::{collections::HashMap, net::Ipv4Addr};

/// The panel gives no device an address in 100.100.100.0/24.
pub const SERVER: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 53);
/// Of a network whose panel does not choose one. ICANN keeps `internal` for
/// private use, so the internet never has such a name.
const SUFFIX: &str = "abyss.internal";
/// Seconds. A device can get another address or name with the next map.
const TTL: u32 = 60;

const A: u16 = 1;
const PTR: u16 = 12;
const OPT: [u8; 3] = [0, 0, 41];
const ANY: u16 = 255;
const INTERNET: u16 = 1;
const NO_SUCH_NAME: u8 = 3;

/// The first question of a query, in the wire format of RFC 1035.
pub(crate) struct Question {
    pub name: String,
    pub kind: u16,
    class: u16,
    end: usize,
}

impl Question {
    pub fn read(packet: &[u8]) -> Option<Self> {
        if packet.get(4..6)? != [0, 1] || packet[2] & 0x80 != 0 {
            return None;
        }
        let mut at = 12;
        let mut name = String::new();
        loop {
            let len = usize::from(*packet.get(at)?);
            at += 1;
            if len == 0 {
                break;
            }
            // A question has no earlier name to point to.
            if len > 63 || name.len() > 255 {
                return None;
            }
            let label = packet.get(at..at + len)?;
            if !name.is_empty() {
                name.push('.');
            }
            name.extend(label.iter().map(|b| char::from(b.to_ascii_lowercase())));
            at += len;
        }
        let [a, b, c, d] = *packet.get(at..)?.first_chunk::<4>()?;
        Some(Self {
            name,
            kind: u16::from_be_bytes([a, b]),
            class: u16::from_be_bytes([c, d]),
            end: at + 4,
        })
    }

    /// Answer without records: 0 for a name that has none of this kind, 2
    /// for a failure that the application should not wait for.
    pub fn empty(&self, packet: &[u8], code: u8) -> Option<Vec<u8>> {
        let mut out = packet.get(..self.end)?.to_vec();
        out[2] = 0x80 | (packet[2] & 0x79);
        out[3] = 0x80 | code;
        out[6..12].fill(0);
        Some(out)
    }

    /// The only answer there is, from who knows it best.
    fn answer(&self, packet: &[u8], code: u8, record: Option<(u16, Vec<u8>)>) -> Option<Vec<u8>> {
        const AUTHORITATIVE: u8 = 0x04;
        let mut out = self.empty(packet, code)?;
        out[2] |= AUTHORITATIVE;
        if let Some((kind, data)) = record {
            out[7] = 1;
            // The name of the question, which begins behind the header.
            out.extend([0xc0, 12]);
            out.extend(kind.to_be_bytes());
            out.extend(INTERNET.to_be_bytes());
            out.extend(TTL.to_be_bytes());
            out.extend(u16::try_from(data.len()).ok()?.to_be_bytes());
            out.extend(data);
        }
        // Without this record a resolver takes us for a server of the last
        // century, and asks again in the way of that time.
        if packet[10..12] == [0, 1] && packet[self.end..].starts_with(&OPT) {
            out[11] = 1;
            out.extend(OPT);
            out.extend([4, 208, 0, 0, 0, 0, 0, 0]);
        }
        Some(out)
    }
}

/// `1.0.64.100.in-addr.arpa`, if it is an address of the Mesh.
fn reverse(name: &str) -> Option<Ipv4Addr> {
    let text = name.strip_suffix(".in-addr.arpa")?;
    let [d, c, b, a] = text.parse::<Ipv4Addr>().ok()?.octets();
    matches!([a, b], [100, 64..=127]).then(|| Ipv4Addr::new(a, b, c, d))
}

fn labels(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.') {
        // The schema of the map keeps every label under 64 bytes.
        out.push(label.len() as u8);
        out.extend(label.bytes());
    }
    out.push(0);
    out
}

fn checksum(header: &[u8]) -> u16 {
    let (words, _) = header.as_chunks::<2>();
    let mut sum: u32 = words.iter().map(|word| u32::from(u16::from_be_bytes(*word))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Names {
    suffix: String,
    own: Option<Ipv4Addr>,
    /// The full name of this device, if a CA can certify it.
    certified: Option<String>,
    hosts: HashMap<String, Ipv4Addr>,
}

impl Names {
    pub fn new(map: &DeviceMap) -> Self {
        let own = (&map.this.name, &map.this.ipv4);
        let peers = map.peers.iter().map(|peer| (&peer.name, &peer.ipv4));
        let suffix = map.dns.as_ref().map_or(SUFFIX, |dns| &dns.suffix);
        Self {
            suffix: suffix.to_ascii_lowercase(),
            own: map.this.ipv4.parse().ok(),
            certified: (map.dns.as_ref())
                .filter(|dns| dns.certificates)
                .map(|dns| format!("{}.{}", map.this.name, dns.suffix).to_ascii_lowercase()),
            hosts: peers
                .chain([own])
                .filter_map(|(name, address)| Some((name.clone(), address.parse().ok()?)))
                .collect(),
        }
    }

    pub fn suffix(&self) -> &str {
        &self.suffix
    }

    /// The address of this device.
    pub fn own(&self) -> Option<Ipv4Addr> {
        self.own
    }

    /// The name that this device can get a certificate for.
    pub fn certified(&self) -> Option<&str> {
        self.certified.as_deref()
    }

    /// Whether this is a name of the device with the address, in full or
    /// without the suffix.
    pub fn is(&self, name: &str, address: Ipv4Addr) -> bool {
        let name = name.to_ascii_lowercase();
        let short = name.strip_suffix(&self.suffix).and_then(|name| name.strip_suffix('.'));
        self.hosts.get(short.unwrap_or(&name)) == Some(&address)
    }

    pub fn name_of(&self, address: Ipv4Addr) -> Option<&str> {
        let found = self.hosts.iter().find(|(_, known)| **known == address);
        found.map(|(name, _)| &**name)
    }

    /// None for a name that is not of this Mesh: somebody else knows it.
    pub fn answer(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if self.suffix.is_empty() {
            return None;
        }
        let question = Question::read(packet)?;
        let wants = |kind| question.class == INTERNET && [kind, ANY].contains(&question.kind);
        if let Some(address) = reverse(&question.name) {
            let Some(host) = self.name_of(address) else {
                return question.answer(packet, NO_SUCH_NAME, None);
            };
            let name = labels(&format!("{host}.{}", self.suffix));
            return question.answer(packet, 0, wants(PTR).then_some((PTR, name)));
        }
        let host = question.name.strip_suffix(&self.suffix)?;
        if host.is_empty() {
            return question.answer(packet, 0, None);
        }
        let host = host.strip_suffix('.')?;
        let Some(address) = self.hosts.get(host) else {
            return question.answer(packet, NO_SUCH_NAME, None);
        };
        // The Mesh has IPv4 alone. An application asks for both families, and
        // has to hear that the name exists.
        question.answer(packet, 0, wants(A).then(|| (A, address.octets().to_vec())))
    }

    /// The reply to an IPv4 packet with a query for `SERVER`. Every answer is
    /// short, so nobody has to ask for it over TCP.
    pub fn reply(&self, packet: &[u8]) -> Option<Vec<u8>> {
        const HEADERS: usize = 28;
        let start = usize::from(packet.first()? & 15) * 4;
        let whole = packet.len() >= start + 8 && start >= 20 && packet[0] >> 4 == 4;
        // No fragment, as the rest of it would be missing.
        if !whole || packet[9] != 17 || packet[6] & 0x3f != 0 || packet[7] != 0 || packet[16..20] != SERVER.octets() {
            return None;
        }
        let (ip, udp) = packet.split_at(start);
        let length = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
        if udp[2..4] != [0, 53] {
            return None;
        }
        let query = udp.get(8..length)?;
        let answer = match self.answer(query) {
            Some(answer) => answer,
            // Only names of the Mesh belong here. REFUSED sends the others on.
            None => Question::read(query)?.empty(query, 5)?,
        };
        let total = u16::try_from(HEADERS + answer.len()).ok()?;
        let mut out = Vec::with_capacity(total.into());
        out.extend([0x45, 0]);
        out.extend(total.to_be_bytes());
        out.extend([0, 0, 0x40, 0, 64, 17, 0, 0]);
        out.extend(SERVER.octets());
        out.extend(&ip[12..16]);
        let sum = checksum(&out);
        out[10..12].copy_from_slice(&sum.to_be_bytes());
        out.extend(&udp[2..4]);
        out.extend(&udp[..2]);
        out.extend((total - 20).to_be_bytes());
        // UDP over IPv4 may go without a checksum, and this never leaves the
        // computer.
        out.extend([0, 0]);
        out.extend(answer);
        Some(out)
    }
}
