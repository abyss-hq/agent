//! Authenticated path measurements and rendezvous messages. Their envelope
//! and lengths are fixed by docs/wire.md in the reference implementation.
use crate::{Key, get_addr, malformed, public_key, put_addr};
use blake2::{Blake2sMac256, digest::Mac};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use gcra::{GcraState, RateLimit};
use hkdf::Hkdf;
use rand::{Rng, TryRngCore, rngs::OsRng};
use sha2::Sha256;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const PUNCH: u8 = 1;
const SEEN: u8 = 2;
static NEXT_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Bound the CPU used to identify an unknown UDP sender. A single probe
/// may require checking a different session key for every candidate peer.
#[derive(Default)]
pub struct ProbeBudget(GcraState);

impl ProbeBudget {
    pub fn allow(&mut self, candidates: usize, now: Instant) -> bool {
        let Ok(cost @ 1..=50_000) = u32::try_from(candidates) else {
            return false;
        };
        let rate = RateLimit::new(50_000, Duration::from_millis(100));
        self.0.check_and_modify_at(&rate, now, cost).is_ok()
    }
}

pub struct Keys {
    tx: Direction,
    rx: Direction,
    epoch: u64,
    counter: u64,
}

struct Direction {
    tag: Zeroizing<Key>,
    aead: ChaCha20Poly1305,
}

impl Direction {
    fn new(bytes: &[u8]) -> Self {
        Self {
            tag: Zeroizing::new(bytes[..32].try_into().unwrap()),
            aead: ChaCha20Poly1305::new(bytes[32..].into()),
        }
    }
    fn tag(&self, nonce: &[u8]) -> [u8; 8] {
        let mut mac = <Blake2sMac256 as Mac>::new_from_slice(self.tag.as_ref()).expect("fixed tag key");
        mac.update(nonce);
        mac.finalize().into_bytes()[..8].try_into().unwrap()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub attempt: u64,
    pub answers: u64,
    pub at: u32,
    pub rtt_ms: u16,
    pub nat: u8,
    pub step: i8,
    pub addresses: Vec<(u8, SocketAddr)>,
}

impl Offer {
    fn valid(&self) -> bool {
        self.attempt != 0
            && self.nat <= 4
            && if self.nat == 3 {
                self.step != 0 && (-4..=4).contains(&self.step)
            } else {
                self.step == 0
            }
    }
    fn encode(&self, b: &mut Vec<u8>) -> io::Result<()> {
        if !self.valid() {
            return Err(malformed());
        }
        let start = b.len();
        b.extend(self.attempt.to_be_bytes());
        b.extend(self.answers.to_be_bytes());
        b.extend(self.at.to_be_bytes());
        b.extend(self.rtt_ms.to_be_bytes());
        b.extend([self.nat, self.step as u8, 0, 0]);
        for &(kind, addr) in &self.addresses {
            if !matches!(kind, 1 | 2 | 4 | 5) {
                return Err(malformed());
            }
            let ip = addr.ip().to_canonical();
            if b.len() - start + if ip.is_ipv4() { 7 } else { 19 } > 96 {
                continue;
            }
            match ip {
                IpAddr::V4(ip) => {
                    b.push(kind);
                    b.extend(ip.octets());
                }
                IpAddr::V6(ip) => {
                    b.push(kind | 0x80);
                    b.extend(ip.octets());
                }
            };
            b.extend(addr.port().to_be_bytes());
            b[start + 24] += 1;
        }
        Ok(())
    }
    fn decode(b: &[u8]) -> Option<Self> {
        b.get(..26)?;
        let mut offer = Self {
            attempt: u64::from_be_bytes(b[..8].try_into().ok()?),
            answers: u64::from_be_bytes(b[8..16].try_into().ok()?),
            at: u32::from_be_bytes(b[16..20].try_into().ok()?),
            rtt_ms: u16::from_be_bytes(b[20..22].try_into().ok()?),
            nat: b[22],
            step: b[23] as i8,
            addresses: vec![],
        };
        if !offer.valid() {
            return None;
        }
        let mut tail = &b[26..];
        for _ in 0..b[24] {
            let kind = *tail.first()?;
            if !matches!(kind & 0x7f, 1 | 2 | 4 | 5) {
                return None;
            }
            let addr = if kind & 0x80 == 0 {
                let ip = IpAddr::from(<[u8; 4]>::try_from(tail.get(1..5)?).ok()?);
                let port = u16::from_be_bytes(tail.get(5..7)?.try_into().ok()?);
                tail = &tail[7..];
                SocketAddr::new(ip, port)
            } else {
                let mut b = [0; 19];
                b[0] = 6;
                b[1..].copy_from_slice(tail.get(1..19)?);
                tail = &tail[19..];
                get_addr(&b)?
            };
            offer.addresses.push((kind & 0x7f, addr));
        }
        Some(offer)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Ping { attempt: Option<u64> },
    Pong { punch: bool, seen: Option<SocketAddr> },
    Call(Offer),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub kind: Kind,
    pub path: u8,
    pub seq: u32,
    pub sent_ns: i64,
    pub hold_us: u32,
    pub silence_ms: u32,
    pub k: u8,
}

impl Message {
    pub fn ping(path: u8, seq: u32, sent_ns: i64) -> Self {
        Self {
            kind: Kind::Ping { attempt: None },
            path,
            seq,
            sent_ns,
            hold_us: 0,
            silence_ms: u32::MAX,
            k: OsRng.unwrap_err().random_range(3..=9),
        }
    }
    fn parse(b: &[u8]) -> Option<Self> {
        b.get(..40)?;
        if b[0] != 1 {
            return None;
        }
        let flags = b[3];
        let tail = &b[40..];
        let kind = match b[1] {
            1 => Kind::Ping {
                attempt: if flags & PUNCH == 0 {
                    None
                } else {
                    tail.get(..19)?;
                    let attempt = u64::from_be_bytes(tail[..8].try_into().ok()?);
                    if attempt == 0 {
                        return None;
                    }
                    Some(attempt)
                },
            },
            2 => Kind::Pong {
                punch: flags & PUNCH != 0,
                seen: if flags & SEEN == 0 { None } else { Some(get_addr(tail)?) },
            },
            3 => Kind::Call(Offer::decode(tail)?),
            _ => return None,
        };
        Some(Self {
            kind,
            path: b[2],
            seq: u32::from_be_bytes(b[4..8].try_into().ok()?),
            sent_ns: i64::from_be_bytes(b[24..32].try_into().ok()?),
            hold_us: u32::from_be_bytes(b[32..36].try_into().ok()?),
            silence_ms: u32::from_be_bytes(b[36..40].try_into().ok()?),
            k: ((b.len() + 8) / 16) as u8,
        })
    }
    fn encode(&self, epoch: u64, counter: u64) -> io::Result<Vec<u8>> {
        let mut b = vec![1, 0, self.path, 0];
        b.extend(self.seq.to_be_bytes());
        b.extend(epoch.to_be_bytes());
        b.extend(counter.to_be_bytes());
        b.extend(self.sent_ns.to_be_bytes());
        b.extend(self.hold_us.to_be_bytes());
        b.extend(self.silence_ms.to_be_bytes());
        match &self.kind {
            Kind::Ping { attempt } => {
                b[1] = 1;
                if let Some(n) = attempt {
                    if *n == 0 {
                        return Err(malformed());
                    }
                    b[3] = PUNCH;
                    b.extend(n.to_be_bytes());
                    b.resize(59, 0);
                }
            }
            Kind::Pong { punch, seen } => {
                b[1] = 2;
                b[3] = u8::from(*punch);
                if let Some(addr) = seen {
                    b[3] |= SEEN;
                    b.extend(put_addr(*addr));
                }
            }
            Kind::Call(offer) => {
                b[1] = 3;
                offer.encode(&mut b)?;
            }
        }
        let k = usize::from(self.k.clamp(3, 9)).max((b.len() + 8).div_ceil(16));
        b.resize(k * 16 - 8, 0);
        Ok(b)
    }
}

impl Keys {
    pub fn new(private: Key, peer: Key) -> io::Result<Self> {
        let public = public_key(private);
        let dh = StaticSecret::from(private).diffie_hellman(&PublicKey::from(peer));
        if private == [0; 32] || peer == public || !dh.was_contributory() {
            return Err(malformed());
        }
        let mut out = Zeroizing::new([0u8; 128]);
        let hk = Hkdf::<Sha256>::new(Some(b"abyss-probe/v1"), dh.as_bytes());
        hk.expand_multi_info(&[&public.min(peer), &public.max(peer)], out.as_mut())
            .expect("fixed output length");
        let mut tx = Direction::new(&out[..64]);
        let mut rx = Direction::new(&out[64..]);
        if peer < public {
            std::mem::swap(&mut tx, &mut rx);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let prev = NEXT_EPOCH.update(Ordering::Relaxed, Ordering::Relaxed, |t| now.max(t + 1));
        Ok(Self {
            tx,
            rx,
            epoch: (now.max(prev + 1) << 16) | u64::from(OsRng.unwrap_err().random::<u16>()),
            counter: 0,
        })
    }
    pub fn seal(&mut self, s4: usize, message: &Message) -> io::Result<Vec<u8>> {
        if s4 > 128 {
            return Err(malformed());
        }
        self.counter = self.counter.checked_add(1).ok_or_else(malformed)?;
        let body = message.encode(self.epoch, self.counter)?;
        let mut packet = vec![0; s4 + 16];
        OsRng.unwrap_err().fill(&mut packet[..]);
        let head = &packet[s4..];
        let tag = self.tx.tag(&head[4..]);
        let aad = [&head[..4], &tag].concat();
        let encrypted = self
            .tx
            .aead
            .encrypt(head[4..].into(), Payload { msg: &body, aad: &aad })
            .map_err(|_| malformed())?;
        packet.extend(tag);
        packet.extend(encrypted);
        Ok(packet)
    }
    /// Ok(None) means this may be a WG packet. A tagged probe failing
    /// authentication or replay validation must be discarded instead.
    pub fn open(&self, s4: usize, packet: &[u8], window: &mut Window, now: Instant) -> io::Result<Option<Message>> {
        let Some(h) = packet
            .get(s4..)
            .filter(|h| (80..=176).contains(&h.len()) && h.len().is_multiple_of(16))
        else {
            return Ok(None);
        };
        let tag = self.rx.tag(&h[4..16]);
        if !bool::from(tag.ct_eq(&h[16..24])) {
            return Ok(None);
        }
        let aad = [&h[..4], &tag].concat();
        let sealed = Payload {
            msg: &h[24..],
            aad: &aad,
        };
        let b = self.rx.aead.decrypt(h[4..16].into(), sealed).map_err(|_| malformed())?;
        let msg = Message::parse(&b).ok_or_else(malformed)?;
        let epoch = u64::from_be_bytes(b[8..16].try_into().unwrap());
        let counter = u64::from_be_bytes(b[16..24].try_into().unwrap());
        if !window.accept(epoch, counter, now) {
            return Err(malformed());
        }
        Ok(Some(msg))
    }
}

#[derive(Default)]
pub struct Window {
    epoch: u64,
    top: u64,
    bitmap: [u64; 16],
    last: Option<Instant>,
}
impl Window {
    /// Sender generation from the most recent authenticated probe.
    pub fn epoch(&self) -> Option<u64> {
        self.last.map(|_| self.epoch)
    }

    fn accept(&mut self, epoch: u64, counter: u64, now: Instant) -> bool {
        if self.epoch != epoch || self.last.is_none() {
            if epoch < self.epoch
                && self
                    .last
                    .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(120))
            {
                return false;
            }
            self.epoch = epoch;
            self.top = counter;
            self.bitmap.fill(0);
        } else if counter > self.top {
            if counter - self.top >= 1024 {
                self.bitmap.fill(0);
            } else {
                for i in self.top + 1..=counter {
                    self.bitmap[((i % 1024) / 64) as usize] &= !(1 << (i % 64));
                }
            }
            self.top = counter;
        } else if self.top - counter >= 1024 {
            return false;
        }
        let word = &mut self.bitmap[((counter % 1024) / 64) as usize];
        let bit = 1 << (counter % 64);
        if *word & bit != 0 {
            return false;
        }
        *word |= bit;
        self.last = Some(now);
        true
    }
}
