//! The Noise registration on one stream to a relay.
//! One initiator state can finish *one* handshake. A relay keeps its replay
//! cache for the lifetime of its lane key, across connection replacements.
use crate::{Key, MAX_PAYLOAD, public_key};
use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use hkdf::Hkdf;
use rand::{Rng, TryRngCore, rngs::OsRng};
use sha2::Sha256;
use snow::{Builder, HandshakeState};
use std::collections::{BTreeMap, HashSet, VecDeque};
use zeroize::Zeroizing;

const PATTERN: &str = "Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s";
const CLOCK_SKEW: u64 = 120_000;
const CACHE_LIMIT: usize = 100_000;

#[derive(Debug, thiserror::Error)]
#[error("relay registration rejected")]
pub struct Rejected;

impl From<snow::Error> for Rejected {
    fn from(_: snow::Error) -> Self {
        Rejected
    }
}

/// What carries the stream. Both ends bind the handshake to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Reality = 2,
    WebSocket = 3,
}

impl Transport {
    pub fn name(self) -> &'static str {
        match self {
            Self::Reality => "reality",
            Self::WebSocket => "websocket",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Session {
    pub client: Key,
    pub lane: u8,
    pub keepalive: u8,
    pub max_payload: u16,
}

struct Secrets {
    transport: Transport,
    psk: Zeroizing<Key>,
    mask: Zeroizing<Key>,
}

impl Secrets {
    fn new(transport: Transport, token: Key, relay: &Key) -> Self {
        let hkdf = Hkdf::<Sha256>::new(Some(relay), &token);
        let mut psk = Zeroizing::new([0; 32]);
        let mut mask = Zeroizing::new([0; 32]);
        hkdf.expand(b"abyss/v1 psk", psk.as_mut()).expect("fixed output length");
        hkdf.expand(b"abyss/v1 mask", mask.as_mut())
            .expect("fixed output length");
        Self { transport, psk, mask }
    }
    fn cipher(&self, nonce: &[u8]) -> ChaCha20 {
        ChaCha20::new((&*self.mask).into(), nonce[..12].into())
    }
    fn handshake(&self, nonce: &[u8], private: &Key, relay: Option<&Key>) -> Result<HandshakeState, Rejected> {
        let prologue = [b"abyss-link/1\0".as_slice(), &[self.transport as u8], nonce].concat();
        let builder = Builder::new(PATTERN.parse()?)
            .local_private_key(private)?
            .psk(1, &self.psk)?
            .prologue(&prologue)?;
        match relay {
            Some(public) => Ok(builder.remote_public_key(public)?.build_initiator()?),
            None => Ok(builder.build_responder()?),
        }
    }
}

pub struct Pending {
    state: HandshakeState,
    cipher: ChaCha20,
    session: Session,
}

fn payload(time: i64) -> Vec<u8> {
    let mut payload = vec![0; 16 + OsRng.unwrap_err().random_range(0..=256)];
    payload[..8].copy_from_slice(&time.to_be_bytes());
    payload[8] = 1;
    OsRng.unwrap_err().fill(&mut payload[16..]);
    payload
}

pub fn begin(
    transport: Transport,
    private: Key,
    relay: Key,
    token: Key,
    lane: u8,
    now_unix_ms: i64,
) -> Result<(Pending, Vec<u8>), Rejected> {
    if lane == 0 || private == [0; 32] || relay == [0; 32] {
        return Err(Rejected);
    }
    let secrets = Secrets::new(transport, token, &relay);
    let mut hello = vec![0; 384];
    OsRng.unwrap_err().fill(&mut hello[..16]);
    let mut state = secrets.handshake(&hello[..16], &private, Some(&relay))?;
    let mut cipher = secrets.cipher(&hello[..16]);
    let mut data = payload(now_unix_ms);
    data[9] = transport as u8;
    data[10] = lane;
    let n = state.write_message(&data, &mut hello[16..])?;
    hello.truncate(16 + n);
    cipher.apply_keystream(&mut hello[16..48]);
    let session = Session {
        client: public_key(private),
        lane,
        keepalive: 0,
        max_payload: 0,
    };
    Ok((Pending { state, cipher, session }, hello))
}

impl Pending {
    pub fn finish(mut self, welcome: &[u8]) -> Result<Session, Rejected> {
        if !(64..=768).contains(&welcome.len()) {
            return Err(Rejected);
        }
        let mut msg = welcome.to_vec();
        self.cipher.apply_keystream(&mut msg[..32]);
        let mut data = [0; 768];
        let n = self.state.read_message(&msg, &mut data)?;
        let max_payload = u16::from_be_bytes([data[10], data[11]]);
        if n < 16
            || !self.state.is_handshake_finished()
            || data[8] != 1
            || data[9] == 0
            || !(1..=MAX_PAYLOAD as u16).contains(&max_payload)
        {
            return Err(Rejected);
        }
        Ok(Session {
            keepalive: data[9],
            max_payload,
            ..self.session
        })
    }
}

pub struct Server {
    private: Zeroizing<Key>,
    secrets: Secrets,
    start: i64,
    seen: HashSet<Key>,
    expiry: VecDeque<(i64, Key)>,
    rejected: BTreeMap<&'static str, u64>,
}

impl Server {
    pub fn new(transport: Transport, private: Key, token: Key, start_unix_ms: i64) -> Result<Self, Rejected> {
        if private == [0; 32] {
            return Err(Rejected);
        }
        Ok(Self {
            private: Zeroizing::new(private),
            secrets: Secrets::new(transport, token, &public_key(private)),
            start: start_unix_ms,
            seen: HashSet::new(),
            expiry: VecDeque::new(),
            rejected: [
                "length",
                "noise",
                "version",
                "skew",
                "before_start",
                "replay",
                "not_allowed",
                "cache_full",
            ]
            .into_iter()
            .map(|name| (name, 0))
            .collect(),
        })
    }

    /// Local counters only. A peer always receives the same opaque rejection.
    pub fn rejects(&self) -> BTreeMap<&'static str, u64> {
        self.rejected.clone()
    }

    fn reject(&mut self, reason: &'static str) -> Rejected {
        *self.rejected.entry(reason).or_default() += 1;
        Rejected
    }

    pub fn accept(
        &mut self,
        hello: &[u8],
        now_unix_ms: i64,
        allowed: impl FnOnce(&Key) -> bool,
    ) -> Result<(Session, Vec<u8>), Rejected> {
        if !(128..=768).contains(&hello.len()) {
            return Err(self.reject("length"));
        }
        let (nonce, first) = hello.split_at(16);
        let mut cipher = self.secrets.cipher(nonce);
        let mut msg = first.to_vec();
        cipher.apply_keystream(&mut msg[..32]);
        let mut state = self
            .secrets
            .handshake(nonce, &self.private, None)
            .map_err(|_| self.reject("noise"))?;
        let mut data = [0; 768];
        let n = state.read_message(&msg, &mut data).map_err(|_| self.reject("noise"))?;
        let client_time = i64::from_be_bytes(data[..8].try_into().unwrap());
        let client: Key = state
            .get_remote_static()
            .ok_or_else(|| self.reject("noise"))?
            .try_into()
            .map_err(|_| self.reject("noise"))?;
        if n < 16 {
            return Err(self.reject("noise"));
        }
        if data[8] != 1 || data[9] != self.secrets.transport as u8 || data[10] == 0 {
            return Err(self.reject("version"));
        }
        if client_time.abs_diff(now_unix_ms) > CLOCK_SKEW {
            return Err(self.reject("skew"));
        }
        if client_time < self.start {
            return Err(self.reject("before_start"));
        }
        if !allowed(&client) {
            return Err(self.reject("not_allowed"));
        }
        // Purge only expired registrations. Never displace a live key to
        // accommodate another registration, even when the cache is full.
        while self.expiry.front().is_some_and(|(t, _)| *t < now_unix_ms) {
            let (_, key) = self.expiry.pop_front().unwrap();
            self.seen.remove(&key);
        }
        let ephemeral = msg[..32].try_into().unwrap();
        if self.seen.contains(&ephemeral) {
            return Err(self.reject("replay"));
        }
        if self.seen.len() >= CACHE_LIMIT {
            return Err(self.reject("cache_full"));
        }
        self.seen.insert(ephemeral);
        self.expiry
            .push_back((now_unix_ms.saturating_add(2 * CLOCK_SKEW as i64), ephemeral));
        let session = Session {
            client,
            lane: data[10],
            keepalive: 5,
            max_payload: MAX_PAYLOAD as u16,
        };
        let mut response = payload(now_unix_ms);
        response[9] = session.keepalive;
        response[10..12].copy_from_slice(&session.max_payload.to_be_bytes());
        let mut welcome = vec![0; 320];
        let n = state
            .write_message(&response, &mut welcome)
            .map_err(|_| self.reject("error"))?;
        welcome.truncate(n);
        cipher.apply_keystream(&mut welcome[..32]);
        Ok((session, welcome))
    }
}
