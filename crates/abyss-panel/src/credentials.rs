use crate::{Error, HttpPolicy};
use abyss_core::{StateDir, now};
use abyss_protocol::{DeviceEnrolled, DeviceMapAnswer, MapIdentity, VerifiedMap};
use serde::{Deserialize, Serialize};
use serde_encoded_bytes::{ArrayLike, Base64Url};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

const CREDENTIALS: &str = "credentials.json";
const KEY: &str = "wireguard.json";
const MAP: &str = "map.json";

pub(crate) fn valid_id(id: &str) -> bool {
    Uuid::parse_str(id).is_ok_and(|parsed| parsed.to_string() == id)
}

pub(crate) fn valid_secret(s: &str) -> bool {
    s.len() == 43 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn valid_bearer(bearer: &str, kind: &str, id: &str) -> bool {
    valid_id(id)
        && bearer
            .strip_prefix(&format!("abyss-{kind}1-{id}-"))
            .is_some_and(valid_secret)
}

fn valid_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn digest(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}

type KeyBytes = ArrayLike<Base64Url>;

fn bytes32(s: &str) -> Result<[u8; 32], Error> {
    abyss_protocol::bytes32(s).map_err(|_| Error::Credentials)
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    let mut body = serde_json::to_vec(value).map_err(|_| Error::Credentials)?;
    body.push(b'\n');
    Ok(body)
}

fn read<T: serde::de::DeserializeOwned>(state: &StateDir, name: &str) -> Result<T, Error> {
    let body = state.read(name)?.ok_or(Error::Credentials)?;
    serde_json::from_slice(&body).map_err(|_| Error::Credentials)
}

/// Ordinary joins are strict, including installer retries and daemon startup.
/// Only a user supplying a panel URL or join key can request recovery.
#[derive(Clone, Copy)]
pub struct JoinState<'a> {
    pub(crate) dir: &'a StateDir,
    recover: bool,
}

impl<'a> From<&'a StateDir> for JoinState<'a> {
    fn from(dir: &'a StateDir) -> Self {
        Self { dir, recover: false }
    }
}

impl<'a> JoinState<'a> {
    pub fn explicit(dir: &'a StateDir) -> Self {
        Self { dir, recover: true }
    }

    /// Corrupt JSON alone cannot identify the owner. Only private regular
    /// files of one role are evidence. An unreadable entry is never absent.
    fn prior_role(&self, damaged: bool) -> Result<Option<bool>, Error> {
        // Opening with StateDir's normal checks is enough. Avoid reading an
        // entire map or snapshot under the lock merely to test its presence.
        let present = |name| match self.dir.modified(name) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Error::State(e)),
        };
        // A first attempt writes its key before approval. Without credentials
        // or a map that key alone does not mean the computer ever joined.
        let key = present(KEY)?;
        let device = present(MAP)? || (damaged && key);
        let mut machine = false;
        for name in ["snapshot.json", "reality.key", "link.key", "certificate.json"] {
            machine |= present(name)?;
        }
        if device && machine {
            return Err(Error::Credentials);
        }
        Ok((device || machine).then_some(device))
    }

    // Called under the state lock before obtaining a grant and again before
    // committing it. Bind the grant to the exact credentials we started with.
    fn inspect(&self, device: bool) -> Result<Option<[u8; 32]>, Error> {
        let body = self.dir.read(CREDENTIALS)?;
        let Some(body) = body else {
            if self.prior_role(false)?.is_some_and(|role| role != device) {
                return Err(Error::WrongRole);
            }
            return Ok(None);
        };
        let declared = match serde_json::from_slice::<serde_json::Value>(&body) {
            Ok(c) => match (c.get("device_id"), c.get("machine_id")) {
                (Some(id), None) if id.is_string() => Some(true),
                (None, Some(id)) if id.is_string() => Some(false),
                (None, None) if self.recover => None,
                _ => return Err(Error::Credentials),
            },
            Err(_) if self.recover => None,
            Err(_) => return Err(Error::Credentials),
        };
        let prior = if self.recover {
            self.prior_role(declared.is_none())?
        } else {
            None
        };
        if declared.is_none() && prior.is_none() {
            return Err(Error::Credentials);
        }
        if declared.is_some_and(|role| role != device) || prior.is_some_and(|role| role != device) {
            return Err(Error::WrongRole);
        }
        if !self.recover {
            if device {
                DeviceCredentials::load(self.dir)?;
            } else {
                Credentials::load(self.dir)?;
            }
        }
        Ok(Some(Sha256::digest(body).into()))
    }

    pub(crate) fn machine(&self) -> Result<Option<[u8; 32]>, Error> {
        let _lock = self.dir.lock()?;
        self.inspect(false)
    }
}

/// Same state file format as the original daemon. Never implement Debug on a
/// credential, since it is also a bearer and a hash of a secret enrollment.
#[derive(Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub url: String,
    pub machine_id: String,
    pub bearer: String,
    token_sha256: String,
}

impl Credentials {
    fn check(&self) -> Result<(), Error> {
        if valid_digest(&self.token_sha256) && valid_bearer(&self.bearer, "mk", &self.machine_id) {
            Ok(())
        } else {
            Err(Error::Credentials)
        }
    }

    pub fn load(state: &StateDir) -> Result<Self, Error> {
        let mut c: Self = read(state, CREDENTIALS)?;
        c.check()?;
        // A private HTTP address can be present in lab state. The client
        // independently enforces the active configuration before any request.
        c.url = HttpPolicy::Private.normalize(&c.url)?;
        Ok(c)
    }

    pub fn joined_by(&self, token: &str) -> bool {
        self.token_sha256 == digest(token)
    }

    pub fn same_identity(&self, other: &Self) -> bool {
        self.url == other.url && self.machine_id == other.machine_id
    }

    pub(crate) fn store(
        join: JoinState<'_>,
        previous: Option<[u8; 32]>,
        base: &str,
        token: &str,
        machine_id: String,
        bearer: String,
    ) -> Result<Self, Error> {
        let c = Self {
            url: base.into(),
            machine_id,
            bearer,
            token_sha256: digest(token),
        };
        c.check()?;
        let state = join.dir;
        let _lock = state.lock()?;
        if join.inspect(false)? != previous {
            return Err(Error::Changed);
        }
        if !Self::load(state).is_ok_and(|old| c.same_identity(&old)) {
            Self::remove_node(state)?;
        }
        state.write(CREDENTIALS, &encode(&c)?)?;
        Ok(c)
    }

    /// Do not let a stale response remove a later installation.
    pub fn forget(&self, state: &StateDir) -> Result<(), Error> {
        let _lock = state.lock()?;
        let current = Self::load(state)?;
        if !self.same_identity(&current) || self.bearer != current.bearer {
            return Err(Error::Changed);
        }
        Self::remove_node(state)?;
        state.remove(CREDENTIALS)?;
        Ok(())
    }

    fn remove_node(state: &StateDir) -> Result<(), Error> {
        state.remove("snapshot.json")?;
        state.remove_node_data()?;
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceCredentials {
    pub url: String,
    pub device_id: String,
    pub network_id: String,
    pub bearer: String,
    pub signer: String,
    token_sha256: String,
}

impl DeviceCredentials {
    fn check(&self) -> Result<(), Error> {
        if !valid_digest(&self.token_sha256)
            || !valid_id(&self.network_id)
            || !valid_bearer(&self.bearer, "dk", &self.device_id)
            || bytes32(&self.signer)? == [0; 32]
        {
            return Err(Error::Credentials);
        }
        Ok(())
    }

    pub fn load(state: &StateDir) -> Result<Self, Error> {
        let mut c: Self = read(state, CREDENTIALS)?;
        c.check()?;
        // A private HTTP address can be present in lab state. The client
        // independently enforces the active configuration before any request.
        c.url = HttpPolicy::Private.normalize(&c.url)?;
        Ok(c)
    }

    pub fn joined_by(&self, token: &str) -> bool {
        self.token_sha256 == digest(token)
    }

    pub fn identity(&self, key: &Wireguard) -> Result<MapIdentity, Error> {
        Ok(MapIdentity {
            public_key: key.public_key(),
            signer: bytes32(&self.signer)?,
            device_id: self.device_id.clone(),
            network_id: self.network_id.clone(),
        })
    }

    pub fn same_identity(&self, other: &Self) -> bool {
        self.url == other.url
            && self.network_id == other.network_id
            && self.device_id == other.device_id
            && self.signer == other.signer
    }

    /// A network removal is a signed map, never an HTTP status or a timeout.
    pub fn removed(&self, state: &StateDir) -> bool {
        let Ok(Some(map)) = current_map(state) else {
            return false;
        };
        let Ok(signer) = bytes32(&self.signer) else {
            return false;
        };
        let id = MapIdentity {
            signer,
            network_id: self.network_id.clone(),
            device_id: self.device_id.clone(),
            public_key: [0; 32],
        };
        // A clock reset must not resurrect an identity that was already
        // removed. This is a previously accepted, signed answer on disk.
        let Ok(issued) = map.stored_issued_at(&id) else {
            return false;
        };
        matches!(map.verify(&id, issued, issued), Ok(VerifiedMap::Gone(_)))
    }

    /// A concurrently completed join takes precedence over a late poll.
    /// Call only for a response accepted by DeviceMapAnswer::verify.
    pub fn save_map(&self, state: &StateDir, answer: &DeviceMapAnswer) -> Result<(), Error> {
        let _lock = state.lock()?;
        if !self.same_identity(&Self::load(state)?) {
            return Err(Error::Changed);
        }
        let key = Wireguard::load(state)?;
        let identity = self.identity(&key)?;
        let current = match current_map(state) {
            // A truncated or malformed cache has no authenticated issue
            // time. Allow a fresh signed response to repair it.
            Err(Error::Protocol(_)) => None,
            other => other?,
        };
        let floor = current
            .and_then(|m| m.stored_issued_at(&identity).ok())
            .unwrap_or_default();
        answer.verify(&identity, now(), floor)?;
        if let Err(error) = state.write(MAP, &answer.encode()?) {
            // A restart must not fall back to an older list of grants.
            let _ = state.remove(MAP);
            return Err(error.into());
        }
        Ok(())
    }

    pub(crate) fn store(
        join: JoinState<'_>,
        base: &str,
        token: &str,
        enrolled: DeviceEnrolled,
        pending: PreparedKey,
    ) -> Result<Self, Error> {
        let c = Self {
            url: base.into(),
            device_id: enrolled.device_id,
            bearer: enrolled.access_token,
            network_id: enrolled.network.id,
            signer: enrolled.signer,
            token_sha256: digest(token),
        };
        c.check()?;
        let state = join.dir;
        let _lock = state.lock()?;
        if join.inspect(true)? != pending.previous {
            return Err(Error::Changed);
        }
        // Never overwrite a key restored while approval was pending. A
        // replacement for an existing key still requires signed removal.
        let old = Self::load(state).ok();
        let removed = old.as_ref().is_some_and(|old| old.removed(state));
        if key_digest(state)? != pending.key_digest || removed != pending.removed {
            return Err(Error::Changed);
        }
        let fresh = pending.removed || pending.key_digest.is_none();
        if fresh || !old.is_some_and(|old| c.same_identity(&old)) {
            state.remove(MAP)?;
        }
        if fresh {
            pending.key.write(state)?;
        }
        state.write(CREDENTIALS, &encode(&c)?)?;
        Ok(c)
    }
}

fn current_map(state: &StateDir) -> Result<Option<DeviceMapAnswer>, Error> {
    Ok(state.read(MAP)?.as_deref().map(DeviceMapAnswer::decode).transpose()?)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Wireguard {
    #[serde(with = "KeyBytes")]
    pub private_key: [u8; 32],
    pub listen_port: u16,
}

pub(crate) struct PreparedKey {
    pub key: Wireguard,
    previous: Option<[u8; 32]>,
    key_digest: Option<[u8; 32]>,
    removed: bool,
}

fn key_digest(state: &StateDir) -> Result<Option<[u8; 32]>, Error> {
    Ok(state.read(KEY)?.map(|body| Sha256::digest(body).into()))
}

impl Wireguard {
    pub fn public_key(&self) -> [u8; 32] {
        x25519(self.private_key, X25519_BASEPOINT_BYTES)
    }

    pub fn load(state: &StateDir) -> Result<Self, Error> {
        let key: Self = read(state, KEY)?;
        if key.private_key == [0; 32] || key.listen_port == 0 {
            return Err(Error::Credentials);
        }
        Ok(key)
    }

    fn write(&self, state: &StateDir) -> Result<(), Error> {
        state.write(KEY, &encode(self)?)?;
        Ok(())
    }

    /// Only a first join writes a key before approval. For recovery keep the
    /// fresh key in memory until the panel accepts the new computer.
    pub(crate) fn prepare(join: JoinState<'_>) -> Result<PreparedKey, Error> {
        Self::prepare_key(join, true)
    }

    // Before the owner has been chosen a machine may still be the answer.
    // Keep an uncommitted key in memory. Only the personal grant will save it.
    pub(crate) fn for_choice(join: JoinState<'_>) -> Result<PreparedKey, Error> {
        Self::prepare_key(join, false)
    }

    fn prepare_key(join: JoinState<'_>, persist: bool) -> Result<PreparedKey, Error> {
        let state = join.dir;
        let _lock = state.lock()?;
        let previous = join.inspect(true)?;
        let removed = DeviceCredentials::load(state).is_ok_and(|old| old.removed(state));
        let existing = key_digest(state)?;
        if !removed {
            if existing.is_some() {
                return Ok(PreparedKey {
                    key: Self::load(state)?,
                    previous,
                    key_digest: existing,
                    removed,
                });
            }
            if previous.is_some() && !join.recover {
                return Err(Error::Credentials);
            }
        }
        let mut private_key = rand::random::<[u8; 32]>();
        // WireGuard persists the clamped representation of an X25519 scalar.
        private_key[0] &= 248;
        private_key[31] = (private_key[31] & 127) | 64;
        let key = Self {
            private_key,
            listen_port: rand::random_range(20_000..60_000),
        };
        if persist && previous.is_none() {
            key.write(state)?;
        }
        Ok(PreparedKey {
            key,
            previous,
            key_digest: key_digest(state)?,
            removed,
        })
    }
}
