//! One access table for all the listeners on a node. Replacing a table and
//! authorizing a stream share a lock so that a revocation cannot miss a dial.
use crate::Egress;
use abyss_protocol::Traffic;
use anyhow::{Result, bail, ensure};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use uuid::Uuid;

#[derive(Clone, PartialEq, Eq)]
pub struct User {
    pub id: String,
    pub uuid: Uuid,
    pub password: Option<String>,
    pub expires_at: Option<u64>,
}

#[derive(Default, Clone)]
pub struct Entry {
    pub via: String,
    pub sources: Vec<IpAddr>,
    pub blocked: HashSet<String>,
}

#[derive(Default, Clone)]
pub struct Access {
    pub users: Vec<User>,
    pub entries: Vec<Entry>,
    pub direct_blocked: HashSet<String>,
    pub egress: Egress,
}

#[derive(Default, Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub device: String,
    pub via: String,
}

#[derive(Default)]
pub(crate) struct Meter {
    up: AtomicU64,
    down: AtomicU64,
}

impl Meter {
    pub fn add_up(&self, n: usize) {
        self.up.fetch_add(n as u64, Ordering::Relaxed);
    }
    pub fn add_down(&self, n: usize) {
        self.down.fetch_add(n as u64, Ordering::Relaxed);
    }
    fn pending(&self) -> Traffic {
        Traffic {
            up: self.up.load(Ordering::Relaxed),
            down: self.down.load(Ordering::Relaxed),
        }
    }

    fn drain(&self) -> Traffic {
        Traffic {
            up: self.up.swap(0, Ordering::Relaxed),
            down: self.down.swap(0, Ordering::Relaxed),
        }
    }
}

pub(crate) type Entrances = HashMap<IpAddr, Vec<String>>;

struct Table {
    users: HashMap<Uuid, Arc<User>>,
    passwords: HashMap<String, Uuid>,
    entries: Arc<Entrances>,
    entrance_sources: Arc<HashSet<IpAddr>>,
    blocked: HashMap<String, HashSet<String>>,
    egress: Arc<Egress>,
}

impl Table {
    fn build(access: Access) -> Result<Self> {
        access.egress.validate()?;
        let mut ids = HashSet::new();
        let mut users = HashMap::new();
        let mut passwords = HashMap::new();
        for u in access.users {
            ensure!(
                !u.id.is_empty() && !u.id.contains('>') && ids.insert(u.id.clone()),
                "invalid or repeated device"
            );
            if let Some(pw) = &u.password {
                ensure!(
                    !pw.is_empty() && passwords.insert(pw.clone(), u.uuid).is_none(),
                    "invalid or repeated password"
                );
            }
            ensure!(users.insert(u.uuid, Arc::new(u)).is_none(), "duplicate VLESS identity");
        }
        let mut entries = HashMap::<IpAddr, Vec<String>>::new();
        let mut blocked = HashMap::from([(String::new(), access.direct_blocked)]);
        for entry in access.entries {
            for addr in entry.sources {
                let paths = entries.entry(addr.to_canonical()).or_default();
                if !paths.contains(&entry.via) {
                    paths.push(entry.via.clone());
                }
            }
            blocked.entry(entry.via).or_default().extend(entry.blocked);
        }
        Ok(Self {
            users,
            passwords,
            entrance_sources: Arc::new(entries.keys().copied().map(crate::server::source).collect()),
            entries: Arc::new(entries),
            blocked,
            egress: Arc::new(access.egress),
        })
    }

    fn path(&self, ip: IpAddr) -> &str {
        self.entries
            .get(&ip.to_canonical())
            .and_then(|v| v.first())
            .map_or("", String::as_str)
    }

    fn blocked(&self, id: &str, via: &str) -> bool {
        self.blocked.get(via).is_some_and(|ids| ids.contains(id))
    }

    // One source may belong to several entrances. Charge the first and
    // enforce the restrictions of every one of them.
    fn via(&self, id: &str, ip: IpAddr) -> Result<&str> {
        if let Some(paths) = self.entries.get(&ip.to_canonical()) {
            ensure!(!paths.iter().any(|name| self.blocked(id, name)), "entrance refused");
        } else {
            ensure!(!self.blocked(id, ""), "direct access refused");
        }
        Ok(self.path(ip))
    }

    fn current(&self, lease: &Lease) -> Option<&User> {
        let user = &lease.user;
        let current = if lease.quic {
            user.password
                .as_ref()
                .and_then(|p| self.passwords.get(p))
                .and_then(|uuid| self.users.get(uuid))
        } else {
            self.users.get(&user.uuid)
        };
        // Changing a HY2 password never interrupts a Vision stream, and a
        // new VLESS UUID has no effect on a HY2 password grant.
        let current = current?;
        if current.id != user.id || self.blocked(&user.id, &lease.route.via) {
            return None;
        }
        // TCP streams retain the entrance they started on. A long-lived
        // QUIC credential must be checked anew if its source changed paths.
        let via = self.via(&user.id, lease.addr).ok()?;
        (!lease.quic || via == lease.route.via).then_some(current)
    }
}

struct State {
    table: Table,
    entrances: watch::Sender<Arc<Entrances>>,
    meters: BTreeMap<Route, Arc<Meter>>,
    open: HashMap<u64, Weak<Lease>>,
    paths: HashMap<IpAddr, Weak<HttpPath>>,
    resumption: CancellationToken,
    next: u64,
}

impl State {
    fn serial(&mut self) -> u64 {
        self.next = self.next.wrapping_add(1);
        if self.next.is_multiple_of(128) {
            self.open.retain(|_, l| l.strong_count() > 0);
            self.paths.retain(|_, p| p.strong_count() > 0);
        }
        self.next
    }
}

// Keep split uploads and downloads within the same address assignment,
// including queued uploads that arrived before their corresponding GET.
pub(crate) struct HttpPath {
    pub id: u64,
    via: String,
    pub stop: CancellationToken,
}

// A GET has no VLESS credential. Only the HTTP/2 connection that
// supplied the UUID can provide independent proof after a change of IP.
#[derive(Default)]
enum Proof {
    #[default]
    Unknown,
    Single(Uuid, String, Weak<Lease>),
    Mixed,
}

struct Carrier {
    proof: Mutex<Proof>,
    id: u64,
    stop: CancellationToken,
    path: Option<Arc<HttpPath>>,
}

#[derive(Clone)]
pub struct Accounts {
    state: Arc<Mutex<State>>,
    pub(crate) tasks: TaskTracker,
    carrier: Option<Arc<Carrier>>,
}

pub(crate) struct Lease {
    user: Arc<User>,
    expiry: watch::Sender<Option<u64>>,
    addr: IpAddr,
    connection: u64,
    quic: bool,
    pub route: Route,
    pub meter: Arc<Meter>,
    pub accounts: Accounts,
    stop: CancellationToken,
}

impl Lease {
    /// Snapshot the policy for each new destination, including on an existing
    /// Hysteria or XUDP session. The table holds only weak references to leases.
    pub fn egress(&self) -> Result<Arc<Egress>> {
        let state = self.accounts.state.lock().unwrap();
        self.enforce_expiry(unix_time().as_secs());
        ensure!(!self.stop.is_cancelled(), "revoked");
        Ok(state.table.egress.clone())
    }

    /// A disconnected UDP socket cannot be attributed to an entrance.
    /// Only plain direct VLESS sessions may retain one, and only while
    /// the entire access and egress policy stays unchanged.
    pub fn udp_grant(&self, policy: &Arc<Egress>) -> Option<(Uuid, CancellationToken, Option<u64>)> {
        let state = self.accounts.state.lock().unwrap();
        self.enforce_expiry(unix_time().as_secs());
        if self.stop.is_cancelled()
            || self.quic
            || !self.route.via.is_empty()
            || &state.table.egress != policy
            || !state.table.entries.is_empty()
            || state.table.blocked.values().any(|ids| !ids.is_empty())
        {
            return None;
        }
        Some((self.user.uuid, state.resumption.clone(), *self.expiry.borrow()))
    }

    // Updates and checks hold the shared access lock. A stale timer must
    // never close a renewed stream while its new deadline is being installed.
    fn enforce_expiry(&self, now: u64) {
        if self.expiry.borrow().is_some_and(|until| until <= now) {
            self.stop.cancel();
        }
    }

    fn renew(&self, until: Option<u64>, now: u64) {
        if until.is_some_and(|end| end <= now) {
            self.stop.cancel();
        } else if *self.expiry.borrow() != until {
            self.expiry.send_replace(until);
        }
    }

    pub async fn revoked(&self) {
        let mut expiry = self.expiry.subscribe();
        loop {
            let at = *expiry.borrow_and_update();
            let clock = async {
                let Some(until) = at else {
                    return std::future::pending::<()>().await;
                };
                let remaining = Duration::from_secs(until).saturating_sub(unix_time());
                // Recheck the wall clock after sleep and after clock changes
                // even when the panel has been offline for a long time.
                tokio::time::sleep(remaining.min(Duration::from_secs(60))).await;
            };
            tokio::select! {
                biased;
                _ = self.stop.cancelled() => return,
                _ = expiry.changed() => {},
                _ = clock => {
                    let _state = self.accounts.state.lock().unwrap();
                    self.enforce_expiry(unix_time().as_secs());
                }
            }
        }
    }
}

pub(crate) fn unix_time() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

impl Accounts {
    pub fn new(access: Access) -> Result<Self> {
        let table = Table::build(access)?;
        Ok(Self {
            state: Arc::new(Mutex::new(State {
                entrances: watch::Sender::new(table.entries.clone()),
                table,
                meters: Default::default(),
                open: Default::default(),
                paths: Default::default(),
                resumption: CancellationToken::new(),
                next: 0,
            })),
            tasks: TaskTracker::new(),
            carrier: None,
        })
    }

    // Each listener drains only its own descendants. The access table and
    // usage counters are shared across all listeners of the assignment.
    pub(crate) fn listener(&self) -> Self {
        Self {
            state: self.state.clone(),
            tasks: TaskTracker::new(),
            carrier: None,
        }
    }

    pub(crate) fn http(&self, peer: IpAddr, split: bool) -> Self {
        let mut state = self.state.lock().unwrap();
        let peer = peer.to_canonical();
        let path = split.then(|| {
            if let Some(active) = state.paths.get(&peer).and_then(Weak::upgrade) {
                return active;
            }
            let path = Arc::new(HttpPath {
                id: state.serial(),
                via: state.table.path(peer).to_owned(),
                stop: CancellationToken::new(),
            });
            state.paths.insert(peer, Arc::downgrade(&path));
            path
        });
        let stop = path
            .as_ref()
            .map_or_else(CancellationToken::new, |p| p.stop.child_token());
        let carrier = Arc::new(Carrier {
            proof: Mutex::default(),
            id: state.serial(),
            stop,
            path,
        });
        Self {
            carrier: Some(carrier),
            ..self.clone()
        }
    }

    pub(crate) fn carrier_stop(&self) -> CancellationToken {
        self.carrier.as_ref().expect("HTTP/2 carrier").stop.clone()
    }

    pub(crate) fn split_path(&self) -> Arc<HttpPath> {
        self.carrier.as_ref().and_then(|c| c.path.clone()).expect("XHTTP path")
    }

    pub(crate) fn supplied_header(&self, lease: &Arc<Lease>) {
        let carrier = self.carrier.as_ref().expect("HTTP/2 carrier");
        let mut proof = carrier.proof.lock().unwrap();
        let uuid = lease.user.uuid;
        let device = &lease.user.id;
        match &*proof {
            Proof::Mixed => (),
            Proof::Single(id, owner, _) if *id != uuid || owner != device => *proof = Proof::Mixed,
            _ => *proof = Proof::Single(uuid, device.clone(), Arc::downgrade(lease)),
        }
    }

    pub(crate) fn permits_upload(&self, owner: &Lease, moving: bool) -> bool {
        let carrier = self.carrier.as_ref().expect("HTTP/2 carrier");
        if carrier.stop.is_cancelled() {
            return false;
        }
        let proof = carrier.proof.lock().unwrap();
        let source = match &*proof {
            Proof::Unknown => return !moving,
            Proof::Mixed => return false,
            Proof::Single(uuid, device, lease) => {
                if *uuid != owner.user.uuid || device != &owner.user.id {
                    return false;
                }
                if !moving {
                    return true;
                }
                let Some(source) = lease.upgrade() else { return false };
                source
            }
        };
        let state = self.state.lock().unwrap();
        let now = unix_time().as_secs();
        [owner, &source].iter().all(|lease| {
            lease.enforce_expiry(now);
            !lease.stop.is_cancelled()
                && lease.route.via.is_empty()
                && !state.table.entries.contains_key(&lease.addr.to_canonical())
        })
    }

    pub fn replace(&self, access: Access) -> Result<()> {
        let table = Table::build(access)?;
        let mut state = self.state.lock().unwrap();
        let restart = !state.table.egress.preserves_flows(&table.egress);
        let moved = state.table.entries != table.entries;
        if state.table.users != table.users
            || moved
            || state.table.blocked != table.blocked
            || state.table.egress != table.egress
        {
            std::mem::take(&mut state.resumption).cancel();
        }
        state.paths.retain(|addr, weak| {
            let Some(path) = weak.upgrade() else {
                return false;
            };
            if restart || table.path(*addr) != path.via {
                path.stop.cancel();
                return false;
            }
            true
        });
        let now = unix_time().as_secs();
        state.open.retain(|_, weak| {
            let Some(lease) = weak.upgrade() else {
                return false;
            };
            if let Some(user) = table.current(&lease).filter(|_| !restart) {
                lease.renew(user.expires_at, now);
            } else {
                lease.stop.cancel();
            }
            true
        });
        if moved {
            state.entrances.send_replace(table.entries.clone());
        }
        state.table = table;
        Ok(())
    }

    pub fn take_usage(&self) -> BTreeMap<Route, Traffic> {
        let mut s = self.state.lock().unwrap();
        let mut out = BTreeMap::new();
        s.meters.retain(|key, m| {
            // Check ownership before draining. A last writer may count a
            // buffer and release its lease while we drain the two counters.
            // Keep such a meter until the next report.
            let keep = Arc::get_mut(m).is_none();
            let n = m.drain();
            if n != Traffic::default() {
                out.insert(key.clone(), n);
            }
            keep
        });
        out
    }

    /// Snapshot for local status. Reporting drains the same counters via take_usage.
    pub fn pending_usage(&self) -> BTreeMap<Route, Traffic> {
        self.state
            .lock()
            .unwrap()
            .meters
            .iter()
            .filter_map(|(route, meter)| {
                let bytes = meter.pending();
                (bytes != Traffic::default()).then(|| (route.clone(), bytes))
            })
            .collect()
    }

    /// Several HTTP/2 streams on the same TCP connection count once per device.
    pub fn connections(&self) -> HashMap<String, usize> {
        let state = self.state.lock().unwrap();
        let mut seen = HashSet::new();
        let mut counts = HashMap::new();
        let now = unix_time().as_secs();
        for lease in state.open.values().filter_map(Weak::upgrade) {
            // Also covers a wall clock adjustment after a lease timer started.
            lease.enforce_expiry(now);
            if !lease.stop.is_cancelled() && seen.insert((lease.user.id.clone(), lease.connection)) {
                *counts.entry(lease.user.id.clone()).or_default() += 1;
            }
        }
        counts
    }

    pub fn online(&self) -> usize {
        self.connections().len()
    }

    pub fn contains(&self, uuid: Uuid) -> bool {
        self.state.lock().unwrap().table.users.contains_key(&uuid)
    }

    /// Connection scheduling groups IPv6 sources by /64. Access decisions
    /// continue to use the exact socket peer in Table::via.
    pub(crate) fn entrance_sources(&self) -> Arc<HashSet<IpAddr>> {
        self.state.lock().unwrap().table.entrance_sources.clone()
    }

    /// QUIC routes by the complete source address, even for IPv6.
    pub(crate) fn entrances(&self) -> watch::Receiver<Arc<Entrances>> {
        self.state.lock().unwrap().entrances.subscribe()
    }

    pub(crate) fn grant(&self, credential: Result<Uuid, &str>, addr: IpAddr) -> Result<Arc<Lease>> {
        let mut s = self.state.lock().unwrap();
        let quic = credential.is_err();
        let uuid = match credential {
            Ok(id) => id,
            Err(pw) => *s.table.passwords.get(pw).ok_or_else(|| anyhow::anyhow!("denied"))?,
        };
        let Some(user) = s.table.users.get(&uuid).cloned() else {
            bail!("denied")
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let via = s.table.via(&user.id, addr);
        if user.expires_at.is_some_and(|n| n <= now) || via.is_err() {
            // Access was denied on an authenticated credential. End the
            // carrier as well, even if a sibling HTTP/2 stream is stalled.
            if let Some(carrier) = &self.carrier {
                carrier.stop.cancel();
            }
            bail!("denied");
        }
        let route = Route {
            device: user.id.clone(),
            via: via?.to_owned(),
        };
        let id = s.serial();
        let (connection, stop) = self
            .carrier
            .as_ref()
            .map_or_else(|| (id, CancellationToken::new()), |c| (c.id, c.stop.clone()));
        ensure!(!stop.is_cancelled(), "revoked");
        let meter = s.meters.entry(route.clone()).or_default().clone();
        let lease = Arc::new(Lease {
            expiry: watch::channel(user.expires_at).0,
            user,
            addr,
            connection,
            quic,
            route,
            meter,
            accounts: self.clone(),
            stop,
        });
        s.open.insert(id, Arc::downgrade(&lease));
        Ok(lease)
    }
}
