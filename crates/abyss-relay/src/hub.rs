use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    sync::Arc,
    time::Duration,
};

#[cfg(not(target_arch = "wasm32"))]
use abyss_wire::Control;
use abyss_wire::{Frame, Key, PRIMARY, queue};
use tokio::sync::oneshot;

#[cfg(not(target_arch = "wasm32"))]
use super::watch::Watch;
use super::{
    IDLE_TIMEOUT, LIMIT, REPLACED, REVOKED, Relay, SHUTDOWN, Stats, Traffic, Transport,
    clock::{Instant, SystemTime},
};

const LANES_PER_DEVICE: usize = 8;
const QUEUE_SIZE: usize = 1024;
const GONE_CACHE: usize = 1 << 16;
const GONE_INTERVAL: Duration = Duration::from_secs(1);

pub(super) struct Hub {
    own: Key,
    authorized: HashSet<Key>,
    clients: HashMap<Key, Client>,
    next_id: u64,
    stopped: bool,
    started_at: SystemTime,
    usage: Traffic,
    reported: Traffic,
    frames_fwd: u64,
    peer_gone_sent: u64,
    drops: Drops,
    gone: HashSet<Gone>,
    expiry: VecDeque<(Instant, Gone)>,
    #[cfg(not(target_arch = "wasm32"))]
    watch: Option<Watch>,
}

#[derive(Default)]
struct Drops {
    no_dst: u64,
    queue: u64,
    lane_mismatch: u64,
    to_self: u64,
    unregistered: u64,
}

#[derive(Hash, Eq, PartialEq, Clone, Copy)]
struct Gone {
    src: Key,
    lane: u8,
    dst: Key,
}

#[derive(Default)]
struct Client {
    primary: u8,
    lanes: HashMap<u8, Entry>,
}

impl Client {
    fn preferred(&self, now: Instant) -> Option<&Entry> {
        self.lanes.get(&self.primary).filter(|e| e.live(now)).or_else(|| {
            self.lanes
                .iter()
                .filter(|(_, e)| e.live(now))
                .max_by_key(|(id, e)| (e.last_rx, std::cmp::Reverse(**id)))
                .map(|(_, e)| e)
        })
    }

    fn close(self, code: u8) {
        for lane in self.lanes.into_values() {
            let _ = lane.close.send(code);
        }
    }
}

struct Entry {
    id: u64,
    last_rx: Instant,
    tx: Arc<queue::Sender>,
    close: oneshot::Sender<u8>,
}

impl Entry {
    fn live(&self, now: Instant) -> bool {
        now.duration_since(self.last_rx) <= IDLE_TIMEOUT
    }
}

pub(super) struct Registered {
    pub lane: Lane,
    pub rx: queue::Receiver,
    pub close: oneshot::Receiver<u8>,
}

pub(super) struct Lane {
    relay: Relay,
    key: Key,
    lane: u8,
    id: u64,
}

impl Drop for Lane {
    fn drop(&mut self) {
        let mut hub = self.relay.0.hub.lock().unwrap();
        let Some(client) = hub.clients.get_mut(&self.key) else {
            return;
        };
        // A replaced lane must not remove its successor.
        if client.lanes.get(&self.lane).is_some_and(|e| e.id == self.id) {
            client.lanes.remove(&self.lane);
            if client.primary == self.lane {
                client.primary = 0;
            }
            if client.lanes.is_empty() {
                hub.clients.remove(&self.key);
            }
        }
    }
}

impl Lane {
    pub(super) fn dispatch(&self, frame: Frame) {
        self.relay.0.hub.lock().unwrap().route(self, frame);
    }
}

impl Hub {
    pub(super) fn new(own: Key, devices: impl IntoIterator<Item = Key>) -> Self {
        Self {
            own,
            authorized: devices.into_iter().collect(),
            clients: HashMap::new(),
            next_id: 0,
            stopped: false,
            started_at: SystemTime::now(),
            usage: Traffic::default(),
            reported: Traffic::default(),
            frames_fwd: 0,
            peer_gone_sent: 0,
            drops: Drops::default(),
            gone: HashSet::new(),
            expiry: VecDeque::new(),
            #[cfg(not(target_arch = "wasm32"))]
            watch: None,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn install_watch(&mut self, w: Watch) -> std::io::Result<()> {
        if self.stopped {
            return Err(std::io::ErrorKind::NotConnected.into());
        }
        self.watch = Some(w);
        Ok(())
    }

    pub(super) fn take_usage(&mut self) -> Traffic {
        let last = std::mem::replace(&mut self.reported, self.usage);
        Traffic {
            up: self.usage.up.wrapping_sub(last.up),
            down: self.usage.down.wrapping_sub(last.down),
        }
    }

    pub(super) fn stats(&self, transport: Transport, rejected: BTreeMap<&'static str, u64>) -> Stats {
        let mut lanes = BTreeMap::new();
        if !self.clients.is_empty() {
            lanes.insert(transport.name(), self.connections());
        }
        Stats {
            started_at: self.started_at,
            clients: self.online(),
            lanes,
            frames_fwd: self.frames_fwd,
            bytes_fwd: self.usage.down,
            dropped: BTreeMap::from([
                ("no_dst", self.drops.no_dst),
                ("queue", self.drops.queue),
                ("lane_mismatch", self.drops.lane_mismatch),
                ("self", self.drops.to_self),
                ("unregistered", self.drops.unregistered),
                // The wire codec rejects invalid SENDs before dispatch.
                // This server always handles relay control messages.
                ("invalid", 0),
                ("control", 0),
            ]),
            rejected,
            peer_gone_sent: self.peer_gone_sent,
        }
    }

    pub(super) fn online(&self) -> usize {
        self.clients.len()
    }

    pub(super) fn connections(&self) -> usize {
        self.clients.values().map(|client| client.lanes.len()).sum()
    }

    pub(super) fn allowed(&self, key: &Key) -> bool {
        !self.stopped && self.authorized.contains(key)
    }

    pub(super) fn set_devices(&mut self, devices: impl IntoIterator<Item = Key>) {
        if self.stopped {
            return;
        }
        self.authorized = devices.into_iter().collect();
        let revoked: Vec<_> = self.clients.keys().copied().filter(|k| !self.allowed(k)).collect();
        for key in revoked {
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(watch) = &self.watch {
                watch.revoke(&key);
            }
            if let Some(client) = self.clients.remove(&key) {
                client.close(REVOKED);
            }
        }
    }

    pub(super) fn shutdown(&mut self) {
        self.stopped = true;
        self.authorized.clear();
        for (_, client) in self.clients.drain() {
            client.close(SHUTDOWN);
        }
        self.gone.clear();
        self.expiry.clear();
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.watch = None;
        }
    }

    pub(super) fn register(&mut self, relay: Relay, key: Key, lane: u8) -> Result<Registered, u8> {
        if self.stopped {
            return Err(SHUTDOWN);
        }
        if !self.allowed(&key) {
            return Err(REVOKED);
        }
        let client = self.clients.entry(key).or_default();
        if client.lanes.len() >= LANES_PER_DEVICE && !client.lanes.contains_key(&lane) {
            return Err(LIMIT);
        }
        let (tx, rx) = queue::channel(QUEUE_SIZE, 0);
        let (close_tx, close) = oneshot::channel();
        self.next_id += 1;
        let id = self.next_id;
        let e = Entry {
            id,
            last_rx: Instant::now(),
            tx: Arc::new(tx),
            close: close_tx,
        };
        if let Some(previous) = client.lanes.insert(lane, e) {
            let _ = previous.close.send(REPLACED);
        }
        Ok(Registered {
            lane: Lane { relay, key, lane, id },
            rx,
            close,
        })
    }

    fn route(&mut self, source: &Lane, frame: Frame) {
        let now = Instant::now();
        let Some(client) = self.clients.get_mut(&source.key) else {
            self.drops.unregistered += 1;
            return;
        };
        let Some(entry) = client.lanes.get_mut(&source.lane) else {
            self.drops.unregistered += 1;
            return;
        };
        if entry.id != source.id {
            self.drops.unregistered += 1;
            return;
        }
        entry.last_rx = now;
        let Frame::Send {
            key,
            lane,
            flags,
            payload,
        } = frame
        else {
            if let Frame::Ping(token) = frame {
                let _ = entry.tx.try_send(Frame::Pong(token));
            }
            return;
        };
        if key == self.own {
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(watch) = &self.watch
                && let Ok(Control::Watch { req }) = Control::decode(&payload)
            {
                watch.expect(source.key, req, &entry.tx);
            }
            return;
        }
        if flags & PRIMARY != 0 {
            client.primary = source.lane;
        } else if client.primary == source.lane {
            client.primary = 0;
        }
        if key == source.key {
            self.drops.to_self += 1;
            return;
        }
        self.usage.up = self.usage.up.wrapping_add(payload.len() as u64);
        let dst = self.clients.get(&key);
        let Some(default) = dst.and_then(|client| client.preferred(now)) else {
            self.drops.no_dst += 1;
            self.offline(
                Gone {
                    src: source.key,
                    lane: source.lane,
                    dst: key,
                },
                now,
            );
            return;
        };
        let dest = if lane == 0 {
            default
        } else if let Some(explicit) = dst.and_then(|d| d.lanes.get(&lane)).filter(|e| e.live(now)) {
            explicit
        } else {
            self.drops.lane_mismatch += 1;
            return;
        };
        let bytes = payload.len() as u64;
        let frame = Frame::Recv {
            key: source.key,
            lane: source.lane,
            payload,
        };
        if dest.tx.try_send(frame).is_ok() {
            self.frames_fwd += 1;
            self.usage.down = self.usage.down.wrapping_add(bytes);
        } else {
            self.drops.queue += 1;
        }
    }

    fn offline(&mut self, key: Gone, now: Instant) {
        while self.expiry.front().is_some_and(|(expiry, _)| *expiry <= now) {
            let (_, gone) = self.expiry.pop_front().unwrap();
            self.gone.remove(&gone);
        }
        if self.gone.len() < GONE_CACHE && self.gone.insert(key) {
            self.expiry.push_back((now + GONE_INTERVAL, key));
            if self.clients[&key.src].lanes[&key.lane]
                .tx
                .try_send(Frame::PeerGone(key.dst))
                .is_ok()
            {
                self.peer_gone_sent += 1;
            }
        }
    }
}
