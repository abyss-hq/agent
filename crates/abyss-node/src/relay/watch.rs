//! Relay-side NAT discovery. The UDP ports only receive. A verified packet
//! reports its observed address to the authenticated lane that requested it.
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use abyss_wire::probe::ProbeBudget;
use abyss_wire::{
    Control, Frame, Key,
    probe::{Keys, Kind, Window},
    queue,
};
use gcra::{GcraState, RateLimit};
use tokio::{net::UdpSocket, task::JoinSet};
use zeroize::Zeroizing;

const LIFETIME: Duration = Duration::from_secs(5);
const MAX_LOOKS: usize = 256;

pub(super) struct Watch {
    looks: Arc<Mutex<Looks>>,
    // Dropping the owner cancels every reader, including on partial startup.
    _ports: JoinSet<()>,
}

impl Watch {
    pub(super) async fn start(addr: IpAddr, from: u16, to: u16, s4: usize, private: Key) -> io::Result<Self> {
        if from == 0 || !matches!(to.checked_sub(from), Some(2..=63)) || !(12..=32).contains(&s4) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid WATCH range or S4"));
        }
        let mut sockets = Vec::new();
        for port in from..=to {
            sockets.push(UdpSocket::bind(SocketAddr::new(addr, port)).await?);
        }
        let looks = Arc::new(Mutex::new(Looks {
            private: Zeroizing::new(private),
            relay: abyss_wire::public_key(private),
            devices: HashMap::new(),
            budget: ProbeBudget::default(),
        }));
        let mut ports = JoinSet::new();
        for (port, socket) in sockets.into_iter().enumerate() {
            let state = looks.clone();
            ports.spawn(async move {
                // One byte beyond the maximum so a truncated packet is rejected.
                let mut packet = vec![0_u8; s4 + 177];
                loop {
                    match socket.recv_from(&mut packet).await {
                        Ok((n, from)) if (s4 + 80..=s4 + 176).contains(&n) && (n - s4).is_multiple_of(16) => {
                            state.lock().unwrap().receive(port as u8, from, s4, &packet[..n]);
                        }
                        Ok(_) => {}
                        Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
                    }
                }
            });
        }
        Ok(Self { looks, _ports: ports })
    }

    pub(super) fn revoke(&self, key: &Key) {
        self.looks.lock().unwrap().devices.remove(key);
    }

    pub(super) fn expect(&self, key: Key, req: u32, tx: &Arc<queue::Sender>) {
        self.looks.lock().unwrap().expect(key, req, tx, Instant::now());
    }
}

struct Looks {
    private: Zeroizing<Key>,
    relay: Key,
    devices: HashMap<Key, Look>,
    budget: ProbeBudget,
}

struct Look {
    keys: Keys,
    replay: Window,
    until: Instant,
    budget: GcraState,
    req: u32,
    lane: Weak<queue::Sender>,
}

impl Looks {
    fn expect(&mut self, key: Key, req: u32, tx: &Arc<queue::Sender>, now: Instant) {
        self.devices.retain(|_, d| now < d.until);
        let rate = RateLimit::new(3, Duration::from_secs(3));
        if let Some(device) = self.devices.get_mut(&key) {
            if device.budget.check_and_modify_at(&rate, now, 1).is_ok() {
                device.req = req;
                device.lane = Arc::downgrade(tx);
                device.until = now + LIFETIME;
            }
        } else if self.devices.len() < MAX_LOOKS
            && let Ok(keys) = Keys::new(*self.private, key)
        {
            let mut budget = GcraState::default();
            budget.check_and_modify_at(&rate, now, 1).expect("fresh WATCH budget");
            self.devices.insert(
                key,
                Look {
                    keys,
                    replay: Window::default(),
                    until: now + LIFETIME,
                    budget,
                    req,
                    lane: Arc::downgrade(tx),
                },
            );
        }
    }

    fn receive(&mut self, port: u8, from: SocketAddr, s4: usize, packet: &[u8]) {
        let now = Instant::now();
        if !self.budget.allow(self.devices.len(), now) {
            return;
        }
        self.devices.retain(|_, d| now < d.until);
        for look in self.devices.values_mut() {
            let message = match look.keys.open(s4, packet, &mut look.replay, now) {
                Ok(Some(m)) => m,
                Ok(None) => continue,
                Err(_) => return,
            };
            if message.path == 0
                && matches!(message.kind, Kind::Ping { attempt: None })
                && let Some(lane) = look.lane.upgrade()
            {
                let seen = Control::Seen {
                    req: look.req,
                    port,
                    seq: message.seq,
                    addr: SocketAddr::new(from.ip().to_canonical(), from.port()),
                };
                let _ = lane.try_send(Frame::Recv {
                    key: self.relay,
                    lane: 0,
                    payload: seen.encode(),
                });
            }
            return;
        }
    }
}
