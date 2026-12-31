//! XUDP global IDs describe continuity, never identity. Only a fresh
//! authorization can reclaim an idle socket, never a live flow or its meter.
use crate::{
    Target,
    access::{Lease, unix_time},
};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    time::{Instant, sleep_until},
};
use tokio_util::{
    sync::CancellationToken,
    task::{AbortOnDropHandle, TaskTracker},
};
use uuid::Uuid;

const MAX_TOTAL: usize = 256;
const MAX_DEVICE: usize = 16;
const KEEP: Duration = Duration::from_secs(60);

#[derive(Clone, Hash, PartialEq, Eq)]
struct Key {
    device: String,
    uuid: Uuid,
    global_id: [u8; 8],
    target: Target,
}

struct Waiting {
    socket: Arc<UdpSocket>,
    until: Instant,
    invalidated: CancellationToken,
    marker: Arc<()>,
    _timer: AbortOnDropHandle<()>,
}

// Presence with no waiting socket means that a worker exclusively owns
// this key. An overlapping session gets its own, non-resumable socket.
type Slots = Mutex<HashMap<Key, Option<Waiting>>>;

#[derive(Default, Clone)]
pub(crate) struct Pool(Arc<Slots>);

pub(crate) struct Ticket {
    slots: Weak<Slots>,
    key: Key,
    invalidated: CancellationToken,
    expires_at: Option<u64>,
    tasks: TaskTracker,
    discard: CancellationToken,
    sent: Option<Arc<UdpSocket>>,
}

impl Pool {
    /// Called only after resolving and authorizing the current destination.
    pub fn claim(
        &self,
        lease: &Lease,
        policy: &Arc<crate::Egress>,
        global_id: [u8; 8],
        target: &Target,
        addresses: &[SocketAddr],
        discard: CancellationToken,
    ) -> Option<(Ticket, Option<Arc<UdpSocket>>)> {
        let (uuid, invalidated, expires_at) = lease.udp_grant(policy)?;
        let key = Key {
            device: lease.route.device.clone(),
            uuid,
            global_id,
            target: target.clone(),
        };
        let mut slots = self.0.lock().unwrap();
        if invalidated.is_cancelled() {
            return None;
        }
        let socket = if let Some(slot) = slots.get_mut(&key) {
            let waiting = slot.take()?;
            (!waiting.invalidated.is_cancelled()
                && waiting.until > Instant::now()
                && waiting.socket.peer_addr().is_ok_and(|addr| addresses.contains(&addr)))
            .then_some(waiting.socket)
        } else {
            if slots.len() >= MAX_TOTAL || slots.keys().filter(|k| k.uuid == uuid).count() >= MAX_DEVICE {
                return None;
            }
            slots.insert(key.clone(), None);
            None
        };
        let ticket = Ticket {
            slots: Arc::downgrade(&self.0),
            key,
            invalidated,
            expires_at,
            tasks: lease.accounts.tasks.clone(),
            discard,
            sent: None,
        };
        Some((ticket, socket))
    }
}

impl Ticket {
    pub fn sent(&mut self, socket: &Arc<UdpSocket>) {
        self.sent.get_or_insert_with(|| socket.clone());
    }

    pub fn discard(&self) {
        self.discard.cancel();
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let Some(slots) = self.slots.upgrade() else { return };
        let mut slots = slots.lock().unwrap();
        let remaining = self.expires_at.map_or(KEEP, |end| {
            KEEP.min(Duration::from_secs(end).saturating_sub(unix_time()))
        });
        let Some(socket) = self
            .sent
            .take()
            .filter(|_| !remaining.is_zero() && !self.invalidated.is_cancelled() && !self.discard.is_cancelled())
        else {
            slots.remove(&self.key);
            return;
        };
        let until = Instant::now() + remaining;
        let weak = self.slots.clone();
        let key = self.key.clone();
        let invalidated = self.invalidated.clone();
        let marker = Arc::new(());
        let expected = marker.clone();
        let timer = self.tasks.spawn(async move {
            tokio::select! {
                _ = sleep_until(until) => {},
                _ = invalidated.cancelled() => {},
            }
            let Some(slots) = weak.upgrade() else { return };
            let mut slots = slots.lock().unwrap();
            if let Some(Some(saved)) = slots.get(&key)
                && Arc::ptr_eq(&saved.marker, &expected)
            {
                slots.remove(&key);
            }
        });
        slots.insert(
            self.key.clone(),
            Some(Waiting {
                socket,
                until,
                invalidated: self.invalidated.clone(),
                marker,
                _timer: AbortOnDropHandle::new(timer),
            }),
        );
    }
}
