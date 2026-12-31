//! Server roles of one Abyss node. Usage belongs to a role, never to an exit user.
#![forbid(unsafe_code)]

use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

pub use abyss_protocol::Traffic;

#[derive(Default)]
struct Usage {
    up: AtomicU64,
    down: AtomicU64,
    online: AtomicUsize,
}

struct Session(Arc<Usage>);

impl Drop for Session {
    fn drop(&mut self) {
        self.0.online.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Usage {
    fn session(self: &Arc<Self>) -> Session {
        self.online.fetch_add(1, Ordering::Relaxed);
        Session(self.clone())
    }

    fn take(&self) -> Traffic {
        Traffic {
            up: self.up.swap(0, Ordering::Relaxed),
            down: self.down.swap(0, Ordering::Relaxed),
        }
    }
}

pub mod edge;
pub mod forwarder;
mod listener;
pub mod relay;
