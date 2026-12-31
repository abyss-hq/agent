//! A slow HTTP/2 stream cannot extend its write window by making requests
//! on a sibling stream. Release the timer with the last reference to the body.
use std::{collections::HashMap, time::Duration};

use tokio::{
    sync::watch,
    time::{Instant, timeout_at},
};

use super::HEADER_TIMEOUT;

const IDLE: Duration = Duration::from_secs(30);
const WRITE: Duration = Duration::from_secs(20);
const USUAL: usize = 1 << 20;

struct State {
    idle: Instant,
    reading: bool,
    serial: u64,
    replies: HashMap<u64, Instant>,
}

#[derive(Clone)]
pub(super) struct Connection(watch::Sender<State>);

impl Connection {
    pub fn new(h2: bool) -> Self {
        Self(
            watch::channel(State {
                idle: Instant::now() + if h2 { IDLE } else { HEADER_TIMEOUT },
                reading: !h2,
                serial: 0,
                replies: HashMap::new(),
            })
            .0,
        )
    }

    /// The first byte after HTTP/1 keep-alive starts a new header deadline.
    pub fn header(&self) {
        self.0.send_if_modified(|s| {
            if s.reading || !s.replies.is_empty() {
                return false;
            }
            s.reading = true;
            s.idle = Instant::now() + HEADER_TIMEOUT;
            true
        });
    }

    pub fn request(&self) -> Request {
        let mut id = 0;
        self.0.send_modify(|s| {
            s.reading = false;
            s.serial = s.serial.wrapping_add(1);
            id = s.serial;
            s.replies.insert(id, Instant::now() + HEADER_TIMEOUT);
        });
        Request {
            id,
            connection: self.clone(),
        }
    }

    pub async fn expired(&self) {
        let mut rx = self.0.subscribe();
        loop {
            let at = {
                let state = rx.borrow_and_update();
                state.replies.values().copied().min().unwrap_or(state.idle)
            };
            if at <= Instant::now() || timeout_at(at, rx.changed()).await.is_err() {
                return;
            }
        }
    }
}

pub(super) struct Request {
    id: u64,
    connection: Connection,
}

impl Request {
    pub fn writing(&self, len: usize) {
        let periods = if len > USUAL { 1 + len / USUAL } else { 1 };
        self.connection.0.send_modify(|s| {
            s.replies.insert(self.id, Instant::now() + WRITE * periods as u32);
        });
    }

    pub fn panel(&self) {
        // The panel has its own ten-second timeout. Leave time to send a
        // 503 if it expires before an answer arrives.
        self.connection.0.send_modify(|s| {
            s.replies.insert(self.id, Instant::now() + HEADER_TIMEOUT + WRITE);
        });
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        self.connection.0.send_modify(|s| {
            s.replies.remove(&self.id);
            s.idle = Instant::now() + IDLE;
        });
    }
}
