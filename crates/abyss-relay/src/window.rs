//! How much may be on the way to one device. A platform takes all that is
//! written to a WebSocket and keeps what the device has not read. Nothing says
//! so, therefore a PING follows the data and its PONG makes room again.
use std::{
    collections::VecDeque,
    sync::{Mutex, MutexGuard},
};
use tokio::sync::Notify;

const LIMIT: u64 = 1 << 20;
const STEP: u64 = 64 << 10;

#[derive(Default)]
pub(super) struct Window {
    state: Mutex<State>,
    freed: Notify,
}

#[derive(Default)]
struct State {
    sent: u64,
    read: u64,
    /// The tokens on the way, and how much was sent before each of them.
    marks: VecDeque<(u64, u64)>,
}

impl Window {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Counts data. The token is for a PING to send behind it.
    pub fn sent(&self, bytes: usize) -> Option<u64> {
        let mut state = self.state();
        state.sent += bytes as u64;
        let last = state.marks.back().map_or(state.read, |mark| mark.1);
        (state.sent - last >= STEP).then(|| {
            // A device cannot make room for what it has not read.
            let token = rand::random();
            let sent = state.sent;
            state.marks.push_back((token, sent));
            token
        })
    }

    pub fn pong(&self, token: u64) {
        let mut state = self.state();
        if let Some(i) = state.marks.iter().position(|mark| mark.0 == token) {
            state.read = state.marks[i].1;
            state.marks.drain(..=i);
            self.freed.notify_one();
        }
    }

    pub async fn room(&self) {
        while {
            let state = self.state();
            state.sent - state.read > LIMIT
        } {
            self.freed.notified().await;
        }
    }
}
