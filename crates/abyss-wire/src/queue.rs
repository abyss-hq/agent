//! One writer per lane. Coalesce whole frames into a TLS record without
//! waiting for the next packet. Backpressure on one peer never stalls others.
use crate::{Frame, MAX_PAYLOAD};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex},
};
use tokio::sync::mpsc;

const BATCH: usize = 16 * 1024;

#[derive(Default)]
struct Frames {
    pending: VecDeque<(Vec<u8>, usize)>,
    bytes: usize,
}

#[derive(Clone)]
pub struct Sender {
    frames: Arc<Mutex<Frames>>,
    wake: mpsc::Sender<()>,
    max_frames: usize,
    max_bytes: usize,
}

pub struct Receiver {
    frames: Arc<Mutex<Frames>>,
    awake: mpsc::Receiver<()>,
}

/// A zero limit leaves that dimension unbounded.
pub fn channel(max_frames: usize, max_bytes: usize) -> (Sender, Receiver) {
    let frames = Arc::<Mutex<Frames>>::default();
    let (wake, awake) = mpsc::channel(1);
    (
        Sender {
            frames: frames.clone(),
            wake,
            max_frames,
            max_bytes,
        },
        Receiver { frames, awake },
    )
}

impl Sender {
    pub fn try_send(&self, frame: Frame) -> io::Result<()> {
        let payload = match &frame {
            Frame::Send { payload, .. } | Frame::Recv { payload, .. } => payload.len(),
            _ => 0,
        };
        let data = frame.encode()?;
        let mut frames = self.frames.lock().unwrap();
        if self.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if (self.max_frames != 0 && frames.pending.len() >= self.max_frames)
            || (self.max_bytes != 0 && frames.bytes + data.len() > self.max_bytes)
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if frames.pending.is_empty() {
            // A previous wake may still be pending. The receiver always
            // checks the queue under the same lock before waiting.
            let _ = self.wake.try_send(());
        }
        frames.bytes += data.len();
        frames.pending.push_back((data, payload));
        Ok(())
    }

    pub fn is_closed(&self) -> bool {
        self.wake.is_closed()
    }

    pub fn usage(&self) -> (usize, usize) {
        let frames = self.frames.lock().unwrap();
        (frames.pending.len(), frames.bytes)
    }
}

impl Receiver {
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.recv_limited(MAX_PAYLOAD).await.map(|(data, _)| data)
    }

    /// Recheck the negotiated payload limit when a replacement connection
    /// takes over the queue. A batch may be empty if all its frames were dropped.
    pub async fn recv_limited(&mut self, limit: usize) -> Option<(Vec<u8>, u64)> {
        loop {
            if let Some(batch) = self.take(limit) {
                return Some(batch);
            }
            self.awake.recv().await?;
        }
    }

    fn take(&self, limit: usize) -> Option<(Vec<u8>, u64)> {
        let mut frames = self.frames.lock().unwrap();
        let (mut batch, len) = frames.pending.pop_front()?;
        frames.bytes -= batch.len();
        let mut dropped = 0;
        if len > limit {
            batch.clear();
            dropped += 1;
        }
        while let Some((next, _)) = frames.pending.front() {
            if batch.len() + next.len() > BATCH {
                break;
            }
            let (next, len) = frames.pending.pop_front().unwrap();
            frames.bytes -= next.len();
            if len > limit {
                dropped += 1;
            } else {
                batch.extend_from_slice(&next);
            }
        }
        Some((batch, dropped))
    }
}
