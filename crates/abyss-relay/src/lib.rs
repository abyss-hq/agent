//! An authenticated relay over a stream that a listener has already accepted.
//! Each (device, lane) owns a bounded queue. No send waits for another peer.
//! It also runs in a Cloudflare Worker, there without UDP.
#![forbid(unsafe_code)]

mod clock;
mod hub;
#[cfg(not(target_arch = "wasm32"))]
mod watch;
mod window;

#[cfg(not(target_arch = "wasm32"))]
use std::net::IpAddr;
use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use abyss_wire::stream::{FrameReader, write_frame};
use abyss_wire::{Frame, Key, link, queue};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, split};
#[cfg(not(target_arch = "wasm32"))]
use tokio::{task::JoinSet, time::sleep_until};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

pub use abyss_protocol::Traffic;
pub use abyss_wire::link::Transport;
#[cfg(not(target_arch = "wasm32"))]
use clock::Instant;
use clock::{SystemTime, UNIX_EPOCH, sleep, timeout};
use hub::{Hub, Registered};
use window::Window;

const REPLACED: u8 = 2;
const PROTOCOL: u8 = 3;
const SHUTDOWN: u8 = 4;
const LIMIT: u8 = 5;
const IDLE: u8 = 6;
const REVOKED: u8 = 7;

const HELLO_TIMEOUT: Duration = Duration::from_secs(15);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(700);
const KEEPALIVE: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(KEEPALIVE.as_secs() * 3);
#[cfg(not(target_arch = "wasm32"))]
const WATCH_RETRY: Duration = Duration::from_secs(30);

fn millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

struct State {
    transport: Transport,
    link: Mutex<link::Server>,
    hub: Mutex<Hub>,
    #[cfg(not(target_arch = "wasm32"))]
    private: Zeroizing<Key>,
    #[cfg(not(target_arch = "wasm32"))]
    opening: Mutex<JoinSet<()>>,
    stopped: CancellationToken,
}

/// One shared hub for every transport serving the same relay.
#[derive(Clone)]
pub struct Relay(Arc<State>);

/// One local snapshot of the live lanes and lifetime counters. Nothing
/// identifies a device or a remote address, even for refused handshakes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stats {
    pub started_at: SystemTime,
    pub clients: usize,
    pub lanes: BTreeMap<&'static str, usize>,
    pub frames_fwd: u64,
    pub bytes_fwd: u64,
    pub dropped: BTreeMap<&'static str, u64>,
    pub rejected: BTreeMap<&'static str, u64>,
    pub peer_gone_sent: u64,
}

impl Relay {
    pub fn new(
        transport: Transport,
        private: Key,
        token: Key,
        devices: impl IntoIterator<Item = Key>,
    ) -> io::Result<Self> {
        let private = Zeroizing::new(private);
        if token == [0; 32] {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing relay token"));
        }
        let link = link::Server::new(transport, *private, token, millis())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid relay key"))?;
        Ok(Self(Arc::new(State {
            transport,
            link: Mutex::new(link),
            hub: Mutex::new(Hub::new(abyss_wire::public_key(*private), devices)),
            #[cfg(not(target_arch = "wasm32"))]
            private,
            #[cfg(not(target_arch = "wasm32"))]
            opening: Mutex::new(JoinSet::new()),
            stopped: CancellationToken::new(),
        })))
    }

    /// Revoke removed keys immediately. Other lanes retain their queues.
    pub fn set_devices(&self, devices: impl IntoIterator<Item = Key>) {
        self.0.hub.lock().unwrap().set_devices(devices);
    }

    pub fn online(&self) -> usize {
        self.0.hub.lock().unwrap().online()
    }

    /// Each currently registered lane counts once, even if a device owns several.
    pub fn connections(&self) -> usize {
        self.0.hub.lock().unwrap().connections()
    }

    /// Does not drain the traffic pending for the next panel report.
    pub fn stats(&self) -> Stats {
        let rejected = self.0.link.lock().unwrap().rejects();
        self.0.hub.lock().unwrap().stats(self.0.transport, rejected)
    }

    /// Counts accepted payloads for other devices on upload and only
    /// payloads put into a destination lane's queue on download.
    pub fn take_usage(&self) -> Traffic {
        self.0.hub.lock().unwrap().take_usage()
    }

    /// Bind the whole configured UDP range before enabling WATCH.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn start_watch(&self, addr: IpAddr, from: u16, to: u16, s4: usize) -> io::Result<()> {
        let w = watch::Watch::start(addr, from, to, s4, *self.0.private).await?;
        self.0.hub.lock().unwrap().install_watch(w)
    }

    /// NAT discovery is optional. If another process still holds a UDP
    /// port the relay can pass traffic while we retry the whole range.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn watch_or_retry(&self, addr: IpAddr, from: u16, to: u16, s4: usize) -> io::Result<()> {
        if from == 0 && to == 0 {
            return Ok(());
        }
        match self.start_watch(addr, from, to, s4).await {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => return Err(error),
            Err(_) => {}
        }
        let state = Arc::downgrade(&self.0);
        let mut opening = self.0.opening.lock().unwrap();
        if self.0.stopped.is_cancelled() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let mut retry = Instant::now() + WATCH_RETRY;
        *opening = JoinSet::new();
        opening.spawn(async move {
            loop {
                sleep_until(retry).await;
                let Some(state) = state.upgrade() else { return };
                if Relay(state).start_watch(addr, from, to, s4).await.is_ok() {
                    return;
                }
                retry = Instant::now() + WATCH_RETRY;
            }
        });
        Ok(())
    }

    /// No new registration is possible after shutdown. Existing streams receive CLOSE.
    pub fn shutdown(&self) {
        self.0.stopped.cancel();
        #[cfg(not(target_arch = "wasm32"))]
        {
            *self.0.opening.lock().unwrap() = JoinSet::new();
        }
        self.0.hub.lock().unwrap().shutdown();
    }

    /// Accept one lane from the dedicated relay UUID. The caller owns the
    /// task. Cancelling it unregisters the lane, including during a write.
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(&self, stream: S) -> io::Result<()> {
        let (rd, mut wr) = split(stream);
        let mut reader = FrameReader::new(rd);
        let hello = timeout(HELLO_TIMEOUT, reader.read());
        let Some(first) = self.0.stopped.run_until_cancelled(hello).await else {
            return Ok(());
        };
        let registration = match first? {
            Ok(Frame::Hello(hello)) => self
                .0
                .link
                .lock()
                .unwrap()
                .accept(&hello, millis(), |key| self.0.hub.lock().unwrap().allowed(key))
                .ok(),
            _ => None,
        };
        let Some((session, welcome)) = registration else {
            // Do not distinguish a malformed HELLO from a rejected credential.
            let delay = Duration::from_millis(rand::random::<u64>() % 8001 + 2000);
            self.0.stopped.run_until_cancelled(sleep(delay)).await;
            return Ok(());
        };
        let entry = self
            .0
            .hub
            .lock()
            .unwrap()
            .register(self.clone(), session.client, session.lane);
        let Registered {
            lane,
            mut rx,
            mut close,
        } = match entry {
            Ok(registration) => registration,
            Err(code) => {
                timeout(CLOSE_TIMEOUT, write_frame(&mut wr, &Frame::Welcome(welcome))).await??;
                return timeout(CLOSE_TIMEOUT, write_frame(&mut wr, &Frame::Close(code))).await?;
            }
        };
        let window = (self.0.transport == Transport::WebSocket).then(Window::default);
        let mut writing = false;
        let code = tokio::select! {
            biased;
            result = &mut close => result.unwrap_or(SHUTDOWN),
            result = receive(&mut reader, &lane, window.as_ref()) => match result? {
                Some(code) => code,
                None => return Ok(()),
            },
            result = transmit(&mut wr, &mut rx, welcome, &mut writing, window.as_ref()) => return result,
        };
        // Never splice a CLOSE frame into a partially written packet. A peer
        // applying backpressure is disconnected immediately instead.
        if !writing {
            timeout(CLOSE_TIMEOUT, write_frame(&mut wr, &Frame::Close(code))).await??;
        }
        Ok(())
    }
}

async fn receive<R: AsyncRead + Unpin>(
    reader: &mut FrameReader<R>,
    lane: &hub::Lane,
    window: Option<&Window>,
) -> io::Result<Option<u8>> {
    loop {
        let frame = match timeout(IDLE_TIMEOUT, reader.read()).await {
            Err(_) => return Ok(Some(IDLE)),
            Ok(Err(err)) if err.kind() == io::ErrorKind::InvalidData => return Ok(Some(PROTOCOL)),
            Ok(Err(err)) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Ok(result) => result?,
        };
        if let (Frame::Pong(token), Some(window)) = (&frame, window) {
            window.pong(*token);
        }
        match frame {
            Frame::Close(_) => return Ok(None),
            Frame::Send { .. } | Frame::Ping(_) | Frame::Pad(_) | Frame::Pong(_) => lane.dispatch(frame),
            _ => return Ok(Some(PROTOCOL)),
        }
    }
}

async fn transmit<W: AsyncWrite + Unpin>(
    wr: &mut W,
    rx: &mut queue::Receiver,
    welcome: Vec<u8>,
    writing: &mut bool,
    window: Option<&Window>,
) -> io::Result<()> {
    let mut batch = Frame::Welcome(welcome).encode()?;
    loop {
        *writing = true;
        timeout(IDLE_TIMEOUT, async {
            wr.write_all(&batch).await?;
            wr.flush().await
        })
        .await??;
        *writing = false;
        drop(batch);
        if let Some(window) = window {
            timeout(IDLE_TIMEOUT, window.room()).await?;
        }
        batch = match timeout(KEEPALIVE, rx.recv()).await {
            Ok(Some(frames)) => frames,
            Ok(None) => return Ok(()),
            Err(_) => Frame::Ping(rand::random()).encode()?,
        };
        if let Some(token) = window.and_then(|w| w.sent(batch.len())) {
            batch.extend(Frame::Ping(token).encode()?);
        }
    }
}
