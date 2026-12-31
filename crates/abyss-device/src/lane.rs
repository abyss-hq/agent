//! One queue per authenticated Relay. While trying a Forwarder a second
//! stream may register the same lane, but only WELCOME transfers the queue.
use super::{Command, DeviceHandle, key, unix};
use abyss_core::TcpMonitor;
use abyss_protocol::DeviceMapRelay;
use abyss_wire::stream::{FrameReader, read_frame, write_frame};
use abyss_wire::{Frame, link};
use anyhow::{Result, anyhow, bail};
use std::{
    collections::VecDeque,
    future::Future,
    io::Cursor,
    sync::{Arc, Mutex, MutexGuard},
    time::SystemTime,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split},
    sync::{Notify, mpsc, watch},
    task::JoinSet,
    time::{Duration, Instant, sleep, sleep_until, timeout},
};

const CONNECT: Duration = Duration::from_secs(2);
const HANDSHAKE: Duration = Duration::from_secs(15);
const PROBES: u8 = 2;
const RESET: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_millis(500);
const MAX_RETRY: Duration = Duration::from_secs(10);

fn jitter(base: Duration, ceiling: Duration) -> Duration {
    base.mul_f64(0.8 + rand::random::<f64>() * 0.4).min(ceiling)
}

pub(super) fn equivalent(a: &DeviceMapRelay, b: &DeviceMapRelay) -> bool {
    a.path == b.path
        && a.id == b.id
        && a.key == b.key
        && a.token == b.token
        && a.reality == b.reality
        && a.url == b.url
        && a.entrances == b.entrances
}

/// One generation per set of credentials. A retiring worker cannot record
/// failures or deliver a late WELCOME to an unrelated replacement lane.
#[derive(Clone)]
pub(super) struct Slot {
    pub relay: DeviceMapRelay,
    stats: Arc<Mutex<Counters>>,
    kick: Arc<Notify>,
}

#[derive(Default)]
pub(super) struct Counters {
    pub state: &'static str,
    pub since: Option<SystemTime>,
    pub connects: u64,
    pub failures: u64,
    pub last_error: Option<&'static str>,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub drops: u64,
    pub inbound_drops: u64,
    pub entrance_tries: u64,
    pub entrance_changes: u64,
    pub writes: u64,
    pub write_bytes: u64,
    pub write_wait_us: u64,
}

impl Slot {
    pub fn new(relay: DeviceMapRelay, old: &[Self]) -> Self {
        if let Some(existing) = old.iter().find(|s| equivalent(&s.relay, &relay)) {
            return Self {
                relay,
                ..existing.clone()
            };
        }
        Self {
            relay,
            stats: Arc::new(Mutex::new(Counters {
                state: "idle",
                since: Some(SystemTime::now()),
                ..Default::default()
            })),
            kick: Arc::new(Notify::new()),
        }
    }
    pub fn current(&self, map: &[Self]) -> bool {
        map.iter().any(|s| Arc::ptr_eq(&self.stats, &s.stats))
    }
    pub fn counters(&self) -> MutexGuard<'_, Counters> {
        self.stats.lock().unwrap()
    }
    pub fn kick(&self) {
        self.kick.notify_waiters();
    }
    fn connecting(&self) {
        let mut c = self.counters();
        c.state = "connecting";
        c.since = Some(SystemTime::now());
    }
    fn failed(&self, reason: &'static str) {
        // Transport errors can carry addresses and authentication material.
        let mut c = self.counters();
        c.state = "down";
        c.since = Some(SystemTime::now());
        c.failures += 1;
        c.last_error = Some(reason);
    }
}

pub(super) struct Sender {
    pub tx: abyss_wire::queue::Sender,
    pub slot: Slot,
}

impl Sender {
    pub fn send(&self, frame: Frame) -> bool {
        let Frame::Send { ref payload, .. } = frame else {
            return false;
        };
        let bytes = payload.len();
        let mut c = self.slot.counters();
        if self.tx.try_send(frame).is_err() {
            c.drops += 1;
            return false;
        }
        c.tx_frames += 1;
        c.tx_bytes += bytes as u64;
        true
    }
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

#[derive(Clone)]
pub(super) struct Live {
    pub entrance: usize,
    pub since: Instant,
    pub delay: Duration,
    pub tcp: TcpMonitor,
}

struct Connection<S> {
    input: Input<S>,
    writer: WriteHalf<S>,
    writing: Option<Batch>,
    max_payload: usize,
    sent: Instant,
    replies: VecDeque<Frame>,
}

// Keep the cursor on this stream while polling its reader, watchdog and
// alternate entrance. A failed detour must resume a partial record exactly
// once. A successful one transfers only frames still waiting in the queue.
struct Batch {
    bytes: Cursor<Vec<u8>>,
    started: Instant,
    started_waiting: bool,
}

impl Batch {
    async fn finish(&mut self, writer: &mut (impl AsyncWrite + Unpin)) -> std::io::Result<()> {
        writer.write_all_buf(&mut self.bytes).await?;
        writer.flush().await
    }
}

struct Input<S> {
    live: Live,
    reader: FrameReader<ReadHalf<S>>,
    interval: Duration,
    received: Instant,
    unanswered: u8,
    acknowledged: u64,
    waiting: Option<Instant>,
    pending: VecDeque<(u64, Instant)>,
    rtts: [Duration; 4],
}

impl<S: AsyncRead + AsyncWrite + Unpin> Input<S> {
    fn patience(&self) -> Duration {
        Duration::from_secs(1).max(2 * *self.rtts.iter().max().unwrap())
    }

    async fn receive(&mut self, queue: &Queue) -> Result<Option<Frame>> {
        let frame = self.reader.read().await?;
        self.received = Instant::now();
        self.unanswered = 0;
        self.waiting = None;
        let path = queue.path;
        let id = queue.id;
        match frame {
            Frame::Ping(t) => return Ok(Some(Frame::Pong(t))),
            Frame::Pong(t) => {
                if let Some(idx) = self.pending.iter().position(|(token, _)| *token == t) {
                    let sent = self.pending[idx].1;
                    self.pending.drain(..=idx);
                    self.rtts.rotate_right(1);
                    self.live.delay = self.received.duration_since(sent);
                    self.rtts[0] = self.live.delay;
                    queue.live.send_replace(self.live.clone());
                }
            }
            Frame::Pad(_) => {}
            Frame::Recv { key, lane, payload } => {
                queue.inbound(key, lane, payload);
            }
            Frame::PeerGone(key) => {
                let _ = queue.tx.try_send(Command::Offline { path, id, key });
            }
            Frame::Close(code) => bail!("relay closed lane ({code})"),
            _ => bail!("unexpected relay frame"),
        }
        Ok(None)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    fn control(&mut self, frame: Frame) -> Result<()> {
        if let Frame::Ping(token) = &frame {
            if self.input.pending.len() == 8 {
                self.input.pending.pop_front();
            }
            self.input.pending.push_back((*token, Instant::now()));
        }
        self.write(frame.encode()?, matches!(frame, Frame::Ping(_)));
        Ok(())
    }

    fn write(&mut self, bytes: Vec<u8>, expect_reply: bool) {
        debug_assert!(self.writing.is_none());
        let started = Instant::now();
        let started_waiting = expect_reply && self.input.waiting.is_none();
        if started_waiting {
            self.input.waiting = Some(started);
        }
        self.writing = Some(Batch {
            bytes: Cursor::new(bytes),
            started,
            started_waiting,
        });
    }

    fn written(&mut self, queue: &Queue) {
        let batch = self.writing.take().unwrap();
        let mut stats = queue.slot.counters();
        stats.write_wait_us += batch.started.elapsed().as_micros() as u64;
        stats.writes += 1;
        stats.write_bytes += batch.bytes.position();
        self.sent = Instant::now();
        // Give a completed write its full reply interval, unless a frame
        // received during that write has already cleared the suspicion.
        if batch.started_waiting && self.input.waiting.is_some() {
            self.input.waiting = Some(self.sent);
        }
    }

    fn reply_later(&mut self, frame: Frame) {
        if self.replies.len() < 1024 {
            self.replies.push_back(frame);
        }
    }

    // During registration the relay may replace the old stream before the
    // WELCOME bytes arrive. EOF must not cancel an already sent HELLO.
    async fn alongside<T>(
        &mut self,
        queue: &Queue,
        work: impl Future<Output = T>,
        cancel_if_heard: bool,
    ) -> (Option<T>, bool) {
        tokio::pin!(work);
        let mut alive = true;
        loop {
            tokio::select! {
                result = &mut work => return (Some(result),alive),
                result = self.input.receive(queue), if alive => match result {
                    Ok(reply) => {
                        if let Some(frame) = reply {
                            self.reply_later(frame);
                        }
                        if cancel_if_heard {
                            return (None, alive);
                        }
                    }
                    Err(_) => alive = false,
                }
            }
        }
    }
}

#[derive(Clone)]
struct Queue {
    path: u8,
    id: u64,
    tx: mpsc::Sender<Command>,
    live: watch::Sender<Live>,
    slot: Slot,
}
impl Queue {
    fn inbound(&self, key: abyss_wire::Key, lane: u8, payload: Vec<u8>) {
        let mut counters = self.slot.counters();
        counters.rx_frames += 1;
        counters.rx_bytes += payload.len() as u64;
        if self
            .tx
            .try_send(Command::Inbound {
                path: self.path,
                id: self.id,
                key,
                lane,
                payload,
            })
            .is_err()
        {
            counters.inbound_drops += 1;
        }
    }
}

impl DeviceHandle {
    fn relay(&self, path: u8) -> Result<Slot> {
        self.relays
            .borrow()
            .iter()
            .find(|d| d.relay.path == path)
            .cloned()
            .ok_or_else(|| anyhow!("unknown relay path"))
    }

    async fn register<S>(
        &self,
        relay: &DeviceMapRelay,
        entrance: usize,
        (mut stream, tcp): (S, TcpMonitor),
    ) -> Result<Connection<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let transport = if relay.url.is_empty() {
            link::Transport::Reality
        } else {
            link::Transport::WebSocket
        };
        let (pending, hello) = link::begin(
            transport,
            **self.private,
            key(&relay.key)?,
            key(&relay.token)?,
            relay.path,
            unix().as_millis() as i64,
        )?;
        let greeted = Instant::now();
        write_frame(&mut stream, &Frame::Hello(hello)).await?;
        let Frame::Welcome(welcome) = read_frame(&mut stream).await? else {
            bail!("expected WELCOME")
        };
        let session = pending.finish(&welcome)?;
        let (rd, writer) = split(stream);
        let since = Instant::now();
        Ok(Connection {
            writer,
            writing: None,
            max_payload: usize::from(session.max_payload),
            sent: since,
            replies: VecDeque::new(),
            input: Input {
                live: Live {
                    entrance,
                    since,
                    delay: Duration::ZERO,
                    tcp,
                },
                reader: FrameReader::new(rd),
                interval: Duration::from_secs(if session.keepalive == 0 {
                    5
                } else {
                    session.keepalive.into()
                }),
                received: since,
                unanswered: 0,
                acknowledged: 0,
                waiting: None,
                pending: VecDeque::new(),
                rtts: [
                    since.duration_since(greeted),
                    Duration::ZERO,
                    Duration::ZERO,
                    Duration::ZERO,
                ],
            },
        })
    }

    /// Register a single supplied stream. For a managed connection with a
    /// choice of entrances use maintain() instead.
    pub async fn attach<S>(&self, path: u8, stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let slot = self.relay(path)?;
        let run = async {
            slot.connecting();
            let current = timeout(
                HANDSHAKE,
                self.register(&slot.relay, 0, (stream, TcpMonitor::default())),
            )
            .await
            .map_err(anyhow::Error::from)
            .and_then(|v| v)
            .inspect_err(|_| slot.failed("registration failed"))?;
            self.serve(&slot, current, 1, &mut 0, &|_, _| std::future::pending())
                .await
                .inspect_err(|_| slot.failed("connection lost"))
        };
        let mut maps = self.relays.clone();
        tokio::select! {
            biased;
            _=self.tx.closed()=>Ok(()),
            _=maps.wait_for(|map|!slot.current(map))=>Ok(()),
            result=run=>result,
        }
    }

    /// Maintain a single relay slot across outages and signed map updates.
    /// Index zero is the relay itself, followed by Forwarders in map order.
    pub async fn maintain<S, F, D>(&self, path: u8, dial: D) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: Future<Output = Result<S>>,
        D: Fn(DeviceMapRelay, usize) -> F,
    {
        self.maintain_monitored(path, |relay, index| {
            let stream = dial(relay, index);
            async move { Ok((stream.await?, TcpMonitor::default())) }
        })
        .await
    }

    /// Switch the TCP observations along with the authenticated stream.
    pub async fn maintain_monitored<S, F, D>(&self, path: u8, dial: D) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: Future<Output = Result<(S, TcpMonitor)>>,
        D: Fn(DeviceMapRelay, usize) -> F,
    {
        let mut maps = self.relays.clone();
        loop {
            let slot = maps.borrow_and_update().iter().find(|d| d.relay.path == path).cloned();
            let Some(slot) = slot else { return Ok(()) };
            let relay = &slot.relay;
            let entrances = 1 + relay.entrances.len();
            let run = async {
                let mut next = 0;
                let mut preferred = 0;
                let mut delay = RETRY;
                let mut patience = CONNECT;
                let mut wait = jitter(patience, HANDSHAKE);
                loop {
                    slot.connecting();
                    // Only this attempt and its own pause can receive a kick.
                    // A stale wake must not shorten the next backoff.
                    let kick = slot.kick.notified();
                    let attempt = async {
                        let stream = timeout(wait, dial(relay.clone(), next)).await??;
                        self.register(relay, next, stream).await
                    };
                    let ready = if let Ok(Ok(current)) = timeout(HANDSHAKE, attempt).await {
                        let start = Instant::now();
                        // Only an authenticated stream defines the retry round.
                        // A successful detour can change this while serving.
                        preferred = next;
                        if self
                            .serve(&slot, current, entrances, &mut preferred, &dial)
                            .await
                            .is_err()
                        {
                            slot.failed("connection lost");
                        }
                        next = (preferred + 1) % entrances;
                        patience = CONNECT;
                        Some(start.elapsed())
                    } else {
                        slot.failed("registration failed");
                        next = (next + 1) % entrances;
                        if next != preferred {
                            continue;
                        }
                        patience = (patience * 2).min(HANDSHAKE);
                        None
                    };
                    wait = jitter(patience, HANDSHAKE);
                    let pause = if ready.is_some_and(|d| d >= RESET) {
                        delay = RETRY;
                        Duration::ZERO
                    } else {
                        let pause = jitter(delay, MAX_RETRY);
                        delay = (delay * 2).min(MAX_RETRY);
                        pause
                    };
                    // Everyone loses a restarted Relay at the same time.
                    // Even urgent retries keep a small independent delay.
                    let retry = Instant::now() + pause;
                    if ready.is_some() {
                        sleep(RETRY.mul_f64(rand::random())).await;
                    }
                    if retry > Instant::now() && tokio::time::timeout_at(retry, kick).await.is_ok() {
                        delay = RETRY;
                    }
                }
            };
            tokio::pin!(run);
            loop {
                tokio::select! {
                    biased;
                    _ = self.tx.closed() => return Ok(()),
                    update = maps.changed() => {
                        if update.is_err() { return Ok(()) }
                        if !slot.current(&maps.borrow_and_update()) {
                            break;
                        }
                    }
                    _ = &mut run => return Ok(()),
                }
            }
        }
    }

    // Leave outbound frames in the bounded lane queue while connecting.
    // Before HELLO any answer from the old connection cancels the detour.
    // After HELLO the old connection can no longer be assumed to be live.
    async fn detour<S, F, D>(
        &self,
        relay: &DeviceMapRelay,
        current: &mut Connection<S>,
        queue: &Queue,
        tried: usize,
        dial: &D,
    ) -> Result<Option<Connection<S>>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        F: Future<Output = Result<(S, TcpMonitor)>>,
        D: Fn(DeviceMapRelay, usize) -> F,
    {
        let wait = current.input.patience();
        let limit = (wait * 4).min(HANDSHAKE);
        let deadline = Instant::now() + limit;
        let connect = timeout((wait * 2).min(limit), dial(relay.clone(), tried));
        let (result, mut alive) = current.alongside(queue, connect, true).await;
        if let Some(Ok(Ok(stream))) = result {
            let hello = tokio::time::timeout_at(deadline, self.register(relay, tried, stream));
            let (result, heard) = if alive {
                current.alongside(queue, hello, false).await
            } else {
                (Some(hello.await), false)
            };
            alive = heard;
            if let Some(Ok(Ok(next))) = result {
                return Ok(Some(next));
            }
        }
        if !alive {
            bail!("lost relay during entrance change")
        }
        Ok(None)
    }

    async fn serve<S, F, D>(
        &self,
        slot: &Slot,
        mut current: Connection<S>,
        entrances: usize,
        preferred: &mut usize,
        dial: &D,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: Future<Output = Result<(S, TcpMonitor)>>,
        D: Fn(DeviceMapRelay, usize) -> F,
    {
        let relay = &slot.relay;
        let id = rand::random();
        let (tx, mut rx) = abyss_wire::queue::channel(1024, 1 << 20);
        let (live, state) = watch::channel(current.input.live.clone());
        let queue = Queue {
            path: relay.path,
            id,
            tx: self.tx.clone(),
            live,
            slot: slot.clone(),
        };
        {
            let mut c = slot.counters();
            c.connects += 1;
            c.state = "ready";
            c.since = Some(SystemTime::now());
        }
        self.tx
            .send(Command::Connect {
                slot: Box::new(slot.clone()),
                id,
                tx,
                state,
            })
            .await
            .map_err(|_| anyhow!("device stopped"))?;
        let mut draining = JoinSet::<()>::new();
        let mut tried = current.input.live.entrance;
        let mut backoff = RETRY;
        let mut last_attempt = None;
        let mut retry = Instant::now();
        loop {
            let input = &mut current.input;
            let busy = current.writing.is_some();
            // A blocked write cannot put a PING ahead of a partial record.
            // Wait out the remaining probe intervals while still reading.
            let intervals = if busy {
                1 + u32::from(PROBES - input.unanswered)
            } else {
                1
            };
            let quiet = (input.waiting.unwrap_or(input.received) + input.patience() * intervals).max(retry);
            let limit = current.max_payload;
            let frame = tokio::select! {
                _ = sleep_until(input.received + input.interval * 3) => bail!("relay keepalive expired"),
                result = async { current.writing.as_mut().unwrap().finish(&mut current.writer).await }, if busy => {
                    result?;
                    current.written(&queue);
                    continue;
                },
                _ = sleep_until(current.sent + input.interval), if !busy => Frame::Ping(rand::random()),
                _ = std::future::ready(()), if !busy && !current.replies.is_empty() => current.replies.pop_front().unwrap(),
                _ = draining.join_next(), if !draining.is_empty() => continue,
                message = rx.recv_limited(limit), if !busy => {
                    let Some((batch, dropped)) = message else { return Ok(()) };
                    if dropped > 0 {
                        slot.counters().drops += dropped;
                    }
                    if !batch.is_empty() {
                        current.write(batch, true);
                    }
                    continue;
                },
                // A fresh PING must not overtake the replies accumulated
                // during the last write. A blocked write still pumps input.
                result = input.receive(&queue), if busy || current.replies.is_empty() => match result? {
                    Some(reply) if busy => {
                        current.reply_later(reply);
                        continue;
                    }
                    Some(reply) => reply,
                    None => continue,
                },
                _ = sleep_until(quiet), if entrances > 1 && input.waiting.is_some() => {
                    if input.live.tcp.underway(&mut input.acknowledged) {
                        retry = Instant::now() + input.patience();
                        continue;
                    }
                    if !busy && input.unanswered < PROBES {
                        input.unanswered += 1;
                        input.waiting = None;
                        Frame::Ping(rand::random())
                    } else {
                        if last_attempt.is_none_or(|at: Instant| at.elapsed() > RESET) {
                            backoff = RETRY;
                            tried = input.live.entrance;
                        }
                        last_attempt = Some(Instant::now());
                        tried = (tried + 1) % entrances;
                        if tried == input.live.entrance {
                            tried = (tried + 1) % entrances;
                        }
                        slot.counters().entrance_tries += 1;
                        if let Some(mut next) = self.detour(relay, &mut current, &queue, tried, dial).await? {
                            // WELCOME hands over the existing lane. Connected
                            // duration and lane count survive an entrance move.
                            next.input.live.since = current.input.live.since;
                            let mut old = std::mem::replace(&mut current, next).input.reader;
                            {
                                let mut counters = slot.counters();
                                counters.entrance_changes += 1;
                            }
                            *preferred = current.input.live.entrance;
                            queue.live.send_replace(current.input.live.clone());
                            let drain = queue.clone();
                            draining.spawn(async move {
                                let _ = timeout(Duration::from_secs(2), async {
                                    // Deliver in-flight packets. The retired stream's
                                    // PONG and PEER_GONE describe its old registration.
                                    while let Ok(frame) = old.read().await {
                                        match frame {
                                            Frame::Recv { key, lane, payload } => drain.inbound(key, lane, payload),
                                            Frame::Ping(_) | Frame::Pong(_) | Frame::PeerGone(_) | Frame::Pad(_) => {}
                                            _ => break,
                                        }
                                    }
                                }).await;
                            });
                            retry = Instant::now();
                            backoff = RETRY;
                        } else {
                            retry = Instant::now() + jitter(backoff, MAX_RETRY);
                            backoff = (backoff * 2).min(MAX_RETRY);
                        }
                        continue;
                    }
                }
            };
            current.control(frame)?;
        }
    }
}
