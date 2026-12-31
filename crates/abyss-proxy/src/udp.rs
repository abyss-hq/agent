//! Every datagram flow owns a connected UDP socket. A reply can only
//! come from the address authorized by the egress policy.
use crate::{Target, access::Lease, dns::udp_socket};
use anyhow::{Result, ensure};
use bytes::Bytes;
use futures_util::{SinkExt, TryStreamExt};
use meow_proxy::mux::xudp::{
    MAX_PAYLOAD_LEN, XudpAction, XudpDecoder, XudpServer, XudpTarget, encode_end, encode_reply_keep_data,
};
use sni_sniff::{Sniff, quic::Initial};
use std::{
    collections::{HashMap, VecDeque},
    io,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
    time::{Instant, timeout},
};
use tokio_util::{codec::LengthDelimitedCodec, sync::CancellationToken, task::AbortOnDropHandle};

const IDLE: Duration = Duration::from_secs(60);
const MAX_FLOWS: usize = 64;

struct Flow {
    generation: u64,
    sender: mpsc::Sender<Bytes>,
    task: AbortOnDropHandle<()>,
    discard: Option<CancellationToken>,
    touched: Instant,
}

type Reply = (u64, u32, Target, Bytes);

pub(crate) struct Flows {
    hysteria: bool,
    active: HashMap<(u32, Target), Flow>,
    send: mpsc::Sender<Reply>,
    replies: mpsc::Receiver<Reply>,
    generation: u64,
}

impl Flows {
    pub fn hysteria() -> Self {
        Self {
            hysteria: true,
            ..Self::new()
        }
    }

    fn new() -> Self {
        let (send, replies) = mpsc::channel(32);
        Self {
            hysteria: false,
            active: HashMap::new(),
            send,
            replies,
            generation: 0,
        }
    }

    /// A new session can reuse both the id and destination before a queued
    /// reply from the previous socket is delivered.
    pub async fn reply(&mut self) -> Option<(u32, Target, Bytes)> {
        while let Some((generation, sid, dst, data)) = self.replies.recv().await {
            if self
                .active
                .get(&(sid, dst.clone()))
                .is_some_and(|f| f.generation == generation)
            {
                return Some((sid, dst, data));
            }
        }
        None
    }

    async fn end(&mut self, id: u32, error: bool) {
        for (_, flow) in self.active.extract_if(|(sid, _), _| *sid == id) {
            if error && let Some(stop) = &flow.discard {
                stop.cancel();
            }
            // An End and a New may be in the same frame buffer. Release
            // the previous ownership before the new worker is started.
            flow.task.abort();
            let _ = flow.task.await;
        }
    }

    pub fn push(&mut self, lease: &Arc<Lease>, sid: u32, dst: Target, data: Bytes) {
        self.datagram(lease, sid, dst, data, None);
    }

    fn datagram(
        &mut self,
        lease: &Arc<Lease>,
        sid: u32,
        dst: Target,
        data: Bytes,
        resume: Option<(&crate::resume::Pool, [u8; 8])>,
    ) {
        let key = (sid, dst.clone());
        if let Some(flow) = self.active.get_mut(&key)
            && !flow.sender.is_closed()
        {
            flow.touched = Instant::now();
            let _ = flow.sender.try_send(data);
            return;
        }
        if self.hysteria {
            // HY2 keeps active destinations even at capacity. Only their
            // socket tasks know whether a datagram just arrived from upstream.
            if self.active.len() >= 256 {
                self.active.retain(|_, flow| !flow.sender.is_closed());
                if self.active.len() >= 256 {
                    return;
                }
            }
        } else if self.active.len() >= MAX_FLOWS
            && let Some((old, _)) = self.active.iter().min_by_key(|(_, v)| v.touched)
            && let Some(flow) = self.active.remove(&old.clone())
            && let Some(stop) = &flow.discard
        {
            stop.cancel();
        }
        let (sender, mut input) = mpsc::channel::<Bytes>(if self.hysteria { 32 } else { 8 });
        let _ = sender.try_send(data);
        self.generation = self.generation.wrapping_add(1);
        let generation = self.generation;
        let send = self.send.clone();
        let tracker = lease.accounts.tasks.clone();
        let lease = lease.clone();
        let resume = resume.map(|(pool, id)| (pool.clone(), id, CancellationToken::new()));
        let discard = resume.as_ref().map(|(_, _, stop)| stop.clone());
        let task = tracker.spawn(async move {
            let Ok(policy) = lease.egress() else { return };
            let lookup = policy.addresses(&lease.route.device, &dst, false);
            let Ok(Ok(addresses)) = timeout(Duration::from_secs(8), lookup).await else {
                return;
            };
            let mut first = VecDeque::new();
            if policy.inspect_name(&lease.route.device, &dst)
                && let Some(name) = quic_name(&mut input, &mut first).await
                && policy.refuses(&lease.route.device, &name)
            {
                // A retry may include only one fragment of the ClientHello.
                // Keep the rejection for this session and destination until
                // it closes or goes idle. A new session gets its own check.
                drop(first);
                drop(policy);
                drop(lease);
                while let Ok(Some(_)) = timeout(IDLE, input.recv()).await {}
                return;
            }
            let block_torrents = policy.block_torrents;
            let (mut ticket, mut connected) =
                match resume.and_then(|(pool, id, stop)| pool.claim(&lease, &policy, id, &dst, &addresses, stop)) {
                    Some((ticket, socket)) => (Some(ticket), socket),
                    None => (None, None),
                };
            drop(policy);
            if connected.is_none() {
                for address in addresses {
                    if let Ok(socket) = udp_socket(address).await {
                        connected = Some(Arc::new(socket));
                        break;
                    }
                }
            }
            let Some(socket) = connected else { return };
            let mut buf = vec![0; 65535];
            let mut sent = false;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(IDLE) => break,
                    uplink = async {
                        match first.pop_front() {
                            Some(packet) => Some(packet),
                            None => input.recv().await,
                        }
                    } => {
                        let Some(p) = uplink else { return };
                        if block_torrents && utp_syn(&p) {
                            continue;
                        }
                        let Ok(n) = socket.send(&p).await else { break };
                        if !sent && let Some(ticket) = &mut ticket {
                            ticket.sent(&socket);
                        }
                        sent = true;
                        lease.meter.add_up(n);
                    }
                    result = socket.recv(&mut buf), if sent => {
                        let Ok(n) = result else { break };
                        let reply = (generation, sid, dst.clone(), Bytes::copy_from_slice(&buf[..n]));
                        if send.send(reply).await.is_err() { return; }
                    }
                }
            }
            // A timeout or socket error ends the flow. A carrier teardown
            // drops the worker directly and leaves its ticket reusable.
            if let Some(ticket) = ticket {
                ticket.discard();
            }
        });
        self.active.insert(
            key,
            Flow {
                generation,
                task: AbortOnDropHandle::new(task),
                discard,
                sender,
                touched: Instant::now(),
            },
        );
    }
}

// BEP 29 µTP starts with an ST_SYN, version 1, no timestamp
// difference or payload. Recognize only valid extension lengths to avoid
// rejecting unrelated datagrams with the same leading byte.
fn utp_syn(packet: &[u8]) -> bool {
    if packet.len() < 20 || packet[0] != 0x41 || packet[8..12] != [0; 4] {
        return false;
    }
    let mut kind = packet[1];
    let mut remaining = &packet[20..];
    while kind != 0 {
        let [next, len, tail @ ..] = remaining else {
            return false;
        };
        let count = usize::from(*len);
        if !(matches!((kind, count), (2, 8)) || kind == 1 && count >= 4 && count.is_multiple_of(4)) {
            return false;
        }
        let Some(rest) = tail.get(count..) else { return false };
        remaining = rest;
        kind = *next;
    }
    remaining.is_empty()
}

/// Keep datagrams untouched until a split QUIC ClientHello has been read.
/// The name only affects admission. The connected socket still uses the
/// original destination, including when the name belongs to a shared CDN.
/// Unknown traffic follows the normal IP policy, as it does for TCP.
async fn quic_name(input: &mut mpsc::Receiver<Bytes>, first: &mut VecDeque<Bytes>) -> Option<String> {
    let mut hello = Initial::new();
    let mut bytes = 0;
    timeout(crate::egress::INSPECTION_TIMEOUT, async {
        for _ in 0..8 {
            let packet = input.recv().await?;
            bytes += packet.len();
            first.push_back(packet);
            if bytes > 24 * 1024 {
                break;
            }
            match hello.push(first.back()?) {
                Sniff::Done(found) => return found.name,
                Sniff::NotIt => break,
                Sniff::NeedMore => {}
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

fn target(addr: &XudpTarget) -> Target {
    let (ip, name, port) = addr.metadata_parts();
    Target {
        host: ip.map(|a| a.to_string()).unwrap_or_else(|| name.to_string()),
        port,
    }
}

pub async fn xudp<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    lease: &Arc<Lease>,
    pool: &crate::resume::Pool,
) -> Result<()> {
    let mut decoder = XudpDecoder::new();
    let mut sessions = XudpServer::new();
    let mut flows = Flows::new();
    let mut targets = HashMap::new();
    let mut ids = HashMap::new();
    let mut buf = vec![0; 16384];
    loop {
        tokio::select! {
            _ = tokio::time::sleep(IDLE * 2) => return Ok(()),
            result = io.read(&mut buf) => {
                let n = result?;
                if n == 0 {
                    ensure!(!decoder.mid_frame(), "truncated XUDP");
                    return Ok(());
                }
                decoder.feed(&buf[..n])?;
                while let Some(frame) = decoder.next_frame() {
                    let Some(action) = sessions.handle_frame(frame)? else { continue };
                    let (sid, addr, packet) = match action {
                        XudpAction::NewSession { session_id, target, first_datagram, global_id } => {
                            if let Some(id) = global_id.filter(|id| *id != [0; 8]) {
                                ids.insert(session_id, id);
                            }
                            (session_id, target, first_datagram)
                        }
                        XudpAction::Datagram { session_id, target, payload } => (session_id, target, Some(payload)),
                        XudpAction::SessionEnd { session_id, remote_error } => {
                            flows.end(session_id as u32, remote_error).await;
                            ids.remove(&session_id);
                            targets.retain(|(id, _), _| *id != session_id as u32);
                            continue;
                        }
                        XudpAction::ReplyEnd { session_id } => {
                            io.write_all(&encode_end(session_id, false)).await?;
                            io.flush().await?;
                            continue;
                        }
                    };
                    if let Some(payload) = packet {
                        let dst = target(&addr);
                        let resume = ids.get(&sid).map(|id| (pool, *id));
                        flows.datagram(lease, sid as u32, dst.clone(), payload, resume);
                        targets.insert((sid as u32, dst), addr);
                        if targets.len() > MAX_FLOWS {
                            targets.retain(|k, _| flows.active.contains_key(k));
                        }
                    }
                }
            }
            Some((id, dst, packet)) = flows.reply() => {
                let Some(addr) = targets.get(&(id, dst)) else { continue };
                if packet.len() <= MAX_PAYLOAD_LEN
                    && let Some(frame) = encode_reply_keep_data(id as u16, Some(addr), &packet)
                {
                    io.write_all(&frame).await?;
                    io.flush().await?;
                    lease.meter.add_down(packet.len());
                }
            }
        }
    }
}

pub async fn plain<S: AsyncRead + AsyncWrite + Unpin>(io: S, lease: &Arc<Lease>, dst: Target) -> Result<()> {
    let mut packets = LengthDelimitedCodec::builder()
        .length_field_type::<u16>()
        .new_framed(io);
    let mut flows = Flows::new();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(IDLE * 2) => return Ok(()),
            packet = packets.try_next() => {
                let data = packet?.ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
                flows.push(lease, 0, dst.clone(), data.freeze());
            }
            Some((_, _, data)) = flows.reply() => {
                packets.send(&data[..]).await?;
                lease.meter.add_down(data.len());
            }
        }
    }
}
