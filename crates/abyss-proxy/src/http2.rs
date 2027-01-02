//! VLESS over gRPC and XHTTP on an authenticated REALITY connection.
//! A split upload starts on one ingress address. A later packet may move
//! between direct addresses only with independent VLESS authentication.
use crate::{
    Accounts,
    access::Lease,
    egress,
    exits::{Exit, Exits},
};
use abyss_wire::vless;
use anyhow::{Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::{RecvStream, SendStream, server::SendResponse};
use http::{Method, Request, Response};
use prost::Message;
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::task::AbortOnDropHandle;
use uuid::Uuid;

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub enum Transport {
    #[default]
    Tcp,
    Grpc {
        service: String,
    },
    Xhttp {
        path: String,
        mode: String,
    },
    /// Without REALITY, as another server ends TLS in front.
    WebSocket {
        path: String,
    },
}

impl Transport {
    pub(crate) fn validate(&self) -> Result<()> {
        match self {
            Self::Tcp => {}
            Self::WebSocket { path } => {
                ensure!(path.starts_with('/') && !path.contains('?'), "invalid WebSocket path");
            }
            Self::Grpc { service } => ensure!(!service.is_empty(), "missing gRPC service"),
            Self::Xhttp { path, mode } => {
                ensure!(path.starts_with('/') && !path.contains('?'), "invalid XHTTP path");
                ensure!(
                    matches!(mode.as_str(), "auto" | "stream-one" | "stream-up" | "packet-up"),
                    "invalid XHTTP mode"
                );
            }
        }
        Ok(())
    }

    pub(crate) fn is_http(&self) -> bool {
        matches!(self, Self::Grpc { .. } | Self::Xhttp { .. })
    }

    /// Whether a request opens a tunnel of this gRPC service.
    pub(crate) fn is_method(&self, method: &Method, path: &str) -> bool {
        let Self::Grpc { service } = self else { return false };
        method == Method::POST
            && below(&format!("/{service}"), path).is_some_and(|name| matches!(name, "/Tun" | "/TunMulti"))
    }
}

/// What a path has after the one of an XHTTP profile, if it is below that.
pub(crate) fn below<'a>(base: &str, path: &'a str) -> Option<&'a str> {
    path.strip_prefix(base.trim_end_matches('/'))
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
}

#[derive(Clone, PartialEq, Message)]
struct Hunk {
    #[prost(bytes = "bytes", repeated, tag = "1")]
    data: Vec<Bytes>,
}

const MAX_BODY: usize = 1024 * 1024;
const INTRO: Duration = Duration::from_secs(12);

type SessionId = (u64, String);
enum Upload {
    Stream(RecvStream),
    Packet(u64, Packet),
}

// A POST can arrive before its GET, or wait for an earlier sequence
// number. Charge its bytes through both queues until they reach VLESS.
struct Packet {
    source: Accounts,
    data: Bytes,
    _capacity: OwnedSemaphorePermit,
}

#[derive(PartialEq, Eq)]
enum UploadKind {
    Stream,
    Packet,
}

struct Binding {
    origin: u64,
    header: OnceLock<Accounts>,
    owner: watch::Sender<Option<Weak<Lease>>>,
}

impl Binding {
    fn accepts(&self, source: &Accounts) -> bool {
        let moving = source.split_path().id != self.origin;
        match self.owner.borrow().as_ref() {
            None => !moving,
            Some(lease) => lease
                .upgrade()
                .is_some_and(|owner| source.permits_upload(&owner, moving)),
        }
    }
}

struct Slot {
    binding: Arc<Binding>,
    _path: Arc<crate::access::HttpPath>,
    tx: mpsc::Sender<Upload>,
    rx: Option<mpsc::Receiver<Upload>>,
    pending: Option<AbortOnDropHandle<()>>,
    kind: Option<UploadKind>,
}

#[derive(Clone)]
pub(crate) struct Sessions {
    slots: Arc<Mutex<HashMap<SessionId, Slot>>>,
    bytes: Arc<Semaphore>,
    pub(crate) udp: crate::resume::Pool,
}

impl Default for Sessions {
    fn default() -> Self {
        Self {
            slots: Arc::default(),
            bytes: Arc::new(Semaphore::new(64 * MAX_BODY)),
            udp: Default::default(),
        }
    }
}

struct Download(Sessions, SessionId);
impl Drop for Download {
    fn drop(&mut self) {
        self.0.slots.lock().unwrap().remove(&self.1);
    }
}

impl Sessions {
    fn slot<T>(
        &self,
        id: &SessionId,
        accounts: &Accounts,
        continuation: bool,
        run: impl FnOnce(&mut Slot) -> Result<T>,
    ) -> Result<T> {
        let path = accounts.split_path();
        let mut slots = self.slots.lock().unwrap();
        ensure!(!path.stop.is_cancelled(), "entrance changed");
        // New sessions and the first POST require the same ingress. Only
        // a packet of a uniquely identified, live split can roam. A local
        // session always owns its own sequence space.
        if continuation && !slots.contains_key(id) && Uuid::parse_str(&id.1).is_ok_and(|id| id.as_bytes()[6] >> 4 == 4)
        {
            let mut candidates = slots.iter_mut().filter(|((_, name), slot)| {
                *name == id.1 && slot.kind == Some(UploadKind::Packet) && slot.binding.accepts(accounts)
            });
            if let Some((_, slot)) = candidates.next() {
                ensure!(candidates.next().is_none(), "ambiguous split session");
                return run(slot);
            }
        }
        ensure!(slots.len() < 512 || slots.contains_key(id), "too many split requests");
        let slot = slots.entry(id.clone()).or_insert_with(|| {
            let (tx, rx) = mpsc::channel(8);
            Slot {
                binding: Arc::new(Binding {
                    origin: path.id,
                    header: OnceLock::new(),
                    owner: watch::channel(None).0,
                }),
                _path: path.clone(),
                tx,
                rx: Some(rx),
                pending: None,
                kind: None,
            }
        });
        let result = run(slot)?;
        if slot.rx.is_none() {
            slot.pending = None;
        } else if slot.pending.is_none() {
            // Nobody has claimed this upload. Release it even if no more
            // requests ever arrive. A later owner can reuse the same id.
            let table = Arc::downgrade(&self.slots);
            let id = id.clone();
            let tx = slot.tx.clone();
            slot.pending = Some(AbortOnDropHandle::new(accounts.tasks.spawn(async move {
                tokio::select! {
                    _ = sleep(INTRO) => {},
                    _ = path.stop.cancelled() => {},
                }
                if let Some(table) = table.upgrade() {
                    let mut slots = table.lock().unwrap();
                    if slots.get(&id).is_some_and(|s| s.rx.is_some() && s.tx.same_channel(&tx)) {
                        slots.remove(&id);
                    }
                }
            })));
        }
        Ok(result)
    }

    async fn read_packet(&self, body: &mut RecvStream, source: &Accounts) -> Result<Packet> {
        let mut data = BytesMut::new();
        let mut capacity = self.bytes.clone().try_acquire_many_owned(0)?;
        // Bound a stalled body, not a slow one.
        while let Some(chunk) = timeout(INTRO, body.data()).await? {
            let chunk = chunk?;
            ensure!(data.len() + chunk.len() <= MAX_BODY, "packet too large");
            capacity.merge(self.bytes.clone().try_acquire_many_owned(chunk.len() as u32)?);
            data.extend_from_slice(&chunk);
            body.flow_control().release_capacity(chunk.len())?;
        }
        Ok(Packet {
            source: source.clone(),
            data: data.freeze(),
            _capacity: capacity,
        })
    }
}

/// A connection belongs to the profile of its first request that has one, as
/// an app has a connection of its own for each of its servers.
pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    peer: IpAddr,
    accounts: Accounts,
    exits: Exits,
) -> Result<()> {
    let mut h2 = timeout(
        INTRO,
        h2::server::Builder::new()
            .max_concurrent_streams(128)
            .max_header_list_size(32768)
            // One tunnel whose origin stops reading must not use up the
            // window shared by every other tunnel on this connection.
            .initial_window_size(1 << 20)
            .initial_connection_window_size(8 << 20)
            .handshake(io),
    )
    .await??;
    let mut carrier: Option<(Exit, Accounts)> = None;
    let mut tasks = JoinSet::new();
    loop {
        let ended = async {
            let Some((exit, accounts)) = &carrier else {
                return std::future::pending().await;
            };
            let revoked = accounts.carrier_stop();
            tokio::select! { _ = exit.stop.cancelled() => {}, _ = revoked.cancelled() => {} }
        };
        let stream = tokio::select! {
            biased;
            _ = ended => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            stream = h2.accept() => stream,
        };
        let Some(stream) = stream else { break };
        let (req, resp) = stream?;
        if carrier.is_none() {
            carrier = exits.route(req.method(), req.uri().path()).map(|exit| {
                let split = matches!(exit.transport, Transport::Xhttp { .. });
                (exit, accounts.http(peer, split))
            });
        }
        // Without an exit both halves are dropped, which resets the stream.
        if let Some((exit, accounts)) = &carrier {
            tasks.spawn(accounts.tasks.track_future(request(
                req,
                resp,
                peer,
                accounts.clone(),
                exit.transport.clone(),
                exit.sessions.clone(),
            )));
        }
    }
    Ok(())
}

fn ok(resp: &mut SendResponse<Bytes>, grpc: bool) -> Result<SendStream<Bytes>> {
    let mime = if grpc {
        "application/grpc"
    } else {
        "application/octet-stream"
    };
    Ok(resp.send_response(
        Response::builder()
            .header("content-type", mime)
            .header("cache-control", "no-store")
            .body(())?,
        false,
    )?)
}

async fn request(
    req: Request<RecvStream>,
    mut resp: SendResponse<Bytes>,
    peer: IpAddr,
    accounts: Accounts,
    transport: Transport,
    sessions: Sessions,
) -> Result<()> {
    let (parts, mut body) = req.into_parts();
    let path = parts.uri.path();
    let grpc = matches!(transport, Transport::Grpc { .. });
    match transport {
        Transport::Tcp | Transport::WebSocket { .. } => bail!("not HTTP/2"),
        Transport::Grpc { .. } => ensure!(transport.is_method(&parts.method, path), "gRPC method mismatch"),
        Transport::Xhttp { path: base, mode } => {
            let Some(rest) = below(&base, path) else {
                bail!("path mismatch")
            };
            let rest = rest.trim_matches('/');
            if !rest.is_empty() {
                let (session, seq) = match rest.split_once('/') {
                    None => (rest, None),
                    Some((id, n)) => (id, Some(n.parse::<u64>()?)),
                };
                ensure!(
                    (8..=128).contains(&session.len())
                        && session
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
                    "invalid XHTTP session"
                );
                ensure!(mode != "stream-one", "split request refused");
                let path = accounts.split_path();
                let id = (path.id, session.to_owned());
                if parts.method == Method::GET && seq.is_none() {
                    let input = sessions.slot(&id, &accounts, false, |s| {
                        let rx = s.rx.take().ok_or_else(|| anyhow::anyhow!("duplicate GET"))?;
                        Ok(Input::Split(rx, s.binding.clone()))
                    })?;
                    let _guard = Download(sessions.clone(), id);
                    return tunnel(input, ok(&mut resp, false)?, peer, accounts, false, &sessions.udp).await;
                }
                ensure!(parts.method == Method::POST, "method refused");
                let upload = if let Some(n) = seq {
                    ensure!(mode == "auto" || mode == "packet-up", "packet upload refused");
                    Upload::Packet(n, sessions.read_packet(&mut body, &accounts).await?)
                } else {
                    ensure!(mode != "packet-up", "stream upload refused");
                    Upload::Stream(body)
                };
                let tx = sessions.slot(&id, &accounts, seq.is_some_and(|n| n > 0), |slot| {
                    ensure!(slot.binding.accepts(&accounts), "upload credential mismatch");
                    ensure!(
                        slot.kind.is_none() || slot.kind == Some(UploadKind::Packet) && seq.is_some(),
                        "conflicting upload"
                    );
                    slot.kind = Some(if seq.is_some() {
                        UploadKind::Packet
                    } else {
                        UploadKind::Stream
                    });
                    Ok(slot.tx.clone())
                })?;
                // A slow origin holds its uploads here. The wait ends with the
                // session, and slot() drops one that no GET claims in time.
                tx.send(upload).await.map_err(|_| anyhow::anyhow!("session gone"))?;
                let mut reply = ok(&mut resp, false)?;
                if seq.is_none() {
                    tx.closed().await;
                }
                reply.send_data(Bytes::new(), true)?;
                return Ok(());
            }
            ensure!(
                mode != "packet-up" && parts.method == Method::POST,
                "stream-one refused"
            );
        }
    }
    tunnel(
        Input::Single(body),
        ok(&mut resp, grpc)?,
        peer,
        accounts,
        grpc,
        &sessions.udp,
    )
    .await
}

enum Input {
    Single(RecvStream),
    Split(mpsc::Receiver<Upload>, Arc<Binding>),
}

async fn read_body(mut body: RecvStream, mut tx: impl AsyncWrite + Unpin, grpc: bool) -> Result<()> {
    let mut frames = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let bytes = chunk?;
        if grpc {
            frames.extend_from_slice(&bytes);
            while frames.len() >= 5 {
                ensure!(frames[0] == 0, "unsupported compression");
                let len = u32::from_be_bytes(frames[1..5].try_into()?) as usize;
                ensure!(len <= MAX_BODY, "gRPC frame too large");
                if frames.len() < 5 + len {
                    break;
                }
                frames.advance(5);
                let msg = Hunk::decode(frames.split_to(len).freeze())?;
                for block in msg.data {
                    tx.write_all(&block).await?;
                }
            }
        } else {
            tx.write_all(&bytes).await?;
        }
        body.flow_control().release_capacity(bytes.len())?;
    }
    ensure!(frames.is_empty(), "incomplete gRPC frame");
    tx.shutdown().await?;
    Ok(())
}

async fn upload(input: Input, mut tx: impl AsyncWrite + Unpin, grpc: bool) -> Result<()> {
    let (mut rx, binding) = match input {
        Input::Single(body) => return read_body(body, tx, grpc).await,
        Input::Split(rx, binding) => (rx, binding),
    };
    let mut next = 0;
    let mut pending = BTreeMap::new();
    let mut header_left = 17usize;
    let mut grant = binding.owner.subscribe();
    while let Some(item) = rx.recv().await {
        match item {
            Upload::Stream(body) => return read_body(body, tx, false).await,
            Upload::Packet(n, packet) => {
                ensure!(
                    n >= next && n - next < 16 && pending.insert(n, packet).is_none(),
                    "invalid upload sequence"
                );
                while let Some(packet) = pending.remove(&next) {
                    ensure!(binding.accepts(&packet.source), "stale upload credential");
                    if next == 0 && packet.data.len() >= 17 {
                        // The complete version + UUID must have arrived on
                        // this POST. Partial headers confer no roaming proof.
                        let _ = binding.header.set(packet.source);
                    }
                    tx.write_all(&packet.data).await?;
                    // A queued second POST can belong to another device
                    // behind this NAT. Validate it after the first grant,
                    // even when both packets arrived before the GET.
                    if header_left > 0 {
                        header_left = header_left.saturating_sub(packet.data.len());
                        if header_left == 0 {
                            grant.changed().await?;
                        }
                    }
                    next += 1;
                }
            }
        }
    }
    Ok(())
}

async fn download(mut rx: impl AsyncRead + Unpin, mut send: SendStream<Bytes>, grpc: bool) -> Result<()> {
    let mut buf = [0; 16384];
    loop {
        let n = tokio::select! {
            read=rx.read(&mut buf)=>read?,
            _=std::future::poll_fn(|cx|send.poll_reset(cx))=>return Ok(())
        };
        if n == 0 {
            break;
        }
        let mut data = Bytes::copy_from_slice(&buf[..n]);
        if grpc {
            let msg = Hunk { data: vec![data] };
            let mut frame = BytesMut::with_capacity(5 + msg.encoded_len());
            frame.put_u8(0);
            frame.put_u32(msg.encoded_len() as u32);
            msg.encode(&mut frame)?;
            data = frame.freeze();
        }
        while !data.is_empty() {
            send.reserve_capacity(data.len());
            let Some(room) = std::future::poll_fn(|cx| send.poll_capacity(cx)).await else {
                return Ok(());
            };
            let n = room?.min(data.len());
            if n > 0 {
                send.send_data(data.split_to(n), false)?;
            }
        }
    }
    if grpc {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse()?);
        send.send_trailers(trailers)?;
    } else {
        send.send_data(Bytes::new(), true)?;
    }
    Ok(())
}

async fn tunnel(
    input: Input,
    send: SendStream<Bytes>,
    peer: IpAddr,
    accounts: Accounts,
    grpc: bool,
    pool: &crate::resume::Pool,
) -> Result<()> {
    let (proxy, network) = tokio::io::duplex(65536);
    let (rx, tx) = tokio::io::split(network);
    let binding = match &input {
        Input::Single(_) => None,
        Input::Split(_, binding) => Some(binding.clone()),
    };
    let up = upload(input, tx, grpc);
    let down = download(rx, send, grpc);
    let service = session(proxy, peer, &accounts, pool, binding);
    tokio::pin!(up, down, service);
    tokio::select! {
        result=&mut down=>result,
        result=&mut up=>{
            result?;
            tokio::try_join!(service,down)?;
            Ok(())
        },
        result=&mut service=>{result?;down.await}
    }
}

async fn session(
    mut io: tokio::io::DuplexStream,
    peer: IpAddr,
    accounts: &Accounts,
    pool: &crate::resume::Pool,
    binding: Option<Arc<Binding>>,
) -> Result<()> {
    let (lease, request) = timeout(INTRO, async {
        let id = vless::credential(&mut io).await?;
        let lease = accounts.grant(Ok(Uuid::from_bytes(id)), peer)?;
        if let Some(binding) = &binding {
            ensure!(accounts.permits_upload(&lease, false), "download credential mismatch");
            if let Some(source) = binding.header.get() {
                ensure!(source.permits_upload(&lease, false), "upload credential mismatch");
            }
            binding.owner.send_replace(Some(Arc::downgrade(&lease)));
        }
        Ok::<_, anyhow::Error>((lease, vless::request(&mut io).await?))
    })
    .await??;
    if let Some(binding) = binding {
        if let Some(source) = binding.header.get() {
            source.supplied_header(&lease);
        }
    } else {
        accounts.supplied_header(&lease);
    }
    egress::serve(io, &lease, request, pool).await
}
