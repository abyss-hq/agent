//! Native Hysteria 2 ingress. A single HTTP/3 authentication authorizes one
//! QUIC carrier. Its TCP streams and UDP sessions share a revocable lease.
mod congestion;
mod port;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use quinn::{Connection, RecvStream, SendStream, VarInt, crypto::rustls::QuicServerConfig};
use quinn_proto::coding::Codec;
use rand::distr::{Alphanumeric, SampleString};
use rustls::{
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert, ResolvesServerCertUsingSni},
    sign::CertifiedKey,
};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout},
};

use crate::{Accounts, Target, access::Lease, egress, udp::Flows};

const HELLO: Duration = Duration::from_secs(10);
const MAX_CLIENTS: usize = 4096;
const MAX_STREAMS: usize = 1024;
const MAX_FRAGMENTS: usize = 16;
const MAX_PENDING: usize = 64;
const MAX_UDP: usize = 65507;
const MAX_ADDRESS: usize = 300;
const MAX_PADDING: usize = 4096;
const TCP_FRAME: u64 = 0x401;
const CLOSE: u32 = 0x100;

pub struct Hysteria {
    addr: SocketAddr,
    port: port::Port,
    task: JoinHandle<()>,
    drivers: Arc<port::Drivers>,
}

impl Hysteria {
    /// Generate once per node and persist both PEM files across restarts.
    pub fn self_signed(name: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let identity = rcgen::generate_simple_self_signed(vec![name.to_owned()])?;
        Ok((
            identity.cert.pem().into_bytes(),
            identity.signing_key.serialize_pem().into_bytes(),
        ))
    }

    /// The report carries the leaf and its DER SubjectPublicKeyInfo, in this order.
    pub fn fingerprints(cert_pem: &[u8]) -> Result<(String, String)> {
        let leaf = CertificateDer::from_pem_slice(cert_pem)?;
        let (_, cert) =
            x509_parser::parse_x509_certificate(&leaf).map_err(|_| anyhow::anyhow!("invalid node certificate"))?;
        Ok((
            hex::encode(Sha256::digest(&leaf)),
            hex::encode(Sha256::digest(cert.public_key().raw)),
        ))
    }

    /// A client of a self-signed listener pins the certificate regardless of SNI.
    pub async fn bind(addr: SocketAddr, accounts: Accounts, cert_pem: Vec<u8>, key_pem: Vec<u8>) -> Result<Self> {
        Self::start(addr, accounts, &cert_pem, &key_pem, None)
    }

    pub async fn bind_named(
        addr: SocketAddr,
        accounts: Accounts,
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        hostname: &str,
    ) -> Result<Self> {
        Self::start(addr, accounts, &cert_pem, &key_pem, Some(hostname))
    }

    /// Atomically change the certificate used for subsequent handshakes.
    /// A failed renewal leaves the existing listener and its clients intact.
    pub fn replace_named(&self, cert_pem: &[u8], key_pem: &[u8], hostname: &str) -> Result<()> {
        let config = Self::config(cert_pem, key_pem, Some(hostname))?;
        self.port.replace(config);
        Ok(())
    }

    fn config(cert: &[u8], key: &[u8], name: Option<&str>) -> Result<quinn::ServerConfig> {
        let tls = security(cert, key, name)?;
        let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        let mut transport = quinn::TransportConfig::default();
        transport
            .congestion_controller_factory(Arc::new(congestion::Factory))
            .send_window(congestion::SEND_WINDOW)
            .max_concurrent_bidi_streams(VarInt::from_u32(MAX_STREAMS as u32))
            .max_concurrent_uni_streams(16u8.into())
            .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
            // Match Hysteria's receive credit for uploads. Bound the total
            // across all streams, including those waiting for authentication.
            .stream_receive_window((8u32 << 20).into())
            .receive_window((20u32 << 20).into())
            .datagram_receive_buffer_size(Some(1 << 20))
            .datagram_send_buffer_size(1 << 20);
        // Port isolates entrances before handing datagrams to Quinn.
        cfg.migration(true).transport_config(Arc::new(transport));
        Ok(cfg)
    }

    fn start(addr: SocketAddr, accounts: Accounts, cert: &[u8], key: &[u8], name: Option<&str>) -> Result<Self> {
        let cfg = Self::config(cert, key, name)?;
        let socket = abyss_core::listen::udp(addr)?;
        let addr = socket.local_addr()?;
        let accounts = accounts.listener();
        let drivers = Arc::new(port::Drivers {
            tasks: accounts.tasks.clone(),
            stop: Default::default(),
        });
        let (port, mut listener) = port::Port::new(socket, cfg, accounts.entrances(), drivers.clone())?;
        let task = tokio::spawn(async move {
            let mut active = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = active.join_next(), if !active.is_empty() => {},
                    incoming = listener.accept() => {
                        let Some((pending, via)) = incoming else { break };
                        if active.len() >= MAX_CLIENTS { pending.refuse(); continue; }
                        let table = accounts.clone();
                        active.spawn(async move {
                            if let Ok(Ok(connection)) = timeout(HELLO, pending).await {
                                let _ = session(&connection, table, &via).await;
                                connection.close(CLOSE.into(), b"");
                            }
                        });
                    }
                }
            }
            active.shutdown().await;
        });
        Ok(Self {
            addr,
            port,
            task,
            drivers,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
    pub fn is_running(&self) -> bool {
        !self.task.is_finished()
    }

    pub async fn shutdown(mut self) {
        self.port.close();
        let _ = (&mut self.task).await;
        let drivers = self.drivers.clone();
        // Drop the last handle before waiting for Quinn's UDP driver.
        drop(self);
        drivers.tasks.close();
        if timeout(Duration::from_secs(1), drivers.tasks.wait()).await.is_err() {
            drivers.stop.cancel();
            let _ = timeout(Duration::from_millis(250), drivers.tasks.wait()).await;
        }
    }
}

impl Drop for Hysteria {
    fn drop(&mut self) {
        self.port.close();
        self.task.abort();
    }
}

#[derive(Debug)]
struct Named {
    certificates: ResolvesServerCertUsingSni,
    expires: i64,
}

impl ResolvesServerCert for Named {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
        if now >= self.expires {
            return None;
        }
        self.certificates.resolve(hello)
    }
}

fn security(cert: &[u8], key: &[u8], name: Option<&str>) -> Result<rustls::ServerConfig> {
    let chain = CertificateDer::pem_slice_iter(cert).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key)?;
    // Stock Xray's initial QUIC ClientHello offers X25519MLKEM768.
    // Negotiate it directly to avoid requiring a second ClientHello.
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth();
    let mut tls = if let Some(host) = name {
        let leaf = chain.first().context("missing TLS certificate")?;
        let (_, parsed) =
            x509_parser::parse_x509_certificate(leaf).map_err(|_| anyhow::anyhow!("malformed TLS certificate"))?;
        ensure!(parsed.validity().is_valid(), "certificate outside validity period");
        let expires = parsed.validity().not_after.timestamp();
        let mut certificates = ResolvesServerCertUsingSni::new();
        certificates.add(host, CertifiedKey::from_der(chain, key, &provider)?)?;
        builder.with_cert_resolver(Arc::new(Named { certificates, expires }))
    } else {
        builder.with_single_cert(chain, key)?
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    Ok(tls)
}

async fn session(conn: &Connection, accounts: Accounts, via: &str) -> Result<()> {
    // The H3 connection owns control streams and closes QUIC when dropped.
    let mut h3 = timeout(
        HELLO,
        h3::server::builder()
            .max_field_section_size(16 << 10)
            .build::<_, Bytes>(h3_quinn::Connection::new(conn.clone())),
    )
    .await??;
    let mut entries = accounts.entrances();
    let lease = timeout(HELLO, authenticate(&mut h3, &accounts, conn, via)).await??;
    let mut streams = JoinSet::new();
    tokio::select! {
        biased;
        () = lease.revoked() => {},
        // Direct clients can roam between unlisted addresses. If their
        // current address becomes a Forwarder, also retire idle logins.
        _ = entries.wait_for(|map| {
            map.get(&conn.remote_address().ip().to_canonical())
                .and_then(|ids| ids.first()).map_or("", String::as_str) != via
        }) => {},
        _ = conn.closed() => {},
        _ = serve_tcp(conn, &lease, &mut streams) => {},
        _ = serve_udp(conn, &lease) => {},
    }
    conn.close(CLOSE.into(), b"");
    streams.shutdown().await;
    Ok(())
}

async fn authenticate(
    h3: &mut h3::server::Connection<h3_quinn::Connection, Bytes>,
    accounts: &Accounts,
    conn: &Connection,
    via: &str,
) -> Result<Arc<Lease>> {
    loop {
        let pending = h3.accept().await?.context("no auth request")?;
        let (request, mut stream) = pending.resolve_request().await?;
        let mut credentials = request.headers().get_all("hysteria-auth").iter();
        let credential = credentials.next().and_then(|v| v.to_str().ok());
        let access = if request.method() == http::Method::POST
            && request.uri().authority().map(|a| a.as_str()) == Some("hysteria")
            && request.uri().path() == "/auth"
            && credentials.next().is_none()
        {
            // The panel can move an entrance during a handshake.
            credential
                .and_then(|pw| accounts.grant(Err(pw), conn.remote_address().ip()).ok())
                .filter(|lease| lease.route.via == via)
        } else {
            None
        };
        let Some(lease) = access else {
            stream
                .send_response(http::Response::builder().status(404).body(())?)
                .await?;
            stream.finish().await?;
            continue;
        };
        let padding = Alphanumeric.sample_string(&mut rand::rng(), rand::random_range(256..2048));
        let response = http::Response::builder()
            .status(233)
            .header("Hysteria-UDP", "true")
            .header("Hysteria-CC-RX", "0")
            .header("Hysteria-Padding", padding)
            .body(())?;
        stream.send_response(response).await?;
        stream.finish().await?;
        return Ok(lease);
    }
}

async fn serve_tcp(conn: &Connection, lease: &Arc<Lease>, streams: &mut JoinSet<()>) -> Result<()> {
    loop {
        tokio::select! {
            Some(_) = streams.join_next(), if !streams.is_empty() => {},
            incoming = conn.accept_bi(), if streams.len() < MAX_STREAMS => {
                let (send, receive) = incoming?;
                let user = lease.clone();
                streams.spawn(lease.accounts.tasks.track_future(async move {
                    let _ = tcp(send, receive, &user).await;
                }));
            }
        }
    }
}

async fn read_varint<R: AsyncRead + Unpin>(stream: &mut R) -> Result<u64> {
    let mut raw = [0; VarInt::MAX_SIZE];
    raw[0] = stream.read_u8().await?;
    let len = 1 << (raw[0] >> 6);
    stream.read_exact(&mut raw[1..len]).await?;
    Ok(VarInt::decode(&mut &raw[..len])?.into_inner())
}

fn target(raw: &[u8]) -> Option<Target> {
    let text = std::str::from_utf8(raw).ok()?;
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return (addr.port() != 0).then(|| Target {
            host: addr.ip().to_string(),
            port: addr.port(),
        });
    }
    let (host, port) = text.split_once(':')?;
    let port = port.parse::<u16>().ok()?;
    (port > 0 && meow_common::is_valid_host(host)).then(|| Target {
        host: host.to_owned(),
        port,
    })
}

async fn request<R: AsyncRead + Unpin>(recv: &mut R) -> Result<Target> {
    ensure!(read_varint(recv).await? == TCP_FRAME, "expected HY2 TCP stream");
    let len = usize::try_from(read_varint(recv).await?)?;
    ensure!((1..=MAX_ADDRESS).contains(&len), "invalid destination size");
    let mut addr = [0; MAX_ADDRESS];
    recv.read_exact(&mut addr[..len]).await?;
    let dst = target(&addr[..len]).context("invalid destination")?;
    let count = usize::try_from(read_varint(recv).await?)?;
    ensure!(count <= MAX_PADDING, "invalid padding");
    recv.read_exact(&mut [0; MAX_PADDING][..count]).await?;
    Ok(dst)
}

async fn tcp(mut send: SendStream, mut recv: RecvStream, user: &Lease) -> Result<()> {
    let dst = timeout(HELLO, request(&mut recv)).await??;
    // Xray acknowledges the request before dispatch. Neither framing nor
    // padding goes through the account's data counters.
    let pad = Alphanumeric.sample_string(&mut rand::rng(), rand::random_range(128..1024));
    let mut reply = vec![0, 0];
    VarInt::from_u32(pad.len() as u32).encode(&mut reply);
    reply.extend_from_slice(pad.as_bytes());
    send.write_all(&reply).await?;
    egress::tcp(tokio::io::join(recv, send), user, dst).await
}

async fn serve_udp(conn: &Connection, lease: &Arc<Lease>) -> Result<()> {
    let mut flows = Flows::hysteria();
    let mut fragments = Assembly::default();
    let mut packet_id = 0u16;
    loop {
        tokio::select! {
            packet = conn.read_datagram() => {
                if let Some((id,dst,data)) = fragments.push(packet?) {
                    flows.push(lease, id, dst, data);
                }
            }
            Some((id, dst, reply)) = flows.reply() => {
                let Some(mtu) = conn.max_datagram_size() else { continue };
                packet_id = packet_id.wrapping_add(1);
                if let Some(messages) = packets(id, packet_id, &dst, &reply, mtu.min(1100))
                    && messages.into_iter().all(|message| conn.send_datagram(message).is_ok()) {
                    lease.meter.add_down(reply.len());
                }
            }
        }
    }
}

/// Keep each session and destination independent, including fragments received
/// out of order. Limit both the number of partial packets and the stored bytes.
#[derive(Default)]
struct Assembly {
    pending: HashMap<(u32, Target, u16), Partial>,
}

struct Partial {
    at: Instant,
    bytes: usize,
    parts: Vec<Option<Bytes>>,
}

impl Assembly {
    fn push(&mut self, mut wire: Bytes) -> Option<(u32, Target, Bytes)> {
        if wire.len() < 9 {
            return None;
        }
        let sid = wire.get_u32();
        let number = wire.get_u16();
        let index = usize::from(wire.get_u8());
        let count = usize::from(wire.get_u8());
        let n = usize::try_from(VarInt::decode(&mut wire).ok()?.into_inner()).ok()?;
        if index >= count || count > MAX_FRAGMENTS || n > MAX_ADDRESS || n > wire.len() {
            return None;
        }
        let dst = target(&wire.split_to(n))?;
        if wire.len() > MAX_UDP {
            return None;
        }
        if count == 1 {
            return Some((sid, dst, wire));
        }

        let key = (sid, dst, number);
        if !self.pending.contains_key(&key) {
            self.pending.retain(|_, v| v.at.elapsed() < Duration::from_secs(5));
            if self.pending.len() >= MAX_PENDING {
                return None;
            }
        }
        let partial = self.pending.entry(key.clone()).or_insert_with(|| Partial {
            at: Instant::now(),
            bytes: 0,
            parts: vec![None; count],
        });
        if partial.parts.len() != count || partial.parts[index].is_some() {
            return None;
        }
        partial.bytes += wire.len();
        if partial.bytes > MAX_UDP || partial.at.elapsed() >= Duration::from_secs(5) {
            self.pending.remove(&key);
            return None;
        }
        partial.parts[index] = Some(wire);
        if partial.parts.iter().any(Option::is_none) {
            return None;
        }
        let partial = self.pending.remove(&key)?;
        let mut data = BytesMut::with_capacity(partial.bytes);
        for part in partial.parts {
            data.extend_from_slice(&part?);
        }
        Some((sid, key.1, data.freeze()))
    }
}

fn packets(sid: u32, packet: u16, dst: &Target, data: &[u8], mtu: usize) -> Option<Vec<Bytes>> {
    let address = if dst.host.contains(':') {
        format!("[{}]:{}", dst.host, dst.port)
    } else {
        format!("{}:{}", dst.host, dst.port)
    };
    let mut head = Vec::new();
    VarInt::from_u32(address.len() as u32).encode(&mut head);
    head.extend_from_slice(address.as_bytes());
    let size = mtu.checked_sub(8 + head.len()).filter(|n| *n > 0)?;
    let count = data.len().div_ceil(size).max(1);
    if count > u8::MAX as usize {
        return None;
    }
    Some(
        (0..count)
            .map(|id| {
                let mut packet_bytes = BytesMut::with_capacity(mtu);
                packet_bytes.put_u32(sid);
                packet_bytes.put_u16(packet);
                packet_bytes.put_u8(id as u8);
                packet_bytes.put_u8(count as u8);
                packet_bytes.extend_from_slice(&head);
                packet_bytes.extend_from_slice(&data[id * size..data.len().min((id + 1) * size)]);
                packet_bytes.freeze()
            })
            .collect(),
    )
}
