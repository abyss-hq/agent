//! Native VLESS client. Mesh uses it for a relay lane, the internet exit of
//! a computer for its TCP and UDP flows.
use crate::{Target, decode_short};
use abyss_core::TcpMonitor;
use anyhow::Result;
use meow_common::{Metadata, Network, ProxyAdapter, ProxyConn, ProxyPacketConn};
#[cfg(not(windows))]
use meow_proxy::dialer::DirectDialer as Direct;
use meow_proxy::{
    TransportChain, VlessAdapter, VlessFlow,
    dialer::TcpDialer,
    mux::{MuxOptions, Protocol},
};
use meow_transport::{
    Stream,
    tls::{RealityConfig, TlsConfig, TlsLayer},
    ws::{WsConfig, WsLayer},
};
#[cfg(target_os = "macos")]
use std::num::NonZeroU32;
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

/// The dialer of the crate does not choose a network card.
#[cfg(windows)]
struct Direct;

#[cfg(windows)]
#[async_trait::async_trait]
impl TcpDialer for Direct {
    async fn dial(&self, host: &str, port: u16, _: bool) -> std::io::Result<Box<dyn Stream>> {
        let addresses: Vec<_> = tokio::net::lookup_host((host, port)).await?.collect();
        let stream = abyss_core::egress::connect(&addresses).await?;
        stream.set_nodelay(true)?;
        Ok(Box::new(stream))
    }
}

// Vision owns the raw stream after dialing. Capture its identity before
// the handshake without keeping a second descriptor or changing the dial.
#[derive(Default)]
struct RelayDialer {
    monitor: OnceLock<TcpMonitor>,
    #[cfg(target_os = "macos")]
    interface: Option<NonZeroU32>,
}

#[cfg(target_os = "macos")]
async fn bound_relay(host: &str, port: u16, interface: NonZeroU32) -> std::io::Result<tokio::net::TcpStream> {
    use socket2::SockRef;
    use tokio::net::TcpSocket;

    let addresses = meow_common::resolve_host_all(host, port).await?;
    // Apply the same constraint to every candidate before the first SYN.
    meow_common::connect_tcp_candidates(addresses, |address| async move {
        let address = meow_common::canonical_socket_addr(address);
        let socket = if address.is_ipv4() {
            let socket = TcpSocket::new_v4()?;
            SockRef::from(&socket).bind_device_by_index_v4(Some(interface))?;
            socket
        } else {
            let socket = TcpSocket::new_v6()?;
            SockRef::from(&socket).bind_device_by_index_v6(Some(interface))?;
            socket
        };
        let stream = socket.connect(address).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    })
    .await
}

#[async_trait::async_trait]
impl TcpDialer for RelayDialer {
    async fn dial(&self, host: &str, port: u16, internal: bool) -> std::io::Result<Box<dyn Stream>> {
        #[cfg(target_os = "macos")]
        if let Some(interface) = self.interface {
            let tcp = bound_relay(host, port, interface).await?;
            let _ = self.monitor.set(TcpMonitor::capture(&tcp));
            return Ok(Box::new(tcp));
        }
        let stream = Direct.dial(host, port, internal).await?;
        if let Some(tcp) = stream.as_ref().as_any().downcast_ref::<tokio::net::TcpStream>() {
            let _ = self.monitor.set(TcpMonitor::capture(tcp));
        }
        Ok(stream)
    }
}

const DIAL: Duration = Duration::from_secs(12);

#[derive(Clone, PartialEq, Eq)]
pub struct Client {
    pub server: String,
    pub port: u16,
    pub name: String,
    pub uuid: Uuid,
    pub carrier: Carrier,
}

/// What VLESS goes in.
#[derive(Clone, PartialEq, Eq)]
pub enum Carrier {
    /// The stream itself, with Vision.
    Reality { public_key: [u8; 32], short_id: String },
    /// A WebSocket at a server with a certificate for its name.
    WebSocket {
        path: String,
        /// Authorities in DER to trust besides those of the system.
        roots: Vec<Vec<u8>>,
    },
}

impl Client {
    pub async fn connect(&self, target: Target) -> Result<Box<dyn ProxyConn>> {
        let mut stream = dial(self.adapter(Arc::new(Direct))?, target).await?;
        // Vision sends the request with the first data or by itself, a
        // WebSocket keeps it. The other side may be the first to speak.
        if matches!(self.carrier, Carrier::WebSocket { .. }) {
            stream.flush().await?;
        }
        Ok(stream)
    }

    /// Open a channel for datagrams. Every packet carries its own address
    /// in both directions, so one local socket can talk to many peers.
    pub async fn udp(&self, first: SocketAddr) -> Result<Box<dyn ProxyPacketConn>> {
        let meta = Metadata {
            network: Network::Udp,
            dst_ip: Some(first.ip()),
            dst_port: first.port(),
            ..Default::default()
        };
        // Vision opens such a session by itself.
        let adapter = self.adapter(Arc::new(Direct))?;
        let adapter = match self.carrier {
            Carrier::Reality { .. } => adapter,
            Carrier::WebSocket { .. } => adapter.with_mux(MuxOptions {
                protocol: Protocol::MuxCool,
                ..Default::default()
            }),
        };
        Ok(tokio::time::timeout(DIAL, adapter.dial_udp(&meta)).await??)
    }

    fn adapter(&self, dialer: Arc<dyn TcpDialer>) -> Result<VlessAdapter> {
        let mut tls = TlsConfig::new(&self.name);
        tls.fingerprint = Some("chrome".into());
        let mut chain = TransportChain::empty();
        let flow = match &self.carrier {
            Carrier::Reality { public_key, short_id } => {
                tls.reality = Some(RealityConfig {
                    public_key: *public_key,
                    short_id: decode_short(short_id)?,
                    support_x25519_mlkem768: true,
                    mldsa65_verify: None,
                    protocol_clock: None,
                });
                chain.push(Box::new(TlsLayer::new(&tls)?));
                Some(VlessFlow::XtlsRprxVision)
            }
            Carrier::WebSocket { path, roots } => {
                // A server that prefers HTTP/2 would refuse the upgrade.
                tls.alpn = vec!["http/1.1".into()];
                tls.additional_roots.clone_from(roots);
                let host = if self.port == 443 {
                    self.name.clone()
                } else {
                    format!("{}:{}", self.name, self.port)
                };
                chain.push(Box::new(TlsLayer::with_system_roots(&tls)?));
                chain.push(Box::new(WsLayer::new(WsConfig {
                    path: path.clone(),
                    host_header: Some(host),
                    ..Default::default()
                })?));
                None
            }
        };
        Ok(VlessAdapter::new(
            "abyss",
            &self.server,
            self.port,
            *self.uuid.as_bytes(),
            flow,
            true,
            chain,
            dialer,
        ))
    }

    pub async fn relay(&self) -> Result<Box<dyn ProxyConn>> {
        Ok(self.relay_monitored().await?.0)
    }

    /// The destination is ignored, the credential leads to the relay alone.
    pub async fn relay_monitored(&self) -> Result<(Box<dyn ProxyConn>, TcpMonitor)> {
        self.relay_with(RelayDialer::default()).await
    }

    /// Dial only through the selected VPN interface, including retries on other addresses.
    #[cfg(target_os = "macos")]
    pub async fn relay_monitored_on(&self, interface: NonZeroU32) -> Result<(Box<dyn ProxyConn>, TcpMonitor)> {
        self.relay_with(RelayDialer {
            interface: Some(interface),
            ..Default::default()
        })
        .await
    }

    async fn relay_with(&self, dialer: RelayDialer) -> Result<(Box<dyn ProxyConn>, TcpMonitor)> {
        let dialer = Arc::new(dialer);
        let target = Target {
            host: "127.0.0.1".into(),
            port: 1,
        };
        let stream = dial(self.adapter(dialer.clone())?, target).await?;
        Ok((stream, dialer.monitor.get().cloned().unwrap_or_default()))
    }
}

async fn dial(adapter: VlessAdapter, target: Target) -> Result<Box<dyn ProxyConn>> {
    let mut meta = Metadata {
        dst_port: target.port,
        ..Default::default()
    };
    if let Ok(ip) = target.host.parse() {
        meta.dst_ip = Some(ip);
    } else {
        meta.host = target.host.into();
    }
    Ok(tokio::time::timeout(DIAL, adapter.dial_tcp(&meta)).await??)
}
