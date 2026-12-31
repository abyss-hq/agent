//! Native VLESS + REALITY client. Mesh uses it for a relay lane, the
//! internet exit of a computer for its TCP and UDP flows.
use crate::{Target, decode_short};
use abyss_core::TcpMonitor;
use anyhow::Result;
use meow_common::{Metadata, Network, ProxyAdapter, ProxyConn, ProxyPacketConn};
use meow_proxy::{
    TransportChain, VlessAdapter, VlessFlow,
    dialer::{DirectDialer, TcpDialer},
};
use meow_transport::{
    Stream,
    tls::{RealityConfig, TlsConfig, TlsLayer},
    ws::{WsConfig, WsLayer},
};
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use uuid::Uuid;

// Vision owns the raw stream after dialing. Capture its identity before
// the handshake without keeping a second descriptor or changing the dial.
#[derive(Default)]
struct RelayDialer(OnceLock<TcpMonitor>);

#[async_trait::async_trait]
impl TcpDialer for RelayDialer {
    async fn dial(&self, host: &str, port: u16, internal: bool) -> std::io::Result<Box<dyn Stream>> {
        let stream = DirectDialer.dial(host, port, internal).await?;
        if let Some(tcp) = stream.as_ref().as_any().downcast_ref::<tokio::net::TcpStream>() {
            let _ = self.0.set(TcpMonitor::capture(tcp));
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
    pub public_key: [u8; 32],
    pub short_id: String,
    pub uuid: Uuid,
}

impl Client {
    pub async fn connect(&self, target: Target) -> Result<Box<dyn ProxyConn>> {
        self.dial(target, Arc::new(DirectDialer)).await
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
        let adapter = self.adapter(Arc::new(DirectDialer))?;
        Ok(tokio::time::timeout(DIAL, adapter.dial_udp(&meta)).await??)
    }

    fn adapter(&self, dialer: Arc<dyn TcpDialer>) -> Result<VlessAdapter> {
        let mut tls = TlsConfig::new(&self.name);
        tls.fingerprint = Some("chrome".into());
        tls.reality = Some(RealityConfig {
            public_key: self.public_key,
            short_id: decode_short(&self.short_id)?,
            support_x25519_mlkem768: true,
            mldsa65_verify: None,
            protocol_clock: None,
        });
        let mut chain = TransportChain::empty();
        chain.push(Box::new(TlsLayer::new(&tls)?));
        Ok(VlessAdapter::new(
            "abyss",
            &self.server,
            self.port,
            *self.uuid.as_bytes(),
            Some(VlessFlow::XtlsRprxVision),
            true,
            chain,
            dialer,
        ))
    }

    async fn dial(&self, target: Target, dialer: Arc<dyn TcpDialer>) -> Result<Box<dyn ProxyConn>> {
        dial(self.adapter(dialer)?, target).await
    }

    pub async fn relay(&self) -> Result<Box<dyn ProxyConn>> {
        Ok(self.relay_monitored().await?.0)
    }

    pub async fn relay_monitored(&self) -> Result<(Box<dyn ProxyConn>, TcpMonitor)> {
        relay(|dialer| self.adapter(dialer)).await
    }
}

/// A relay behind a server with a certificate for its name.
pub struct WebSocket {
    /// The address to connect to, usually the name itself.
    pub server: String,
    pub port: u16,
    pub name: String,
    pub path: String,
    pub uuid: Uuid,
    /// Certificate authorities in DER to trust besides those of the system.
    pub roots: Vec<Vec<u8>>,
}

impl WebSocket {
    fn adapter(&self, dialer: Arc<dyn TcpDialer>) -> Result<VlessAdapter> {
        let mut tls = TlsConfig::new(&self.name);
        tls.fingerprint = Some("chrome".into());
        // A server that prefers HTTP/2 would refuse the upgrade.
        tls.alpn = vec!["http/1.1".into()];
        tls.additional_roots.clone_from(&self.roots);
        let host = if self.port == 443 {
            self.name.clone()
        } else {
            format!("{}:{}", self.name, self.port)
        };
        let mut chain = TransportChain::empty();
        chain.push(Box::new(TlsLayer::with_system_roots(&tls)?));
        chain.push(Box::new(WsLayer::new(WsConfig {
            path: self.path.clone(),
            host_header: Some(host),
            ..Default::default()
        })?));
        Ok(VlessAdapter::new(
            "abyss",
            &self.server,
            self.port,
            *self.uuid.as_bytes(),
            None,
            false,
            chain,
            dialer,
        ))
    }

    pub async fn relay_monitored(&self) -> Result<(Box<dyn ProxyConn>, TcpMonitor)> {
        relay(|dialer| self.adapter(dialer)).await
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

/// The destination is ignored, the credential leads to the relay alone.
async fn relay(
    adapter: impl FnOnce(Arc<dyn TcpDialer>) -> Result<VlessAdapter>,
) -> Result<(Box<dyn ProxyConn>, TcpMonitor)> {
    let dialer = Arc::new(RelayDialer::default());
    let target = Target {
        host: "127.0.0.1".into(),
        port: 1,
    };
    let stream = dial(adapter(dialer.clone())?, target).await?;
    Ok((stream, dialer.0.get().cloned().unwrap_or_default()))
}
