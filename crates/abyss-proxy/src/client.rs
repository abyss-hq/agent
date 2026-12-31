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
        let adapter = self.adapter(dialer)?;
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

    pub async fn relay(&self) -> Result<Box<dyn ProxyConn>> {
        Ok(self.relay_monitored().await?.0)
    }

    pub async fn relay_monitored(&self) -> Result<(Box<dyn ProxyConn>, TcpMonitor)> {
        let dialer = Arc::new(RelayDialer::default());
        let stream = self
            .dial(
                Target {
                    host: "127.0.0.1".into(),
                    port: 1,
                },
                dialer.clone(),
            )
            .await?;
        Ok((stream, dialer.0.get().cloned().unwrap_or_default()))
    }
}
