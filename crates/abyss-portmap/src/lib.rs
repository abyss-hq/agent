//! UDP mappings for a Mesh socket. Only a directly connected,
//! private default IPv4 gateway is eligible. A lease is never required for
//! relayed traffic.
mod network;
#[cfg(target_os = "macos")]
pub use network::usable_ipv6;
pub use network::{Network, Router, observe};

use abyss_core::egress::destination_allowed;
use crab_nat::{InternetProtocol, PortMapping, PortMappingOptions, PortMappingType, TimeoutConfig, natpmp, pcp};
use igd_next::{
    AddAnyPortError, AddPortError,
    PortMappingProtocol::UDP,
    RequestError, SearchOptions,
    aio::{
        Gateway,
        tokio::{Tokio, search_gateway},
    },
};
use std::{
    net::{IpAddr, SocketAddr},
    num::NonZeroU16,
    time::Duration,
};
use tokio::time::timeout;

const LIFETIME: u32 = 3600;
const MIN_PORT: u16 = 1024;
const REQUEST: Duration = Duration::from_secs(5);
const CLOSE: Duration = Duration::from_secs(2);

enum Mapping {
    Nat(PortMapping),
    Upnp {
        gateway: Box<Gateway<Tokio>>,
        local: SocketAddr,
        external: u16,
        lifetime: u32,
    },
}

#[must_use = "release the UDP mapping when the socket closes"]
pub struct Lease {
    mapping: Mapping,
    endpoint: SocketAddr,
    renew_after: Duration,
}

fn public(ip: IpAddr) -> bool {
    ip.is_ipv4() && destination_allowed(ip, &[], false)
}

impl Router {
    /// Map only the local Mesh UDP port. Prefer a lease with an expiry.
    pub async fn map(&self, port: NonZeroU16) -> Option<Lease> {
        if port.get() < MIN_PORT {
            return None;
        }
        let opts = PortMappingOptions {
            external_port: Some(port),
            lifetime_seconds: Some(LIFETIME),
            timeout_config: Some(TimeoutConfig {
                initial_timeout: Duration::from_millis(250),
                max_retries: 1,
                max_retry_timeout: Some(Duration::from_secs(1)),
            }),
        };
        let req = pcp::BaseMapRequest::new(self.ip.into(), self.local.into(), InternetProtocol::Udp, port);
        let mut mapping = if let Ok(m) = pcp::port_mapping(req, None, None, opts).await {
            Mapping::Nat(m)
        } else if let Ok(m) = natpmp::port_mapping(self.ip.into(), InternetProtocol::Udp, port, opts).await {
            Mapping::Nat(m)
        } else {
            timeout(Duration::from_secs(10), self.upnp(port)).await.ok()??
        };
        if let Some((endpoint, renew_after)) = mapping.details().await {
            return Some(Lease {
                mapping,
                endpoint,
                renew_after,
            });
        }
        mapping.release().await;
        None
    }

    async fn upnp(&self, port: NonZeroU16) -> Option<Mapping> {
        let mut options = SearchOptions::default();
        options.bind_addr = (self.local, 0).into();
        options.broadcast_address = (self.ip, 1900).into();
        options.timeout = Some(REQUEST);
        let gateway = search_gateway(options).await.ok()?;
        if gateway.addr.ip() != self.ip || !public(gateway.get_external_ip().await.ok()?) {
            return None;
        }
        // Request a finite lease first. Only an explicit UPnP error 725
        // permits a retry for an indefinite one.
        let finite = |action| {
            gateway
                .control_schema
                .get(action)
                .is_some_and(|schema| schema.iter().any(|field| field == "NewLeaseDuration"))
        };
        if !finite("AddPortMapping") || !gateway.control_schema.contains_key("DeletePortMapping") {
            return None;
        }
        let local = (self.local, port.get()).into();
        let mut lifetime = LIFETIME;
        let external = match gateway.add_port(UDP, port.get(), local, lifetime, "Abyss").await {
            Ok(()) => port.get(),
            Err(AddPortError::OnlyPermanentLeasesSupported) => {
                lifetime = 0;
                gateway.add_port(UDP, port.get(), local, lifetime, "Abyss").await.ok()?;
                port.get()
            }
            // IGD 2 uses 729 for conflicts outside UPnP, including a
            // service on the gateway itself listening on the requested port.
            Err(AddPortError::PortInUse | AddPortError::RequestError(RequestError::ErrorCode(729, _)))
                if !gateway.control_schema.contains_key("AddAnyPortMapping") || finite("AddAnyPortMapping") =>
            {
                match gateway.add_any_port(UDP, local, lifetime, "Abyss").await {
                    Err(
                        AddAnyPortError::OnlyPermanentLeasesSupported
                        | AddAnyPortError::RequestError(RequestError::ErrorCode(725, _)),
                    ) => {
                        lifetime = 0;
                        gateway.add_any_port(UDP, local, lifetime, "Abyss").await.ok()?
                    }
                    other => other.ok()?,
                }
            }
            Err(_) => return None,
        };
        Some(Mapping::Upnp {
            gateway: Box::new(gateway),
            local,
            external,
            lifetime,
        })
    }
}

impl Mapping {
    async fn details(&mut self) -> Option<(SocketAddr, Duration)> {
        let (ip, port, lifetime) = match self {
            Self::Nat(m) => {
                let ip = match m.mapping_type() {
                    PortMappingType::Pcp { external_ip, .. } => external_ip.to_canonical(),
                    PortMappingType::NatPmp => natpmp::external_address(m.gateway(), Some(m.timeout_config))
                        .await
                        .ok()?
                        .into(),
                };
                (ip, m.external_port().get(), m.lifetime())
            }
            // Check permanent grants on the same schedule as finite ones.
            Self::Upnp { gateway, external, .. } => (
                timeout(REQUEST, gateway.get_external_ip()).await.ok()?.ok()?,
                *external,
                LIFETIME,
            ),
        };
        if !public(ip) || port < MIN_PORT || lifetime < 60 {
            return None;
        }
        let renew = Duration::from_secs(u64::from(lifetime / 2).min(1200));
        Some((SocketAddr::new(ip, port), renew))
    }

    async fn refresh(&mut self) -> Option<(SocketAddr, Duration)> {
        match self {
            Self::Nat(m) => m.renew().await.ok()?,
            Self::Upnp {
                gateway,
                external,
                local,
                lifetime,
            } => gateway
                .add_port(UDP, *external, *local, *lifetime, "Abyss")
                .await
                .ok()?,
        }
        self.details().await
    }

    async fn release(self) {
        let _ = timeout(CLOSE, async move {
            match self {
                Self::Nat(m) => {
                    let _ = m.try_drop().await;
                }
                Self::Upnp { gateway, external, .. } => {
                    let _ = gateway.remove_port(UDP, external).await;
                }
            }
        })
        .await;
    }
}

impl Lease {
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    pub fn renew_after(&self) -> Duration {
        self.renew_after
    }

    /// A failed renewal invalidates the advertised address. Consume and
    /// release this lease before searching for another one.
    pub async fn renew(&mut self) -> bool {
        let Ok(Some((endpoint, renew_after))) = timeout(REQUEST, self.mapping.refresh()).await else {
            return false;
        };
        self.endpoint = endpoint;
        self.renew_after = renew_after;
        true
    }

    pub async fn release(self) {
        self.mapping.release().await;
    }
}
