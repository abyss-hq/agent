//! Ignores the routes that belong to one interface, and the Mesh prefix.
use super::{Tunnel, relays};
use abyss_protocol::DeviceMap;
use anyhow::{Context, Result, ensure};
use route_manager::{Route, RouteKind, RouteManager};
use std::{net::IpAddr, num::NonZeroU32};

pub(crate) fn detect(map: &DeviceMap) -> Result<Option<Tunnel>> {
    select(&RouteManager::new()?.list()?, relays(map))
}

pub(crate) fn select(routes: &[Route], relays: impl Iterator<Item = IpAddr>) -> Result<Option<Tunnel>> {
    // Ignore interface-scoped fallbacks (in particular the physical gateway
    // that carries the VPN itself). Some clients install two /1s over a /0.
    let usable = routes
        .iter()
        .filter(|r| !r.if_scope() && r.kind() == RouteKind::Unicast);
    let defaults = usable.clone().filter(|r| r.prefix() <= 1);
    let mut vpn = None;
    let mut ipv4 = false;
    let mut consider = |route: &Route| -> Result<()> {
        let name = route.if_name().context("unnamed interface")?;
        if let Some(number) = name.strip_prefix("utun") {
            ensure!(
                !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()),
                "invalid utun"
            );
            let index = route
                .if_index()
                .and_then(NonZeroU32::new)
                .context("missing interface index")?;
            let candidate = Tunnel {
                name: name.clone(),
                index,
            };
            ensure!(vpn.as_ref().is_none_or(|v| v == &candidate), "ambiguous VPN routes");
            vpn = Some(candidate);
        }
        Ok(())
    };
    for route in defaults {
        ipv4 |= route.destination().is_ipv4();
        consider(route)?;
    }
    // A split VPN can own only the relay prefix. When a VPN is present,
    // pin *all* relay candidates, including DNS answers, to that interface.
    for ip in relays.filter(|ip| abyss_core::egress::destination_allowed(*ip, &[], false)) {
        let matches = |route: &&Route| match (route.destination(), ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                (net.to_bits() ^ ip.to_bits()).leading_zeros() >= u32::from(route.prefix())
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                (net.to_bits() ^ ip.to_bits()).leading_zeros() >= u32::from(route.prefix())
            }
            _ => false,
        };
        if let Some(route) = usable.clone().filter(matches).max_by_key(|r| r.prefix()) {
            consider(route)?;
        }
    }
    ensure!(vpn.is_some() || ipv4, "no eligible Mesh uplink");
    Ok(vpn)
}
