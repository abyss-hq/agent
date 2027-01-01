//! Windows has one table of routes for everybody. Our own exit puts its
//! default route there as well, so the choice is made here without it.
use super::{HALVES, Tunnel};
use abyss_win::net;
use anyhow::Result;
use route_manager::{Route, RouteManager};
use std::{
    cmp::Reverse,
    net::{IpAddr, Ipv4Addr, UdpSocket},
    num::NonZeroU32,
};

pub(crate) struct Routes(Vec<Route>);

impl Routes {
    pub fn read() -> Result<Self> {
        let own = ["Abyss Exit", "Abyss Mesh"].map(|name| net::index(name).ok());
        let mut routes = RouteManager::new()?.list()?;
        routes.retain(|route| !own.contains(&route.if_index()));
        Ok(Self(routes))
    }

    pub fn tunnel(&self, ip: IpAddr) -> Option<Tunnel> {
        let usable = self.0.iter().filter(|route| route.contains(&ip)).filter_map(|route| {
            let index = route.if_index()?;
            let metric = net::metric(index, ip.is_ipv6())? + route.metric().unwrap_or(0);
            Some((route.prefix(), Reverse(metric), index))
        });
        let (.., index) = usable.max()?;
        Some(Tunnel {
            name: net::tunnel(index)?,
            index: NonZeroU32::new(index)?,
            address: address(NonZeroU32::new(index)?).ok()?,
        })
    }
}

/// What the system writes into packets that leave through this interface. A
/// UDP socket learns it without sending one.
fn address(index: NonZeroU32) -> Result<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    abyss_core::uplink::through(&socket, index, false)?;
    socket.connect((HALVES[0], 9))?;
    match socket.local_addr()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => Ok(ip),
        _ => anyhow::bail!("the interface has no address"),
    }
}
