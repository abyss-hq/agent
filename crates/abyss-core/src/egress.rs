//! Classify the concrete destination after DNS resolution. Xray reserves
//! whole protocol-assignment blocks, including their globally routed subnets.
use crate::uplink;
use futures_util::{StreamExt, stream::FuturesUnordered};
use ipnet::IpNet;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::LazyLock,
    time::Duration,
};
use tokio::{net::TcpStream, time::sleep};

/// Private list of Xray-core 9576662b8e85. IANA
/// registries differ: AS112 (RFC 7534/7535) and site-local stay reachable.
static RESERVED: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    include_str!("xray-private.txt")
        .lines()
        .map(|net| net.parse().expect("bundled prefix"))
        .collect()
});

pub fn destination_allowed(addr: IpAddr, own: &[IpAddr], allow_private: bool) -> bool {
    let ip = addr.to_canonical();
    if allow_private
        && (ip.is_loopback()
            || matches!(ip, IpAddr::V4(v) if v.is_private())
            || matches!(ip, IpAddr::V6(v) if v.is_unique_local()))
    {
        return true;
    }
    if own.iter().any(|a| a.to_canonical() == ip) {
        return false;
    }
    !RESERVED.iter().any(|net| net.contains(&ip))
}

/// RFC 8305. Resolver ordering chooses the first family. Start the next
/// candidate after 300 ms, immediately after a failure, and at most four at once.
pub async fn connect(addresses: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut results = FuturesUnordered::new();
    let mut iter = addresses.iter().copied();
    let mut next = iter.next();
    loop {
        if let Some(address) = next.take() {
            results.push(uplink::tcp(address));
        }
        tokio::select! {
            result = results.next() => match result {
                Some(Ok(stream)) => return Ok(stream),
                Some(Err(_)) => next = iter.next(),
                None => return Err(io::ErrorKind::HostUnreachable.into()),
            },
            _ = sleep(Duration::from_millis(300)), if results.len() < 4 && iter.len() > 0 => {
                next = iter.next();
            }
        }
    }
}
