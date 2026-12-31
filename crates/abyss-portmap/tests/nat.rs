//! Real PCP and NAT-PMP packets, delivered only to a simulated Linux gateway.
#![cfg(target_os = "linux")]

use abyss_portmap::Network;
use std::{net::Ipv4Addr, num::NonZeroU16, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 103, 1);
const HOST: Ipv4Addr = Ipv4Addr::new(192, 168, 103, 2);
const PUBLIC: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const PORT: u16 = 34444;

async fn pcp(server: &UdpSocket, address: Ipv4Addr, external: u16, lifetime: u32, renew: bool) {
    let mut buf = [0; 128];
    let mut nonce = None;
    for grant in [Some(lifetime), renew.then_some(lifetime), Some(0)]
        .into_iter()
        .flatten()
    {
        let (n, sender) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(sender.ip(), HOST);
        assert_eq!(n, 60);
        assert_eq!(&buf[..2], &[2, 1]);
        let requested = u32::from_be_bytes(buf[4..8].try_into().unwrap());
        assert_eq!(requested == 0, grant == 0);
        assert_eq!(&buf[8..24], &HOST.to_ipv6_mapped().octets());
        if let Some(token) = &nonce {
            assert_eq!(&buf[24..36], token);
        } else {
            assert_eq!(requested, 3600);
            nonce = Some(buf[24..36].to_vec());
        }
        assert_eq!(buf[36], 17);
        assert_eq!(&buf[40..42], &PORT.to_be_bytes());
        buf[1] = 129;
        buf[4..8].copy_from_slice(&grant.to_be_bytes());
        buf[8..24].fill(0);
        buf[11] = 14;
        buf[42..44].copy_from_slice(&external.to_be_bytes());
        buf[44..60].copy_from_slice(&address.to_ipv6_mapped().octets());
        server.send_to(&buf[..n], sender).await.unwrap();
    }
}

async fn natpmp(server: &UdpSocket) {
    let mut buf = [0; 128];
    let (n, sender) = server.recv_from(&mut buf).await.unwrap();
    assert_eq!(n, 60);
    assert_eq!(buf[0], 2);
    // PCP unsupported. Advertise the older protocol.
    server.send_to(&[0, 129, 0, 1, 0, 0, 0, 1], sender).await.unwrap();
    // The preferred port is occupied. A later renewal grants a different
    // replacement with a shorter lifetime. A deletion acknowledges zero.
    let mut grants = [(PORT, 35555_u16, 3600_u32), (35555, 35556, 120), (0, 0, 0)].into_iter();
    loop {
        let (n, sender) = server.recv_from(&mut buf).await.unwrap();
        match &buf[..n] {
            [0, 0] => {
                server
                    .send_to(&[0, 128, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1], sender)
                    .await
                    .unwrap();
            }
            [0, 1, ..] => {
                assert_eq!(n, 12);
                assert_eq!(&buf[4..6], &PORT.to_be_bytes());
                let (suggested, external, seconds) = grants.next().unwrap();
                assert_eq!(&buf[6..8], &suggested.to_be_bytes());
                assert_eq!(buf[8..12] == [0; 4], seconds == 0);
                let mut response = [0, 129, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
                response[8..10].copy_from_slice(&PORT.to_be_bytes());
                response[10..12].copy_from_slice(&external.to_be_bytes());
                response[12..16].copy_from_slice(&seconds.to_be_bytes());
                server.send_to(&response, sender).await.unwrap();
                if buf[8..12] == [0; 4] {
                    return;
                }
            }
            _ => panic!("unexpected mapping request"),
        }
    }
}

#[tokio::test]
#[ignore = "requires the isolated dummy LAN in docs/mesh.md"]
async fn gateway_leases() {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::fs::read_link("/proc/1/ns/net").unwrap()
    );
    let network = Network::current();
    assert_eq!(network.interface, "lan");
    assert_eq!(network.gateway, Some(ROUTER));
    assert!(network.addresses.contains(&HOST.into()));
    let router = network.router().unwrap();
    let port = NonZeroU16::new(PORT).unwrap();
    let server = UdpSocket::bind((ROUTER, 5351)).await.unwrap();
    timeout(Duration::from_secs(10), async {
        assert!(router.map(NonZeroU16::new(443).unwrap()).await.is_none());
        let good = async {
            let mut lease = router.map(port).await.unwrap();
            assert_eq!(lease.endpoint(), (PUBLIC, 35555).into());
            assert_eq!(lease.renew_after(), Duration::from_secs(60));
            assert!(lease.renew().await);
            lease.release().await;
        };
        tokio::join!(pcp(&server, PUBLIC, 35555, 120, true), good);
        for (ip, external, seconds) in [
            (Ipv4Addr::new(100, 64, 0, 1), 35555, 3600),
            (PUBLIC, 53, 3600),
            (PUBLIC, 35555, 59),
        ] {
            let (_, lease) = tokio::join!(pcp(&server, ip, external, seconds, false), router.map(port));
            assert!(lease.is_none());
        }
        let fallback = async {
            let mut lease = router.map(port).await.unwrap();
            assert_eq!(lease.endpoint(), (PUBLIC, 35555).into());
            assert_eq!(lease.renew_after(), Duration::from_secs(1200));
            assert!(lease.renew().await);
            assert_eq!(lease.endpoint(), (PUBLIC, 35556).into());
            assert_eq!(lease.renew_after(), Duration::from_secs(60));
            lease.release().await;
        };
        tokio::join!(natpmp(&server), fallback);
    })
    .await
    .unwrap();
}
