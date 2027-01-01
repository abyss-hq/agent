use abyss_core::egress::{connect, destination_allowed};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{net::TcpListener, time::timeout};

/// First and last address of every denied block, independent of the bundled list.
const DENIED: [(&str, &str); 28] = [
    ("0.0.0.0", "0.255.255.255"),
    ("10.0.0.0", "10.255.255.255"),
    ("100.64.0.0", "100.127.255.255"),
    ("127.0.0.0", "127.255.255.255"),
    ("169.254.0.0", "169.254.255.255"),
    ("172.16.0.0", "172.31.255.255"),
    ("192.0.0.0", "192.0.0.255"),
    ("192.0.2.0", "192.0.2.255"),
    ("192.52.193.0", "192.52.193.255"),
    ("192.88.99.0", "192.88.99.255"),
    ("192.168.0.0", "192.168.255.255"),
    ("198.18.0.0", "198.19.255.255"),
    ("198.51.100.0", "198.51.100.255"),
    ("203.0.113.0", "203.0.113.255"),
    ("224.0.0.0", "255.255.255.255"),
    ("::", "::1"),
    ("64:ff9b::", "64:ff9b::ffff:ffff"),
    ("64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff"),
    ("100::", "100::ffff:ffff:ffff:ffff"),
    ("100:0:0:1::", "100:0:0:1:ffff:ffff:ffff:ffff"),
    ("2001::", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("5f00::", "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("ff00::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
];

#[test]
fn denies_exactly_the_xray_blocks() {
    let step = |ip: IpAddr, by: u128| match ip {
        IpAddr::V4(ip) => IpAddr::V4(u32::from(ip).wrapping_add(by as u32).into()),
        IpAddr::V6(ip) => IpAddr::V6(u128::from(ip).wrapping_add(by).into()),
    };
    let blocks = DENIED.map(|(a, b)| (a.parse::<IpAddr>().unwrap(), b.parse::<IpAddr>().unwrap()));
    for (first, last) in blocks {
        for ip in [step(first, u128::MAX), first, last, step(last, 1)] {
            let allowed = !blocks
                .iter()
                .any(|(a, b)| a.is_ipv4() == ip.is_ipv4() && (*a..=*b).contains(&ip));
            assert_eq!(destination_allowed(ip, &[], false), allowed, "{ip}");
            if let IpAddr::V4(v4) = ip {
                let mapped = v4.to_ipv6_mapped().into();
                assert_eq!(destination_allowed(mapped, &[], false), allowed, "{mapped}");
            }
        }
    }
    // AS112 (RFC 7534/7535) and the two obsolete IPv6 ranges are reachable,
    // except where a wider Xray block covers them.
    for s in [
        "192.175.48.1",
        "192.31.196.1",
        "2620:4f:8000::1",
        "fec0::1",
        "::8.8.8.8",
    ] {
        assert!(destination_allowed(s.parse().unwrap(), &[], false), "{s}");
    }
    for s in ["2001:4:112::1", "169.254.169.254", "::ffff:169.254.169.254"] {
        assert!(!destination_allowed(s.parse().unwrap(), &[], false), "{s}");
    }
}

#[test]
fn local_and_lab() {
    for s in ["::1", "127.0.0.1", "192.168.12.1", "::ffff:10.0.0.1", "fd01::2"] {
        let ip = s.parse().unwrap();
        assert!(!destination_allowed(ip, &[], false));
        assert!(destination_allowed(ip, &[ip], true));
    }
    for s in [
        "100.64.0.1",
        "169.254.169.254",
        "fe80::1",
        "64:ff9b::808:808",
        "64:ff9b::7f00:1",
        "224.1.2.3",
        "ff00::1",
        "0.0.0.0",
        "::",
        "2001:db8::1",
    ] {
        assert!(!destination_allowed(s.parse().unwrap(), &[], true));
    }
    let own = ["::ffff:1.1.1.1".parse().unwrap()];
    assert!(!destination_allowed("1.1.1.1".parse().unwrap(), &own, true));
}

async fn reaches_next(blocked: SocketAddr) {
    let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = live.local_addr().unwrap();
    let stream = timeout(Duration::from_secs(3), connect(&[blocked, addr]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stream.peer_addr().unwrap(), addr);
}

#[tokio::test]
async fn failed_addresses_and_empty_lists() {
    // Port zero cannot be claimed by another test.
    let addr = "127.0.0.1:0".parse().unwrap();
    reaches_next(addr).await;
    assert!(
        timeout(Duration::from_secs(3), connect(&[addr, addr]))
            .await
            .unwrap()
            .is_err()
    );
    assert!(connect(&[]).await.is_err());
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_bound_but_non_listening_socket_does_not_delay_the_next_one() {
    use tokio::net::TcpSocket;
    // On macOS a connection to a bound port can hang until TCP times out.
    let reserved = TcpSocket::new_v4().unwrap();
    reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    reaches_next(reserved.local_addr().unwrap()).await;
}

// Linux leaves a connection to a full accept queue pending. On macOS a
// connect can report success before the kernel resets the connection.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_silent_address_does_not_delay_the_next_one() {
    use tokio::net::{TcpSocket, TcpStream};
    let silent = TcpSocket::new_v4().unwrap();
    silent.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let silent = silent.listen(1).unwrap();
    let blocked = silent.local_addr().unwrap();
    let mut queue = Vec::new();
    for _ in 0..8 {
        match timeout(Duration::from_millis(100), TcpStream::connect(blocked)).await {
            Ok(Ok(stream)) => queue.push(stream),
            Err(_) => return reaches_next(blocked).await,
            Ok(Err(e)) => panic!("cannot fill the local TCP queue: {e}"),
        }
    }
    panic!("the local TCP queue never filled");
}
